//! 请求在调用唯一的 next 之前完成所有检查
mod management;
mod origin;
mod state;
use codex_proxy_content_guard::Decision;
use gateway_plugin_sdk::{
    Manifest,
    call::middleware::{
        MiddlewareBodyFrame, MiddlewareBodyFraming, MiddlewareHeader, MiddlewareTransport,
    },
    client::{
        MiddlewareBody, MiddlewareResponse, PluginBuilder, PluginSession, RequestCall,
        SessionConfig, SessionError,
    },
};
use origin::Origin;
use serde_json::json;
use state::{App, Ledger, Result, change, failure, now};
use std::sync::{Arc, atomic::Ordering};
use tokio::time::{Duration, Instant, timeout};

enum Denial {
    Content,
    Invalid,
    Paused,
}

impl Denial {
    // 直接返回响应，避免宿主把 Rejected 映射成通用 403
    fn response(self, call: &RequestCall) -> MiddlewareResponse {
        let (status, code, message) = match self {
            Self::Content => (
                400,
                "content_guard_blocked",
                "Local content policy blocked this request.",
            ),
            Self::Invalid => (
                400,
                "content_guard_uninspectable",
                "Content Guard could not inspect the request body.",
            ),
            Self::Paused => (
                400,
                "content_guard_key_paused",
                "Content Guard has temporarily paused this client key.",
            ),
        };
        let head = &call.request.head;
        let error = json!({"message":message,"type":"invalid_request_error","code":code});
        if head.transport == MiddlewareTransport::WebSocket {
            // 宿主校验插件生成的终态必须关联同一个已创建的响应
            let id = format!("resp_guard_{}", head.request_id);
            let created = json!({
                "type":"response.created", "sequence_number":0,
                "response":{"id":id,"object":"response","status":"in_progress","output":[]}
            });
            let failed = json!({
                "type":"error", "sequence_number":1, "status":status, "error":error,
                "request_id":head.request_id,
                "headers":{"x-request-id":head.request_id,"x-gateway-request-id":head.request_id},
                "response":{"id":id,"object":"response","status":"failed","error":error,"output":[]}
            });
            return MiddlewareResponse::direct(
                head.protocol.clone(),
                status,
                vec![],
                MiddlewareBody::from_frames(
                    MiddlewareBodyFraming::JsonDocument,
                    vec![
                        MiddlewareBodyFrame::new(created.to_string().into_bytes(), false),
                        MiddlewareBodyFrame::new(failed.to_string().into_bytes(), true),
                    ],
                ),
            );
        }
        // 宿主要求 HTTP 非成功响应使用字节帧
        let body = json!({"error":error});
        MiddlewareResponse::direct(
            head.protocol.clone(),
            status,
            vec![MiddlewareHeader {
                name: "content-type".into(),
                value: b"application/json".to_vec(),
            }],
            MiddlewareBody::from_frames(
                MiddlewareBodyFraming::RawBytes,
                vec![MiddlewareBodyFrame::new(
                    body.to_string().into_bytes(),
                    true,
                )],
            ),
        )
    }
}

async fn check_request(app: &App, call: &RequestCall) -> Result<Option<Denial>> {
    let started = Instant::now();
    let head = &call.request.head;
    let key = &head.client_key_id;
    if key.is_empty() || head.body_omitted {
        return Err(failure());
    }
    let (_, ledger) = Ledger::load(&call.host).await?;
    if ledger.bans.contains_key(key) {
        return Ok(Some(Denial::Paused));
    }
    if matches!(
        head.endpoint.as_str(),
        "/v1/images/generations" | "/v1/images/edits"
    ) {
        return Ok(None);
    }
    if head.operation == "query" && call.request.body.is_empty() {
        return Ok(None);
    }
    let (_, guard) = app.rules(&call.host).await?;
    let hit = match guard.inspect(&call.request.body, &head.endpoint) {
        Decision::Allow => return Ok(None),
        Decision::Invalid => None,
        Decision::Block(rule, input, source) => Some((rule, input, source)),
    };
    let origin = match hit.as_ref().map(|(_, _, source)| *source) {
        Some("input") if head.endpoint == "/v1/responses" && head.protocol == "openai" => {
            origin::classify(&call.request.body, &head.headers, head.transport)
                .unwrap_or(Origin::Unknown)
        }
        Some("input" | "messages" | "contents" | "prompt") => Origin::Dialogue,
        Some(_) => Origin::Other,
        None => Origin::Unknown,
    };
    // 留出时间核对未收到回执的写入，并保证仍能调用 next
    let remaining =
        Duration::from_millis(call.context.timeout_ms).saturating_sub(started.elapsed());
    let deadline = Instant::now() + (remaining / 2).min(Duration::from_millis(500));
    let id = format!("{}:{}", call.context.incarnation, call.context.call_id);
    change(&call.host, Some((&id, deadline)), |ledger| {
        ledger.record(
            &guard,
            key,
            head.model.as_deref().unwrap_or_default(),
            origin,
            hit.as_ref().map(|(r, s, source)| (*r, s.as_str(), *source)),
            now(),
        );
    })
    .await?;
    Ok(Some(if hit.is_some() {
        Denial::Content
    } else {
        Denial::Invalid
    }))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let session = PluginSession::accept(
        tokio::io::stdin(),
        tokio::io::stdout(),
        SessionConfig::default(),
    )
    .await?;
    let manifest = Manifest::from_author_slice(include_bytes!("../../plugin.json"))?;
    let hello = session.handshake();
    if hello.plugin_id != manifest.plugin_id()? || hello.contributes != manifest.contributes {
        return Err(SessionError::Handshake.into());
    }
    let app = Arc::new(App::default());
    let api = app.clone();
    let plugin = PluginBuilder::from_manifest(manifest)?
        .management(management::registration(), move |call| {
            management::handle(api.clone(), call)
        })?
        .middleware(move |call: RequestCall| {
            let app = app.clone();
            async move {
                let budget = Duration::from_millis(call.context.timeout_ms);
                match timeout(budget - budget / 4, check_request(&app, &call)).await {
                    Ok(Ok(denial)) => {
                        app.checked.fetch_add(1, Ordering::Relaxed);
                        if let Some(reason) = denial {
                            app.denied.fetch_add(1, Ordering::Relaxed);
                            return Ok(reason.response(&call));
                        }
                    }
                    _ => {
                        app.skipped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                call.next.run(call.request).await
            }
        })?
        .build()?;
    session.run(plugin).await?;
    Ok(())
}
