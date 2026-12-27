//! 请求在调用唯一的 next 之前完成所有检查
mod management;
mod state;
use codex_proxy_content_guard::Decision;
use gateway_plugin_sdk::{
    ErrorCode, Manifest, PluginFault,
    call::middleware::{MiddlewareBodyFrame, MiddlewareBodyFraming, MiddlewareTransport},
    client::{
        MiddlewareBody, MiddlewareResponse, PluginBuilder, PluginSession, RequestCall,
        SessionConfig, SessionError,
    },
};
use state::{App, Ledger, Result, change, now};
use std::sync::{Arc, atomic::Ordering};

enum Denial {
    Content,
    Invalid,
    Paused,
    Unavailable,
}

impl Denial {
    // CPR maps every Rejected fault to 403. Return a complete response before next.
    fn response(self, call: &RequestCall) -> Result<MiddlewareResponse> {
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
            Self::Unavailable => (
                503,
                "content_guard_unavailable",
                "Content Guard is temporarily unavailable.",
            ),
        };
        let head = &call.request.head;
        let kind = if status == 503 {
            "server_error"
        } else {
            "invalid_request_error"
        };
        // Upgraded WebSockets use the host error event, not an HTTP response.
        if head.transport == MiddlewareTransport::WebSocket {
            return Err(PluginFault::new(ErrorCode::Rejected, message));
        }
        let body = serde_json::json!({"error":{"message":message,"type":kind,"code":code}});
        Ok(MiddlewareResponse::direct(
            head.protocol.clone(),
            status,
            vec![],
            MiddlewareBody::from_frames(
                MiddlewareBodyFraming::JsonDocument,
                vec![MiddlewareBodyFrame::new(
                    body.to_string().into_bytes(),
                    true,
                )],
            ),
        ))
    }
}

async fn check_request(app: &App, call: &RequestCall) -> Result<Option<Denial>> {
    let head = &call.request.head;
    let key = &head.client_key_id;
    if key.is_empty() || head.body_omitted {
        return Ok(Some(Denial::Invalid));
    }
    let (_, ledger) = Ledger::load(&call.host).await?;
    if ledger.bans.contains_key(key) {
        return Ok(Some(Denial::Paused));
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
    change(&call.host, |ledger| {
        ledger.record(
            &guard,
            key,
            head.model.as_deref().unwrap_or_default(),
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
                app.checked.fetch_add(1, Ordering::Relaxed);
                let denial = check_request(&app, &call)
                    .await
                    .unwrap_or(Some(Denial::Unavailable));
                if let Some(reason) = denial {
                    app.denied.fetch_add(1, Ordering::Relaxed);
                    return reason.response(&call);
                }
                call.next.run(call.request).await
            }
        })?
        .build()?;
    session.run(plugin).await?;
    Ok(())
}
