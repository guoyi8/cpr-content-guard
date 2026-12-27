//! 管理页仅访问宿主已鉴权的私有接口
use crate::state::{App, Ledger, Result, change, failure, now, write};
use codex_proxy_content_guard::Guard;
use gateway_plugin_sdk::{
    ErrorCode,
    call::host::KeyListRequest,
    call::management::{
        ManagementPage, ManagementRegistration, ManagementRequest, ManagementResource,
        ManagementResponse, ManagementRoute,
    },
    client::{HostClient, TypedCall, TypedReply},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, atomic::Ordering};

pub fn registration() -> ManagementRegistration {
    ManagementRegistration {
        routes: [
            "snapshot",
            "preview",
            "save",
            "ban",
            "release",
            "clear-events",
            "reset-penalties",
        ]
        .into_iter()
        .map(|op| {
            let get = op == "snapshot";
            ManagementRoute {
                method: if get { "GET" } else { "POST" }.into(),
                path: format!("api/{op}"),
                request_content_types: if get {
                    vec![]
                } else {
                    vec!["application/json".into()]
                },
                response_content_types: vec!["application/json".into()],
            }
        })
        .collect(),
        resources: ["web/index.html", "web/app.js", "web/app.css"]
            .into_iter()
            .map(|p| ManagementResource {
                path: p.into(),
                public: false,
            })
            .collect(),
        pages: vec![ManagementPage {
            id: "content-guard".into(),
            title: "内容安全".into(),
            description: Some("本地规则、拦截记录和 Key 使用限制".into()),
            entry: "web/index.html".into(),
            icon: None,
        }],
        callbacks: vec![],
    }
}
type Reply = Result<TypedReply<ManagementResponse>>;
fn response(status: u16, body: Value) -> Reply {
    Ok(TypedReply::new(ManagementResponse {
        status,
        headers: vec![],
        content_type: "application/json".into(),
    })
    .with_payload(serde_json::to_vec(&body).map_err(|_| failure())?))
}
fn invalid(message: &str) -> Reply {
    response(400, json!({"message":message}))
}

// 只在管理页刷新时查目录。目录不可用或 Key 已删除时仍能按 ID 管理。
async fn key_names(host: &HostClient, ledger: &Ledger) -> (BTreeMap<String, String>, bool) {
    let mut pending: BTreeSet<_> = ledger
        .events
        .iter()
        .map(|e| e.key.as_str())
        .chain(ledger.bans.keys().map(String::as_str))
        .collect();
    let mut names = BTreeMap::new();
    let mut cursor = None;
    let mut seen = BTreeSet::new();
    while !pending.is_empty() {
        let Ok(page) = host.list_keys(KeyListRequest { cursor, limit: 200 }).await else {
            return (names, false);
        };
        for key in page.keys {
            if pending.remove(key.id.as_str()) && !key.name.trim().is_empty() {
                names.insert(key.id, key.name);
            }
        }
        let Some(next) = page.next_cursor else { break };
        if !seen.insert(next.clone()) {
            return (names, false);
        }
        cursor = Some(next);
    }
    (names, true)
}

pub async fn handle(app: Arc<App>, call: TypedCall<ManagementRequest>) -> Reply {
    let host = &call.host;
    if !call.request.query.is_empty() || call.payload.len() > 240 * 1024 {
        return invalid("请检查参数，正文最大 240 KiB");
    }
    if call.request.method == "GET" && call.request.path == "api/snapshot" {
        let (version, guard) = app.rules(host).await?;
        let (ledger_version, ledger) = Ledger::load(host).await?;
        let (names, complete) = key_names(host, &ledger).await;
        return response(
            200,
            json!({"version":version,"policy":guard.policy,"ledger":ledger.public(),"keyNames":names,"keyNamesComplete":complete,"ledgerVersion":ledger_version,
            "skipped":app.skipped.load(Ordering::Relaxed),
            "checked":app.checked.load(Ordering::Relaxed),"denied":app.denied.load(Ordering::Relaxed)}),
        );
    }
    if call.request.method != "POST" {
        return invalid("请求方法无效");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&call.payload) else {
        return invalid("JSON 无效");
    };
    match call.request.path.as_str() {
        "api/preview" | "api/save" => {
            let Ok(policy) = serde_json::from_value(body["policy"].clone()) else {
                return invalid("规则字段不完整");
            };
            let guard = match Guard::new(policy) {
                Ok(g) => g,
                Err(e) => return invalid(e),
            };
            if call.request.path == "api/preview" {
                let Some(text) = body["text"].as_str() else {
                    return invalid("请输入测试文本");
                };
                return response(200, json!({"hit":guard.find(text).map(|r|&r.id)}));
            }
            let Some(v) = body["version"].as_u64() else {
                return invalid("缺少规则版本");
            };
            match write(host, "policy", v, body["policy"].clone()).await {
                Ok(version) => response(200, json!({"version":version})),
                Err(e) if e.code == ErrorCode::Conflict => response(
                    409,
                    json!({"message":"规则已变化，请先导出草稿，再刷新页面"}),
                ),
                Err(e) => Err(e),
            }
        }
        "api/clear-events" | "api/reset-penalties" => {
            let (version, mut ledger) = Ledger::load(host).await?;
            if body["ledgerVersion"].as_u64() != Some(version) {
                return invalid("记录已变化，请刷新后重新确认");
            }
            if call.request.path == "api/clear-events" {
                ledger.events.clear();
                ledger.total = 0;
            } else {
                ledger.reset_penalties();
            }
            match write(
                host,
                "ledger",
                version,
                serde_json::to_value(ledger).map_err(|_| failure())?,
            )
            .await
            {
                Ok(_) => response(200, json!({"ok":true})),
                Err(e) if e.code == ErrorCode::Conflict => {
                    response(409, json!({"message":"记录已变化，请刷新后重新确认"}))
                }
                Err(e) => Err(e),
            }
        }
        "api/ban" | "api/release" => {
            let Some(key) = body["key"].as_str().filter(|s| {
                !s.is_empty() && s.len() <= 128 && !s.starts_with("sk-") && s.trim() == *s
            }) else {
                return invalid("请提供 Key ID，不能填写密钥");
            };
            if call.request.path == "api/ban" {
                let Some(minutes) = body["minutes"].as_u64().filter(|n| (1..=43200).contains(n))
                else {
                    return invalid("暂停时间应为 1 至 43200 分钟");
                };
                change(host, None, |l| {
                    l.bans.insert(key.into(), now() + minutes * 60);
                })
                .await?;
            } else {
                change(host, None, |l| l.release(key)).await?;
            }
            response(200, json!({"ok":true}))
        }
        _ => invalid("未知操作"),
    }
}
