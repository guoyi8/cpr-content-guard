//! 客户端来源仅用于计罚和展示，不参与放行判断。
use gateway_plugin_sdk::call::middleware::{MiddlewareHeader, MiddlewareTransport};
use serde::{Deserialize, Deserializer, Serialize};

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Dialogue,
    Agent,
    Reviewer,
    Classifier,
    Housekeeper,
    Other,
    Unknown,
}

impl Origin {
    pub fn is_guardian(self) -> bool {
        matches!(self, Self::Reviewer | Self::Classifier | Self::Housekeeper)
    }
}

// 只在命中时解析身份。结构化反序列化拒绝重复字段、显式 null 和错误类型。
#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    client_metadata: Metadata,
}

#[derive(Default, Deserialize)]
struct Metadata {
    #[serde(default, rename = "x-openai-subagent", deserialize_with = "present")]
    agent: Option<String>,
    #[serde(
        default,
        rename = "x-codex-turn-metadata",
        deserialize_with = "present"
    )]
    turn: Option<String>,
    // flatten 要求 JSON 对象，避免把数组按结构体字段顺序解读为身份。
    #[serde(flatten)]
    _other: std::collections::BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Default, Deserialize)]
struct Turn {
    #[serde(default, deserialize_with = "present")]
    thread_source: Option<String>,
    #[serde(default, deserialize_with = "present")]
    turn_trigger: Option<String>,
}

fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let s = String::deserialize(d)?;
    if s.trim().is_empty() {
        return Err(serde::de::Error::custom("empty identity"));
    }
    Ok(Some(s))
}

fn turn(raw: Option<&str>) -> Option<Turn> {
    match raw {
        Some(s) if s.trim_start().starts_with('{') => serde_json::from_str(s).ok(),
        Some(_) => None,
        None => Some(Turn::default()),
    }
}

fn role(agent: Option<&str>, turn: &Turn) -> Option<Origin> {
    if agent != Some("guardian") {
        return None;
    }
    match (turn.thread_source.as_deref(), turn.turn_trigger.as_deref()) {
        (Some("guardian_review"), _) => Some(Origin::Reviewer),
        (Some("guardian_classifier"), _) => Some(Origin::Classifier),
        (None, Some("guardian_housekeeper")) => Some(Origin::Housekeeper),
        _ => None,
    }
}

pub fn classify(
    body: &[u8],
    headers: &[MiddlewareHeader],
    transport: MiddlewareTransport,
) -> Option<Origin> {
    let meta = serde_json::from_slice::<Envelope>(body)
        .ok()?
        .client_metadata;
    let body_turn = turn(meta.turn.as_deref())?;
    let body_agent = meta.agent.as_deref();
    // WebSocket 连接复用时，握手头不能代表当前帧。
    let header = |name: &str| -> Option<Option<&str>> {
        if transport == MiddlewareTransport::WebSocket {
            return Some(None);
        }
        let mut values = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name));
        let Some(first) = values.next() else {
            return Some(None);
        };
        let value = std::str::from_utf8(&first.value).ok()?;
        (values.next().is_none() && !value.trim().is_empty()).then_some(Some(value))
    };
    let agent = header("x-openai-subagent")?;
    let hint = header("x-codex-guardian")?;
    let http_turn = turn(header("x-codex-turn-metadata")?)?;
    for (a, b) in [
        (body_agent, agent),
        (
            body_turn.thread_source.as_deref(),
            http_turn.thread_source.as_deref(),
        ),
        (
            body_turn.turn_trigger.as_deref(),
            http_turn.turn_trigger.as_deref(),
        ),
    ] {
        if a.zip(b).is_some_and(|(a, b)| a != b) {
            return None;
        }
    }
    // 正文或请求头必须独立给出完整身份，不能拼接两侧的残缺字段。
    if body_agent.or(agent) == Some("guardian") {
        let origin = role(body_agent, &body_turn).or_else(|| role(agent, &http_turn))?;
        let trigger = body_turn
            .turn_trigger
            .as_deref()
            .or(http_turn.turn_trigger.as_deref());
        let source = body_turn
            .thread_source
            .as_deref()
            .or(http_turn.thread_source.as_deref());
        let (expected, trigger_name) = match origin {
            Origin::Reviewer => (Some("reviewer"), "guardian_review"),
            Origin::Classifier => (Some("classifier"), "guardian_classifier"),
            Origin::Housekeeper if source.is_none() => (None, "guardian_housekeeper"),
            _ => return None,
        };
        if hint.is_some() && hint != expected
            || trigger.is_some_and(|t| t.starts_with("guardian_") && t != trigger_name)
        {
            return None;
        }
        return Some(origin);
    }
    if hint.is_some()
        || [&body_turn, &http_turn].iter().any(|t| {
            [t.thread_source.as_deref(), t.turn_trigger.as_deref()]
                .into_iter()
                .flatten()
                .any(|s| s.starts_with("guardian_"))
        })
    {
        return None;
    }
    Some(if body_agent.or(agent).is_some() {
        Origin::Agent
    } else {
        Origin::Dialogue
    })
}
