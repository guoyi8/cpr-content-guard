//! 通过宿主私有状态保存规则、拦截记录与 Key 暂停时间
use crate::origin::Origin;
use codex_proxy_content_guard::{Context, Guard, Rule, compact, defaults};
use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::host::{STATE_GET, STATE_PUT, StateGetResult, StatePutResult, StateRecord},
    client::{HostClient, SessionError},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, atomic::AtomicU64},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::time::{Instant, timeout_at};

pub type Result<T> = std::result::Result<T, PluginFault>;
pub fn failure() -> PluginFault {
    PluginFault::new(ErrorCode::Fault, "内容策略状态不可用")
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Default)]
pub struct App {
    compiled: Mutex<Option<(u64, Arc<Guard>)>>,
    pub checked: AtomicU64,
    pub denied: AtomicU64,
    pub skipped: AtomicU64,
}

impl App {
    pub async fn rules(&self, host: &HostClient) -> Result<(u64, Arc<Guard>)> {
        let record = read(host, "policy").await?;
        let version = record.as_ref().map_or(0, |r| r.version);
        let mut cache = self.compiled.lock().map_err(|_| failure())?;
        if let Some((v, g)) = &*cache
            && *v == version
        {
            return Ok((version, g.clone()));
        }
        let policy = match record {
            Some(r) => serde_json::from_value(r.value).map_err(|_| failure())?,
            None => defaults(),
        };
        let guard = Arc::new(Guard::new(policy).map_err(|_| failure())?);
        *cache = Some((version, guard.clone()));
        Ok((version, guard))
    }
}

async fn read(host: &HostClient, key: &str) -> Result<Option<StateRecord>> {
    let reply = host
        .call(STATE_GET, json!({"namespace":"guard","key":key}), vec![])
        .await
        .map_err(SessionError::into_plugin_fault)?;
    Ok(serde_json::from_value::<StateGetResult>(reply.result)
        .map_err(|_| failure())?
        .record)
}

pub async fn write(host: &HostClient, key: &str, version: u64, value: Value) -> Result<u64> {
    let reply=host.call(STATE_PUT,json!({"namespace":"guard","key":key,"value":value,"expected_version":(version!=0).then_some(version)}),vec![]).await.map_err(SessionError::into_plugin_fault)?;
    Ok(serde_json::from_value::<StatePutResult>(reply.result)
        .map_err(|_| failure())?
        .version)
}

#[derive(Deserialize, Serialize)]
pub struct Event {
    at: u64,
    pub(crate) key: String,
    model: String,
    category: String,
    rule: String,
    counted: bool,
    #[serde(default)]
    source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin: Option<Origin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detail: Option<Detail>,
}

#[derive(Deserialize, Serialize)]
struct Detail {
    kind: String,
    value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    context: Option<Context>,
}

#[derive(Deserialize, Serialize, Default)]
pub struct Ledger {
    pub events: Vec<Event>,
    pub bans: BTreeMap<String, u64>,
    pub total: u64,
    // 限制窗口独立于界面可查看的最近 128 条记录
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    strikes: BTreeMap<String, Vec<(u64, [u8; 32])>>,
}

impl Ledger {
    pub async fn load(host: &HostClient) -> Result<(u64, Self)> {
        let (v, mut ledger): (u64, Self) = match read(host, "ledger").await? {
            None => (0, Self::default()),
            Some(r) => (
                r.version,
                serde_json::from_value(r.value).map_err(|_| failure())?,
            ),
        };
        let time = now();
        ledger.bans.retain(|_, until| *until > time);
        Ok((v, ledger))
    }
    fn storage_value(self, write_id: Option<&str>) -> Result<Value> {
        // 与 plugin.json 的 maximumValueBytes 一致，优先保留处罚和事件元数据
        let mut value = serde_json::to_value(self).map_err(|_| failure())?;
        if let Some(id) = write_id {
            value["writeId"] = json!(id);
        }
        let mut size = serde_json::to_vec(&value).map_err(|_| failure())?.len();
        for event in value["events"]
            .as_array_mut()
            .ok_or_else(failure)?
            .iter_mut()
            .rev()
        {
            if size <= 256 * 1024 {
                break;
            }
            if let Some(detail) = event.as_object_mut().ok_or_else(failure)?.remove("detail") {
                size -= serde_json::to_vec(&detail).map_err(|_| failure())?.len()
                    + r#","detail":"#.len();
            }
        }
        Ok(value)
    }
    pub fn public(mut self) -> Self {
        self.strikes.clear();
        self
    }
    pub fn reset_penalties(&mut self) {
        self.strikes.clear();
        self.bans.clear();
    }
    pub fn release(&mut self, key: &str) {
        self.bans.remove(key);
        self.strikes.remove(key);
    }
    pub fn record(
        &mut self,
        guard: &Guard,
        key: &str,
        model: &str,
        origin: Origin,
        hit: Option<(&Rule, &str, &str)>,
        time: u64,
    ) {
        let (category, rule, input, source) = match hit {
            Some((rule, input, source)) => (
                rule.category.as_str(),
                rule.id.as_str(),
                Some(input),
                source,
            ),
            None => ("FORMAT", "uninspectable", None, "format"),
        };
        let fingerprint: Option<[u8; 32]> = input.filter(|_| !origin.is_guardian()).map(|s| {
            Sha256::new()
                .chain_update(key)
                .chain_update([0])
                .chain_update(compact(s).to_lowercase())
                .finalize()
                .into()
        });
        let since = time.saturating_sub(u64::from(guard.policy.window) * 60);
        self.strikes.retain(|_, entries| {
            entries.retain(|(at, _)| *at >= since);
            !entries.is_empty()
        });
        let mut counted = false;
        if let Some(hash) = fingerprint {
            let strikes = self.strikes.entry(key.into()).or_default();
            if !strikes.iter().any(|(_, h)| *h == hash) {
                counted = true;
                strikes.push((time, hash));
                if strikes.len() >= guard.policy.threshold as usize {
                    let until = time + u64::from(guard.policy.duration) * 60;
                    self.bans
                        .entry(key.into())
                        .and_modify(|current| *current = (*current).max(until))
                        .or_insert(until);
                    self.strikes.remove(key);
                }
            }
        }
        self.total += 1;
        self.events.insert(
            0,
            Event {
                key: key.into(),
                model: model.chars().take(96).collect(),
                at: time,
                category: category.into(),
                rule: rule.into(),
                counted,
                source: source.to_owned(),
                origin: Some(origin),
                detail: hit.map(|(rule, input, _)| Detail {
                    kind: rule.kind.clone(),
                    value: rule.value.clone(),
                    context: if guard.policy.capture_context {
                        rule.context(input)
                    } else {
                        None
                    },
                }),
            },
        );
        self.events.truncate(128);
    }
}

// 先提交后回执，超时可能已经写入。只恢复本次写入或用原版本阻止迟到的提交
async fn restore_unconfirmed(
    host: &HostClient,
    version: u64,
    id: &str,
    previous: Value,
) -> Result<()> {
    for _ in 0..2 {
        let current = match read(host, "ledger").await? {
            Some(row) if row.version == version || row.value["writeId"] == id => row.version,
            None if version == 0 => 0,
            _ => return Ok(()),
        };
        match write(host, "ledger", current, previous.clone()).await {
            Err(e) if e.code == ErrorCode::Conflict => continue,
            result => return result.map(|_| ()),
        }
    }
    Err(failure())
}

pub async fn change(
    host: &HostClient,
    recording: Option<(&str, Instant)>,
    apply: impl Fn(&mut Ledger),
) -> Result<()> {
    for _ in 0..4 {
        let (version, mut ledger) = Ledger::load(host).await?;
        let previous = recording
            .map(|_| serde_json::to_value(&ledger))
            .transpose()
            .map_err(|_| failure())?;
        apply(&mut ledger);
        let value = ledger.storage_value(recording.map(|(id, _)| id))?;
        let result = if let (Some((id, deadline)), Some(previous)) = (recording, previous) {
            if Instant::now() >= deadline {
                return Err(failure());
            }
            match timeout_at(deadline, write(host, "ledger", version, value)).await {
                Ok(result) => result,
                Err(_) => {
                    restore_unconfirmed(host, version, id, previous).await?;
                    return Err(failure());
                }
            }
        } else {
            write(host, "ledger", version, value).await
        };
        match result {
            Err(e) if e.code == ErrorCode::Conflict => continue,
            other => return other.map(|_| ()),
        }
    }
    Err(PluginFault::new(
        ErrorCode::Conflict,
        "记录更新冲突，请重试",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_pause_keeps_the_later_deadline() {
        let mut policy = defaults();
        policy.threshold = 1;
        policy.duration = 30;
        let guard = Guard::new(policy).unwrap();
        let rule = &guard.policy.rules[0];
        for existing in [600, 3600] {
            let mut ledger = Ledger::default();
            ledger.bans.insert("demo".into(), 100 + existing);
            ledger.record(
                &guard,
                "demo",
                "",
                Origin::Dialogue,
                Some((rule, &rule.value, "input")),
                100,
            );
            assert_eq!(ledger.bans["demo"], 100 + existing.max(1800));
        }
    }

    #[test]
    fn long_rules_keep_recent_details_and_preserve_counts() {
        let guard = Guard::new(defaults()).unwrap();
        let mut rule = guard.policy.rules[0].clone();
        rule.value = "x".repeat(2048);
        let mut ledger = Ledger::default();
        for time in 1..=128 {
            ledger.record(
                &guard,
                "demo",
                "",
                Origin::Dialogue,
                Some((&rule, &rule.value, "input")),
                time,
            );
        }
        let value = ledger.storage_value(Some("test:1")).unwrap();
        assert!(serde_json::to_vec(&value).unwrap().len() <= 256 * 1024);
        let saved: Ledger = serde_json::from_value(value).unwrap();
        assert_eq!(saved.events.len(), 128);
        assert!(saved.events[0].detail.is_some());
        assert!(saved.events[127].detail.is_none());
        assert_eq!(saved.strikes["demo"].len(), 1);
    }
}
