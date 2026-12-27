//! 通过宿主私有状态保存规则、拦截记录与 Key 暂停时间
use codex_proxy_content_guard::{Guard, Rule, defaults};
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
        let fingerprint: Option<[u8; 32]> = input.map(|s| {
            Sha256::new()
                .chain_update(key)
                .chain_update([0])
                .chain_update(s)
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
                    self.bans
                        .insert(key.into(), time + u64::from(guard.policy.duration) * 60);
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
            },
        );
        self.events.truncate(128);
    }
}

pub async fn change(host: &HostClient, apply: impl Fn(&mut Ledger)) -> Result<()> {
    for _ in 0..4 {
        let (version, mut ledger) = Ledger::load(host).await?;
        apply(&mut ledger);
        match write(
            host,
            "ledger",
            version,
            serde_json::to_value(ledger).map_err(|_| failure())?,
        )
        .await
        {
            Err(e) if e.code == ErrorCode::Conflict => continue,
            other => return other.map(|_| ()),
        }
    }
    Err(PluginFault::new(
        ErrorCode::Conflict,
        "记录更新冲突，请重试",
    ))
}
