//! 检查请求中的文字，处罚仅依据可归属的本轮输入
use regex::{RegexSet, RegexSetBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::HashSet, ops::Range};
use unicode_normalization::UnicodeNormalization;

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub rules: Vec<Rule>,
    pub threshold: u32,
    pub window: u32,
    pub duration: u32,
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub category: String,
    pub kind: String,
    pub value: String,
    pub enabled: bool,
}

pub struct Guard {
    pub policy: Policy,
    set: RegexSet,
    ranges: Vec<(usize, Range<usize>)>,
}

pub fn defaults() -> Policy {
    serde_json::from_str(include_str!("../../policy.json")).expect("validated bundled policy")
}

fn normalize(text: &str) -> String {
    text.nfkc().filter(|c| !matches!(c, '\u{00ad}'|'\u{034f}'|'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}')).collect()
}

fn compact(text: &str) -> String {
    text.split_whitespace().collect()
}

pub enum Decision<'a> {
    Allow,
    Invalid,
    Block(&'a Rule, String, &'static str),
}

impl Guard {
    pub fn new(policy: Policy) -> Result<Self, &'static str> {
        if !(1..=20).contains(&policy.threshold)
            || !(1..=1440).contains(&policy.window)
            || !(1..=43200).contains(&policy.duration)
            || policy.rules.len() > 2000
        {
            return Err("请检查处罚阈值、时间范围或规则总数");
        }
        let mut ids = HashSet::new();
        let mut expressions = Vec::new();
        let mut ranges = Vec::new();
        for (i, r) in policy.rules.iter().enumerate() {
            if !ids.insert(&r.id)
                || r.id.is_empty()
                || r.id.len() > 48
                || !r
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
                || r.category.trim().is_empty()
                || r.category.len() > 48
                || r.value.len() > 2048
            {
                return Err("编号重复、格式错误或字段过长");
            }
            let start = expressions.len();
            let parts = match r.kind.as_str() {
                "keyword" | "regex" => vec![r.value.as_str()],
                "group" if r.value.contains('|') => r.value.split('|').collect(),
                _ => return Err("组合词至少需要两个词，以 | 分隔"),
            };
            for part in parts {
                let word = compact(&normalize(part));
                if word.is_empty() {
                    return Err("规则内容不能为空");
                }
                let expression = if r.kind == "regex" {
                    part.to_owned()
                } else {
                    regex::escape(&word)
                };
                if r.enabled {
                    expressions.push(expression);
                } else if r.kind == "regex" {
                    compile(&[expression])?;
                }
            }
            if r.enabled {
                ranges.push((i, start..expressions.len()));
            }
        }
        if expressions.is_empty() {
            return Err("至少启用一条规则");
        }
        Ok(Self {
            set: compile(&expressions)?,
            policy,
            ranges,
        })
    }

    pub fn find(&self, text: &str) -> Option<&Rule> {
        let normal = normalize(text);
        let folded = compact(&normal);
        let a = self.set.matches(&normal);
        let b = (normal != folded).then(|| self.set.matches(&folded));
        if !a.matched_any() && !b.as_ref().is_some_and(|m| m.matched_any()) {
            return None;
        }
        self.ranges
            .iter()
            .find(|(_, range)| {
                range
                    .clone()
                    .all(|i| a.matched(i) || b.as_ref().is_some_and(|h| h.matched(i)))
            })
            .map(|(i, _)| &self.policy.rules[*i])
    }

    pub fn inspect(&self, body: &[u8], endpoint: &str) -> Decision<'_> {
        let Ok(doc @ Value::Object(_)) = serde_json::from_slice(body) else {
            return Decision::Invalid;
        };
        let inspect = |text: &str, source| {
            self.find(text)
                .map(|rule| Decision::Block(rule, normalize(text), source))
        };
        if endpoint == "/v1/alpha/search" {
            return doc
                .pointer("/commands/search_query")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|query| query.get("q")?.as_str())
                .find_map(|q| inspect(q, "search"))
                .unwrap_or(Decision::Allow);
        }
        match current_user(&doc) {
            Some((text, source)) => inspect(&text, source).unwrap_or(Decision::Allow),
            None => Decision::Allow,
        }
    }
}

fn compile(expressions: &[String]) -> Result<RegexSet, &'static str> {
    let set = RegexSetBuilder::new(expressions)
        .case_insensitive(true)
        .multi_line(true)
        .build()
        .map_err(|_| "正则无效或规则集过大")?;
    if set.is_match("") {
        return Err("正则不能匹配空文本");
    }
    Ok(set)
}

// Never search backwards: a tool continuation may carry an old user message.
fn current_user(doc: &Value) -> Option<(String, &'static str)> {
    if let Some(text) = doc.get("input").and_then(Value::as_str) {
        return Some((text.to_owned(), "input"));
    }
    for field in ["input", "messages", "contents"] {
        let Some(items) = doc.get(field) else {
            continue;
        };
        let last = items.as_array()?.last()?;
        if field == "input" && last.get("role").is_none() && last["type"] == "input_text" {
            return last
                .get("text")?
                .as_str()
                .map(|text| (text.to_owned(), "input"));
        }
        let genai = field == "contents";
        match last.get("role").and_then(Value::as_str) {
            Some("user") => (),
            None if genai && last.get("role").is_none() => (),
            _ => return None,
        }
        let content = last.get(if genai { "parts" } else { "content" })?;
        if let Some(text) = content.as_str() {
            return Some((text.to_owned(), field));
        }
        let parts: Vec<_> = content
            .as_array()?
            .iter()
            .filter_map(|block| {
                if genai {
                    if block.get("thought") == Some(&Value::Bool(true)) {
                        return None;
                    }
                } else if !matches!(block.get("type")?.as_str()?, "input_text" | "text") {
                    return None;
                }
                block.get("text")?.as_str()
            })
            .collect();
        return (!parts.is_empty()).then(|| (parts.join("\n"), field));
    }
    doc.get("prompt")?
        .as_str()
        .map(|text| (text.to_owned(), "prompt"))
}
