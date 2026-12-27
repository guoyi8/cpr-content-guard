//! 检查请求中的文字，处罚仅依据可归属的本轮输入
use regex::{RegexBuilder, RegexSet, RegexSetBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::HashSet, ops::Range};
use unicode_normalization::UnicodeNormalization;

fn default_capture_context() -> bool {
    true
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default = "default_capture_context", rename = "captureContext")]
    pub capture_context: bool,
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

pub fn compact(text: &str) -> String {
    text.split_whitespace().collect()
}

#[derive(Deserialize, Serialize)]
pub struct Context {
    before: String,
    matched: String,
    after: String,
}

fn expression(kind: &str, part: &str) -> Result<String, &'static str> {
    let word = compact(&normalize(part));
    if word.is_empty() {
        return Err("规则内容不能为空");
    }
    Ok(if kind == "regex" {
        part.to_owned()
    } else {
        regex::escape(&word)
    })
}

impl Rule {
    // 仅对已拦截的规范化输入定位，组合词展示第一项附近的片段
    pub fn context(&self, input: &str) -> Option<Context> {
        let part = if self.kind == "group" {
            self.value.split('|').next()?
        } else {
            &self.value
        };
        let pattern = expression(&self.kind, part).ok()?;
        let regex = RegexBuilder::new(&pattern)
            .case_insensitive(true)
            .multi_line(true)
            .build()
            .ok()?;
        let range = if let Some(hit) = regex.find(input) {
            hit.range()
        } else {
            // 去空白副本中的字节位置需映射回规范化输入，保留片段中的空格和换行
            let folded = compact(input);
            let hit = regex.find(&folded)?;
            let mut chars = input.char_indices().filter(|(_, c)| !c.is_whitespace());
            let (start, _) = chars.nth(folded[..hit.start()].chars().count())?;
            let end = match hit.as_str().chars().count() {
                0 => return None,
                1 => start + hit.len(),
                n => {
                    let (i, c) = chars.nth(n - 2)?;
                    i + c.len_utf8()
                }
            };
            start..end
        };
        if range.is_empty() {
            return None;
        }
        let prefix = &input[..range.start];
        let start = prefix.char_indices().rev().nth(49).map_or(0, |(i, _)| i);
        let mut chars = input[range.clone()].chars();
        let mut matched: String = chars.by_ref().take(80).collect();
        if chars.next().is_some() {
            matched.push('…');
        }
        Some(Context {
            before: prefix[start..].into(),
            matched,
            after: input[range.end..].chars().take(50).collect(),
        })
    }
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
                let expression = expression(&r.kind, part)?;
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
        if let Some(text) = doc.get("input").and_then(Value::as_str) {
            return inspect(text, "input").unwrap_or(Decision::Allow);
        }
        for field in ["input", "messages", "contents"] {
            let Some(items) = doc.get(field) else {
                continue;
            };
            let genai = field == "contents";
            // 只检查末尾连续的用户消息，每条独立匹配，工具回传隔开历史轮次
            for item in items.as_array().into_iter().flatten().rev() {
                if field == "input" && item.get("role").is_none() && item["type"] == "input_text" {
                    let Some(text) = item["text"].as_str() else {
                        break;
                    };
                    if let Some(hit) = inspect(text, field) {
                        return hit;
                    }
                    continue;
                }
                if item["role"] != "user" && !(genai && item.get("role").is_none()) {
                    break;
                }
                let content = &item[if genai { "parts" } else { "content" }];
                if let Some(text) = content.as_str() {
                    if let Some(hit) = inspect(text, field) {
                        return hit;
                    }
                    continue;
                }
                let Some(blocks) = content.as_array() else {
                    break;
                };
                let parts: Vec<_> = blocks
                    .iter()
                    .filter_map(|block| {
                        if genai {
                            if block.get("thought") == Some(&Value::Bool(true))
                                || block.get("functionResponse").is_some()
                            {
                                return None;
                            }
                        } else if !matches!(block.get("type")?.as_str()?, "input_text" | "text") {
                            return None;
                        }
                        block.get("text")?.as_str()
                    })
                    .collect();
                if !parts.is_empty()
                    && let Some(hit) = inspect(&parts.join("\n"), field)
                {
                    return hit;
                }
                if blocks
                    .iter()
                    .any(|b| b["type"] == "tool_result" || b.get("functionResponse").is_some())
                {
                    break;
                }
            }
            return Decision::Allow;
        }
        doc.get("prompt")
            .and_then(Value::as_str)
            .and_then(|text| inspect(text, "prompt"))
            .unwrap_or(Decision::Allow)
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
