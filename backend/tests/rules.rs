//! 使用无害标记验证规则与归属
use codex_proxy_content_guard::{Decision, Guard, Policy, Rule, defaults};

fn example() -> Policy {
    let mut policy = defaults();
    policy.rules = [
        ("keyword", "bluebird"),
        ("keyword", "白云"),
        ("keyword", "a+b"),
        ("group", "mint|plum"),
        ("regex", "^demo[0-9]+$"),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (kind, value))| Rule {
        id: i.to_string(),
        category: "demo".into(),
        kind: kind.into(),
        value: value.into(),
        enabled: true,
    })
    .collect();
    policy
}
#[test]
fn only_current_input_counts() {
    Guard::new(defaults()).unwrap();
    let guard = Guard::new(example()).unwrap();
    for (body, source) in [
        (r#"{"input":"ＢｌｕｅＢｉｒｄ"}"#, "input"),
        (r#"{"input":"blue\u200bbird"}"#, "input"),
        (r#"{"input":"a+b"}"#, "input"),
        (
            r#"{"input":[{"type":"input_text","text":"demo42"}]}"#,
            "input",
        ),
        (
            r#"{"messages":[{"role":"user","content":"白 云"}]}"#,
            "messages",
        ),
        (
            r#"{"messages":[{"role":"user","content":[{"type":"text","text":"mint"},{"type":"text","text":"plum"}]}]}"#,
            "messages",
        ),
        (
            r#"{"input":[{"role":"user","content":[{"type":"input_text","text":"blue"},{"type":"input_image","image_url":"ok"},{"type":"input_text","text":"bird"}]}]}"#,
            "input",
        ),
        (
            r#"{"contents":[{"role":"user","parts":[{"text":"bluebird"},{"inlineData":{"data":"ok"}}]}]}"#,
            "contents",
        ),
        (r#"{"prompt":"bluebird"}"#, "prompt"),
        (
            r#"{"input":[{"role":"user","content":"bluebird"},{"role":"user","content":"today"}]}"#,
            "input",
        ),
        (
            r#"{"messages":[{"role":"user","content":"bluebird"},{"role":"user","content":"today"}]}"#,
            "messages",
        ),
        (
            r#"{"contents":[{"parts":[{"text":"bluebird"}]},{"role":"user","parts":[{"text":"today"}]}]}"#,
            "contents",
        ),
        (
            r#"{"input":[{"type":"input_text","text":"bluebird"},{"type":"input_text","text":"today"}]}"#,
            "input",
        ),
        (
            r#"{"messages":[{"role":"user","content":[{"type":"tool_result","content":"ok"},{"type":"text","text":"bluebird"}]}]}"#,
            "messages",
        ),
    ] {
        assert!(
            matches!(guard.inspect(body.as_bytes(),""), Decision::Block(_,_,v) if v==source),
            "{body}"
        );
    }
    let search = br#"{"commands":{"search_query":[{"q":"ok"},{"q":"bluebird"}]}}"#;
    assert!(matches!(
        guard.inspect(search, "/v1/alpha/search"),
        Decision::Block(_, _, "search")
    ));
    assert!(matches!(
        guard.inspect(
            br#"{"commands":{"search_query":[{"q":"blue"},{"q":"bird"}]}}"#,
            "/v1/alpha/search"
        ),
        Decision::Allow
    ));
}

#[test]
fn ignore_history_tools_metadata_and_attachments() {
    let guard = Guard::new(example()).unwrap();
    for body in [
        r#"{"input":"hello","instructions":"bluebird","metadata":{"value":"bluebird"},"tools":[{"name":"bluebird"}]}"#,
        r#"{"input":[{"role":"user","content":"bluebird"},{"role":"assistant","content":"bluebird"},{"role":"user","content":"hello"}]}"#,
        r#"{"messages":[{"role":"user","content":"bluebird"},{"role":"tool","content":"bluebird"}]}"#,
        r#"{"input":[{"role":"user","content":"bluebird"},{"type":"function_call_output","output":"bluebird"}]}"#,
        r#"{"messages":[{"role":"user","content":[{"type":"tool_result","content":"bluebird"},{"type":"image","source":{"data":"bluebird"}}]}]}"#,
        r#"{"input":[{"role":"user","content":[{"type":"input_file","file_id":"bluebird"},{"type":"input_text","text":"ok"}]}]}"#,
        r#"{"contents":[{"role":"user","parts":[{"thought":true,"text":"bluebird"},{"functionResponse":{"text":"bluebird"}},{"text":"hello"}]}]}"#,
        r#"{"messages":[{"role":"user","content":"bluebird"},{"role":"user","content":[{"type":"tool_result","content":"ok"}]},{"role":"user","content":"today"}]}"#,
        r#"{"contents":[{"parts":[{"text":"bluebird"}]},{"parts":[{"functionResponse":{}}]}]}"#,
        r#"{"input":"bird","instructions":"blue","prompt":"bluebird"}"#,
        r#"{"messages":[{"role":"user","content":"mint"},{"role":"user","content":"plum"}]}"#,
    ] {
        assert!(
            matches!(guard.inspect(body.as_bytes(), ""), Decision::Allow),
            "{body}"
        );
    }
    for body in ["", "null", "[]", "{"] {
        assert!(matches!(
            guard.inspect(body.as_bytes(), ""),
            Decision::Invalid
        ));
    }
}
#[test]
fn invalid_or_disabled() {
    for s in [" ", "[", ".*"] {
        let mut p = example();
        p.rules[4].value = s.into();
        assert!(Guard::new(p).is_err());
    }
    let mut p = example();
    p.rules[0].enabled = false;
    assert!(Guard::new(p).unwrap().find("bluebird").is_none());
}

#[test]
fn context_handles_groups_regex_and_long_matches() {
    let mut policy = example();
    let group = policy.rules[3].context("plum M int!").unwrap();
    assert_eq!(serde_json::to_value(group).unwrap()["matched"], "M int");
    let regex = &mut policy.rules[4];
    let hit = regex.context("a\ndemo42\nb").unwrap();
    assert_eq!(serde_json::to_value(hit).unwrap()["matched"], "demo42");
    regex.value = ".+".into();
    let hit = regex.context(&"云".repeat(100)).unwrap();
    assert_eq!(
        serde_json::to_value(hit).unwrap()["matched"],
        "云".repeat(80) + "…"
    );
}
