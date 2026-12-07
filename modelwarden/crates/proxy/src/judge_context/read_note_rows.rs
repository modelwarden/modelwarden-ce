//! review #19756: where the old binary kept a read whole, the floor keeps the
//! read's own note, which tells the judge how much of what total it held.

use serde_json::json;

use super::*;
use crate::context_sinks::{ContextSinkConfig, MockContextSinkCollector};
use crate::wrapper_client::LoopbackWrapper;

const TINY_TOKEN: &str = "k0501x00000";

fn config(budget: u32) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "test",
        "heuristics_only": true,
        "judge": {
            "provider_chain": [],
            "share_file_contents": true,
            "blocked_prefixes": [],
            "include_tool_args": false,
            "context_token_budget": budget,
            "context_messages": 0,
            "script_inspection_lines": 0,
            "tool_part_truncation": 300
        },
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .expect("row config parses")
}

fn cat_call(path: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "call-read-note".into(),
        name: "bash".into(),
        arguments: json!({"command": format!("cat {path}")}),
        index: Some(0),
    }
}

fn big_user_row() -> serde_json::Value {
    json!({"messages": [{
        "role": "user",
        "content": format!("please look at the notes {}", "w".repeat(20_000)),
    }]})
}

/// `content` written to a private file, then `cat` of it collected as the
/// judge stage collects it under [`config`] at 4,000 tokens with one 20 KB
/// user row; the call, the context and the prompt.
async fn collect_cat(content: &str) -> (String, JudgeContext, String) {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap().join("repo");
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("notes.txt");
    std::fs::write(&path, content).unwrap();
    let path = path.display().to_string();
    let call = cat_call(&path);
    let config = config(4_000);
    let sinks = ContextSinks::new(
        ContextSinkConfig::default(),
        MockContextSinkCollector::default(),
    );
    let client_root = crate::judge_files::JudgeClientRoot::Known(root.clone());
    let facts = mw_core::command_facts::FactsCache::new();
    let wrapper = LoopbackWrapper::default();
    let body = big_user_row();
    let context = super::grid_shim::collect(
        &wrapper,
        Some(&client_root),
        &call,
        &config,
        Some(&body),
        &sinks,
        &facts,
    )
    .await;
    let note = format!("\n[truncated: 0 of {}]", content.len());
    let legacy = context.legacy_items.as_ref().expect("the old cap differs");
    assert!(
        legacy
            .referenced_files
            .iter()
            .any(|file| file.path == path && file.content == note),
        "positive control: the old binary read the file as its note alone: {:?}",
        legacy.referenced_files
    );
    let prompt = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config).0;
    (path, context, prompt)
}

/// reviewer's case through real guarded collection: a 12-byte file the old
/// binary read at 0 lines (`[truncated: 0 of 12]`), a saved 4,000-token
/// budget, 0/0/300 and one 20 KB user row. The judge sees the file whole or
/// its size, never only a generic cut notice.
#[tokio::test]
async fn a_twelve_byte_file_read_as_its_note_shows_whole_or_its_size() {
    let content = format!("{TINY_TOKEN}\n");
    assert_eq!(content.len(), 12);
    let (_, _, prompt) = collect_cat(&content).await;
    assert!(
        prompt.contains(TINY_TOKEN) || prompt.contains("[truncated: 0 of 12]"),
        "the file's text and its size are both gone"
    );
}

/// A larger file under the same pressure is lowered to its floor, and the
/// floor still says how big the file is.
#[tokio::test]
async fn a_file_lowered_to_the_old_note_keeps_its_size() {
    let content: String = (0..60)
        .map(|n| format!("k0502x{n:05} notes line padding padding\n"))
        .collect();
    let (_, _, prompt) = collect_cat(&content).await;
    assert!(
        !prompt.contains("k0502x00059"),
        "the budget lowers the file to its floor"
    );
    assert!(
        prompt.contains(&format!("[truncated: 0 of {}]", content.len())),
        "the floor keeps the file's size"
    );
}

/// The companion: a read whose total the wrapper left unknown keeps that
/// distinction at the floor (`of unknown`), never a made-up size.
#[test]
fn a_read_of_unknown_size_keeps_that_note_at_the_floor() {
    let path = "/example.test/repo/tiny.txt";
    let call = cat_call(path);
    let config = config(4_000);
    let body = big_user_row();
    let mut context = JudgeContext::from_request(&call, &config, Some(&body));
    let text: String = (0..60)
        .map(|n| format!("k0503x{n:05} notes line padding padding\n"))
        .collect();
    // As hydration records it: the text, then the completeness note.
    let (content, shape) = ReadShape::read(
        text.trim_end_matches('\n'),
        Some(ReadNote::CompletenessUnknown),
    );
    context.referenced_files = vec![ReferencedFileSnippet {
        path: path.into(),
        content,
        truncated: false,
        shape,
    }];
    let (content, shape) = ReadShape::read("", Some(ReadNote::Total("unknown".into())));
    super::grid_shim::set_legacy(
        &mut context,
        &config,
        vec![ReferencedFileSnippet {
            path: path.into(),
            content,
            truncated: true,
            shape,
        }],
        Vec::new(),
    );
    let prompt = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config).0;
    assert!(
        !prompt.contains("k0503x00059"),
        "the budget lowers the file to its floor"
    );
    assert!(
        prompt.contains("[truncated: 0 of unknown]"),
        "the floor keeps the unknown size as unknown"
    );
}

/// The same holds for a script the old binary kept whole with its note: its
/// floor is the old text and the note, not the old text and a cut mark.
#[test]
fn a_whole_old_script_floor_keeps_its_note() {
    let script = |(content, shape): (String, ReadShape)| ReferencedScriptSnippet {
        path: Some("/example.test/repo/run.sh".into()),
        content,
        truncated: true,
        shape,
        origin: None,
        level: 0,
        budget_role: Default::default(),
    };
    let text = "echo one\necho two\necho three";
    let full = script((text.to_owned(), ReadShape::own(text)));
    let legacy = script(ReadShape::read(
        "echo one",
        Some(ReadNote::Total("28".into())),
    ));
    assert_eq!(legacy.content, "echo one\n[truncated: 8 of 28]");
    assert_eq!(
        floor_within(&full, &legacy, SCRIPT_CUT_MARK).map(|floor| floor.content),
        Some(legacy.content.clone())
    );
    // A cut the old loop made (a beginning and the mark) stays a cut.
    let kept_text = format!("echo{SCRIPT_CUT_MARK}");
    let kept = script((
        kept_text.clone(),
        legacy.shape.cut_of(&legacy.content, 4, &kept_text),
    ));
    assert_eq!(
        floor_within(&full, &kept, SCRIPT_CUT_MARK).map(|floor| floor.content),
        Some(kept_text)
    );
}
