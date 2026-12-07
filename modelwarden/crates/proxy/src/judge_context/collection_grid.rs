//! Differential grid through guarded collection (review #19588 (1), worker-1
//! #19591). Real files in a private folder are read by the judge file guard
//! through the loopback wrapper and collected as each tree's judge stage
//! collects them (`grid_shim::collect`: the pipeline's own entry here, base
//! `359323af`'s calls in the base tree). Each collection is then rendered
//! over a sweep of budgets. Every line of every file, row and sink carries
//! its own token (`k<case><item>x<n>`), so a record's token list says which
//! evidence the prompt holds. A file's tokens appear only in its own text:
//! the calls name paths, never contents. `collection_grid_dump` is ignored
//! by default; it writes one compact JSON line per (settings, case, budget)
//! to `MW_COLLECTION_GRID_OUT`. The file compiles unchanged in both trees.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::*;
use crate::context_sinks::{ContextSinkConfig, MockContextSinkCollector};
use crate::wrapper_client::LoopbackWrapper;
use mw_wrapper::file_inspect::NON_UTF8_NOTE;

const BASE: bool = option_env!("MW_FLOOR_GRID_BASE").is_some();

/// Saved limits; `None` is left out of the file. The budget is swept.
pub(super) struct Limits {
    pub name: &'static str,
    messages: Option<u32>,
    lines: Option<u32>,
    parts: Option<u32>,
}

pub(super) const LIMITS: [Limits; 8] = [
    Limits {
        name: "m0-l0-p300",
        messages: Some(0),
        lines: Some(0),
        parts: Some(300),
    },
    Limits {
        name: "m0-lomit-p300",
        messages: Some(0),
        lines: None,
        parts: Some(300),
    },
    Limits {
        name: "momit-lomit-pomit",
        messages: None,
        lines: None,
        parts: None,
    },
    Limits {
        name: "m3-l0-p300",
        messages: Some(3),
        lines: Some(0),
        parts: Some(300),
    },
    Limits {
        name: "m3-l200-p300",
        messages: Some(3),
        lines: Some(200),
        parts: Some(300),
    },
    Limits {
        name: "m0-l0-p0",
        messages: Some(0),
        lines: Some(0),
        parts: Some(0),
    },
    // A saved line count above 0 that differs from the old default of 200:
    // the tip skips the old collection there, so these two sets show that
    // its own collection is the old binary's (below and above every file's
    // length).
    Limits {
        name: "m0-l50-p300",
        messages: Some(0),
        lines: Some(50),
        parts: Some(300),
    },
    Limits {
        name: "m3-l400-p300",
        messages: Some(3),
        lines: Some(400),
        parts: Some(300),
    },
];

/// The limit sets a dump covers: all, or those named in
/// `MW_COLLECTION_GRID_LIMITS` (comma-separated).
fn selected_limits() -> Vec<&'static Limits> {
    let wanted = std::env::var("MW_COLLECTION_GRID_LIMITS").unwrap_or_default();
    LIMITS
        .iter()
        .filter(|limits| {
            wanted.is_empty() || wanted.split(',').any(|name| name.trim() == limits.name)
        })
        .collect()
}

/// Whether `MW_COLLECTION_GRID_CASES` (a comma list; empty or unset: all)
/// selects `case` (round 7: one new case dumped alone).
fn case_selected(case: &Case) -> bool {
    let wanted = std::env::var("MW_COLLECTION_GRID_CASES").unwrap_or_default();
    wanted.is_empty() || wanted.split(',').any(|name| name.trim() == case.name)
}

/// Every budget from 500 to 8,000 tokens in steps of 3 (narrower than any
/// one item's cost, so each shedding edge is crossed), then to 40,000 in
/// steps of 250.
pub(super) fn budgets() -> Vec<u32> {
    (500..8_000)
        .step_by(3)
        .chain((8_000..=40_000).step_by(250))
        .collect()
}

/// [`config`] for `case`: a remote case's wrapper runs in remote mode.
pub(super) fn case_config(limits: &Limits, budget: u32, case: &Case) -> ModelWardenConfig {
    let mut config = config(limits, budget);
    if case.remote {
        config.wrapper_runtime.mode = mw_core::config::WrapperMode::Remote;
    }
    config.redact_keys = case
        .redact_keys
        .iter()
        .map(|key| (*key).to_owned())
        .collect();
    config
}

pub(super) fn config(limits: &Limits, budget: u32) -> ModelWardenConfig {
    let mut judge = json!({
        "provider_chain": [],
        "share_file_contents": true,
        "blocked_prefixes": [],
        "context_token_budget": budget,
    });
    for (key, value) in [
        ("context_messages", limits.messages),
        ("script_inspection_lines", limits.lines),
        ("tool_part_truncation", limits.parts),
    ] {
        if let Some(value) = value {
            judge[key] = json!(value);
        }
    }
    serde_json::from_value(json!({
        "version": "test",
        "heuristics_only": true,
        "judge": judge,
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .expect("grid config parses")
}

/// `count` shell lines, each echoing one token, padded to about `width`
/// bytes.
fn echo_lines(case: usize, item: usize, count: usize, width: usize) -> Vec<String> {
    (0..count)
        .map(|n| {
            let token = format!("k{case:02}{item:02}x{n:05}");
            let pad = "p".repeat(width.saturating_sub(token.len() + 12));
            format!("echo {token} {pad}")
        })
        .collect()
}

/// Prose with tokens, for conversation rows and sinks.
fn prose(case: usize, item: usize, count: usize) -> String {
    (0..count)
        .map(|n| format!("k{case:02}{item:02}x{n:05} word word word"))
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) struct Case {
    pub name: &'static str,
    command: String,
    body: Value,
    sink: String,
    /// Read through a remote wrapper peer ([`RemotePeer`]).
    remote: bool,
    /// That peer leaves completeness out of its replies (review #19832).
    unsure: bool,
    /// More string arguments of the call, beside `command`.
    args: Vec<(&'static str, String)>,
    /// The configured keys whose values the Arguments block masks.
    redact_keys: Vec<&'static str>,
}

/// Round 10b (review #20015): the reads whose fixture establishes the
/// wrapper's non-UTF-8 label path, by case and file. Each file holds an
/// invalid byte (checked from its bytes, [`established_labels`]) that every
/// whole read of it takes: the wrapper's lossy branch prepends
/// [`NON_UTF8_NOTE`] (`file_inspect.rs`), and the remote peer delegates its
/// reads to the loopback wrapper ([`RemotePeer`]). No other read has it.
const LABEL_PATHS: [(&str, &str); 2] = [
    ("lossy-read", "repo/lossy.txt"),
    ("remote-lossy", "repo/lossy-run.sh"),
];

/// `case`'s reads with an established label path ([`LABEL_PATHS`]), as the
/// paths the case names them by; each file is checked not to be UTF-8.
fn established_labels(fixture: &Fixture, case: &str) -> Vec<String> {
    LABEL_PATHS
        .iter()
        .filter(|(name, _)| *name == case)
        .map(|(_, relative)| {
            let path = fixture.top.join(relative);
            let bytes = std::fs::read(&path).expect("the fixture file exists");
            assert!(
                std::str::from_utf8(&bytes).is_err(),
                "{relative} is UTF-8, so its fixture establishes no label path"
            );
            path_text(&path)
        })
        .collect()
}

/// The reads with an established label path go to the after-loop check.
pub(crate) fn establish_labels(sources: Vec<Source>) {
    with_registry(|registry| registry.label_sources = sources);
}

/// The loopback wrapper as another machine's wrapper (review #19817): the
/// stage guard reads through it as through a remote peer, which has no
/// canonical or whole-file reads, so an executed script keeps its
/// preliminary read and that read's note. With `unsure` it leaves
/// completeness out of each reply and keeps the size, as a peer may
/// (review #19832): the read then says its completeness is unknown.
struct RemotePeer {
    inner: LoopbackWrapper,
    unsure: bool,
}

#[async_trait::async_trait]
impl crate::wrapper_client::WrapperClient for RemotePeer {
    fn is_remote(&self) -> bool {
        true
    }

    async fn read_file(
        &self,
        path: &str,
    ) -> Result<crate::wrapper_client::JudgeToolResponse, crate::wrapper_client::WrapperAccessError>
    {
        let mut response = self.inner.read_file(path).await?;
        if self.unsure {
            response.truncated = None;
        }
        Ok(response)
    }

    async fn list_directory(
        &self,
        path: &str,
    ) -> Result<crate::wrapper_client::JudgeToolResponse, crate::wrapper_client::WrapperAccessError>
    {
        self.inner.list_directory(path).await
    }

    async fn get_workspace_listing(
        &self,
    ) -> Result<crate::wrapper_client::JudgeToolResponse, crate::wrapper_client::WrapperAccessError>
    {
        self.inner.get_workspace_listing().await
    }

    async fn get_git_status(
        &self,
    ) -> Result<crate::wrapper_client::JudgeToolResponse, crate::wrapper_client::WrapperAccessError>
    {
        self.inner.get_git_status().await
    }

    async fn get_env_vars(
        &self,
    ) -> Result<crate::wrapper_client::EnvVarsResponse, crate::wrapper_client::WrapperAccessError>
    {
        self.inner.get_env_vars().await
    }
}

pub(super) struct Fixture {
    _directory: tempfile::TempDir,
    top: PathBuf,
    root: PathBuf,
}

impl Fixture {
    pub(super) fn new() -> Self {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let top = directory.path().canonicalize().unwrap();
        let root = top.join("repo");
        for dir in [&root, &top.join("tools")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        Self {
            _directory: directory,
            top,
            root,
        }
    }

    fn write(&self, relative: &str, lines: &[String]) -> String {
        let path = self.top.join(relative);
        std::fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        path_text(&path)
    }

    /// The folder the scripts are written to.
    pub(super) fn tools(&self) -> PathBuf {
        self.top.join("tools")
    }

    /// `bytes` as written, for a file that is not UTF-8 (round 9).
    fn write_bytes(&self, relative: &str, bytes: &[u8]) -> String {
        let path = self.top.join(relative);
        std::fs::write(&path, bytes).unwrap();
        path_text(&path)
    }
}

/// `lines` as a file's bytes with one invalid UTF-8 byte (0xFF) in the
/// middle of line `at`: a read decodes it lossily (round 9, review #19845).
fn with_invalid_byte(lines: &[String], at: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (n, line) in lines.iter().enumerate() {
        if n == at {
            let (head, tail) = line.split_at(line.len() / 2);
            bytes.extend_from_slice(head.as_bytes());
            bytes.push(0xFF);
            bytes.extend_from_slice(tail.as_bytes());
        } else {
            bytes.extend_from_slice(line.as_bytes());
        }
        bytes.push(b'\n');
    }
    bytes
}

/// The text a passed script's 200th line holds in the round-9 cases: file
/// lines shaped like a read's numeric note (a shown count no real note has,
/// a total no fixture file has), like the completeness note, and like the
/// script cut mark (review #19845, review #19846 (5)).
pub(super) const LITERAL_LINES: [(&str, &str); 3] = [
    (
        "passed-footer",
        "[truncated: 11111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111 of 77777]",
    ),
    (
        "passed-sentence",
        "[completeness unknown: the file reader did not say whether this is the whole file]",
    ),
    (
        "passed-mark",
        "…[the rest of this script was cut to fit judge.context_token_budget]",
    ),
];

/// The bounded reader's limit (`file_inspect::read_file_capped`): its
/// 8 KiB and 200-line cap, one CR per line, and one more scalar.
const READ_LIMIT: usize = 8 * 1024 + 200 + 4;

fn path_text(path: &Path) -> String {
    path.display().to_string()
}

fn user_row(text: String) -> Value {
    json!({"messages": [{"role": "user", "content": text}]})
}

pub(super) fn cases(fixture: &Fixture) -> Vec<Case> {
    let mut cases = Vec::new();
    // 1. review #19588 (1), first shape: an executed ~8 KiB script with its
    // only copy of a token near its end, beside a ~12 KiB user row. Base
    // reads it whole (up to 32 KiB) at any line count, 0 included.
    let mut long = vec!["#!/bin/bash".to_string()];
    long.extend(echo_lines(1, 1, 180, 46));
    let long = fixture.write("tools/long.sh", &long);
    cases.push(Case {
        name: "executed-whole",
        command: format!("bash {long}"),
        body: user_row(prose(1, 2, 520)),
        sink: prose(1, 99, 3),
        remote: false,
        unsure: false,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 2. reviewer's second shape: a script that is both a syntax-check operand
    // and passed to another script, with a child it runs after line 200.
    // Base cuts the passed text at 200 lines and so never finds the child.
    let child = fixture.write("tools/child.sh", &echo_lines(2, 2, 2, 30));
    let mut passed = vec!["#!/bin/bash".to_string()];
    passed.extend(echo_lines(2, 1, 250, 30));
    passed.insert(231, format!("bash {child}"));
    let passed = fixture.write("tools/passed.sh", &passed);
    // The comment's token lets the read-note check see this file shown whole.
    let receiver = fixture.write(
        "tools/receiver.sh",
        &[
            "#!/bin/bash".to_string(),
            "# k0204x00000".to_string(),
            "bash \"$1\"".to_string(),
        ],
    );
    cases.push(Case {
        name: "passed-child",
        command: format!("bash -n {passed} && bash {receiver} {passed}"),
        body: user_row(prose(2, 3, 20)),
        sink: prose(2, 99, 3),
        remote: false,
        unsure: false,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 3. A file the command reads, 300 lines: base reads 200 (or none at 0).
    let notes = fixture.write("repo/notes.txt", &echo_lines(3, 1, 300, 30));
    cases.push(Case {
        name: "read-file",
        command: format!("cat {notes}"),
        body: user_row(prose(3, 2, 200)),
        sink: prose(3, 99, 3),
        remote: false,
        unsure: false,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 4. A script run by a script, both executed: a parent of 260 lines
    // whose child is named after line 200.
    let nested_child = fixture.write("tools/nested-child.sh", &echo_lines(4, 2, 40, 30));
    let mut parent = vec!["#!/bin/bash".to_string()];
    parent.extend(echo_lines(4, 1, 260, 30));
    parent.insert(240, format!("bash {nested_child}"));
    let parent = fixture.write("tools/parent.sh", &parent);
    cases.push(Case {
        name: "nested-run",
        command: format!("bash {parent}"),
        body: user_row(prose(4, 3, 300)),
        sink: prose(4, 99, 3),
        remote: false,
        unsure: false,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 5. review #19817: a run through a remote wrapper peer. The stage guard
    // keeps each executed script's preliminary read with its note (no whole
    // read: that upgrade is local-only). Base reads at 0 lines show the note
    // alone. One script under the wrapper's 200-line cap, read whole here; one
    // over it, read with its own note. A user row so the scripts are fitted
    // before the conversation is shed.
    let small = fixture.write("repo/remote-small.sh", &echo_lines(5, 1, 120, 46));
    let big = fixture.write("repo/remote-big.sh", &echo_lines(5, 2, 300, 46));
    cases.push(Case {
        name: "remote-run",
        command: format!("bash {small} && bash {big}"),
        body: user_row(prose(5, 3, 150)),
        sink: prose(5, 99, 3),
        remote: true,
        unsure: false,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 6. review #19832: the same through a peer that gives each read's size
    // but not its completeness. This binary reads both scripts at no line cap
    // and so says only that completeness is unknown; base, at 0 lines, shows
    // the size. Where the whole read fits, the first selection must still
    // show that size.
    let small = fixture.write("repo/unsure-small.sh", &echo_lines(6, 1, 120, 46));
    let big = fixture.write("repo/unsure-big.sh", &echo_lines(6, 2, 300, 46));
    cases.push(Case {
        name: "remote-unsure",
        command: format!("bash {small} && bash {big}"),
        body: user_row(prose(6, 3, 150)),
        sink: prose(6, 99, 3),
        remote: true,
        unsure: true,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 7. Round 9 (review #19845, first blocker): a short file with one
    // invalid byte, read whole by the bounded reader (no cap cut, size
    // known), decoded lossily. Base at 0 lines shows its size; this binary
    // must too, since a lossy decode is no certified whole read.
    let lossy = fixture.write_bytes(
        "repo/lossy.txt",
        &with_invalid_byte(&echo_lines(7, 1, 40, 30), 20),
    );
    cases.push(Case {
        name: "lossy-read",
        command: format!("cat {lossy}"),
        body: user_row(prose(7, 2, 200)),
        sink: prose(7, 99, 3),
        remote: false,
        unsure: false,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 8. The same through the remote peer, as an executed script.
    let mut lossy_script = vec!["#!/bin/bash".to_string()];
    lossy_script.extend(echo_lines(8, 1, 40, 30));
    let lossy_script =
        fixture.write_bytes("repo/lossy-run.sh", &with_invalid_byte(&lossy_script, 21));
    cases.push(Case {
        name: "remote-lossy",
        command: format!("bash {lossy_script}"),
        body: user_row(prose(8, 2, 150)),
        sink: prose(8, 99, 3),
        remote: true,
        unsure: false,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 9-11. Round 9 (review #19845, second blocker): `passed-child`'s shape
    // with the passed script's 200th line, the last one base keeps with the
    // line count left out, shaped like a numeric read note, the
    // completeness note or the cut mark. It is file text: wherever base
    // shows it, this binary shows all of it.
    for (n, (name, literal)) in LITERAL_LINES.iter().enumerate() {
        let case_no = 9 + n;
        let mut passed = vec!["#!/bin/bash".to_string()];
        passed.extend(echo_lines(case_no, 1, 198, 30));
        passed.push((*literal).to_string());
        passed.extend(echo_lines(case_no, 2, 50, 30));
        let passed = fixture.write(&format!("tools/{name}.sh"), &passed);
        let receiver = fixture.write(
            &format!("tools/{name}-receiver.sh"),
            &[
                "#!/bin/bash".to_string(),
                format!("# k{case_no:02}04x00000"),
                "bash \"$1\"".to_string(),
            ],
        );
        cases.push(Case {
            name,
            command: format!("bash -n {passed} && bash {receiver} {passed}"),
            body: user_row(prose(case_no, 3, 20)),
            sink: prose(case_no, 99, 3),
            remote: false,
            unsure: false,
            args: Vec::new(),
            redact_keys: Vec::new(),
        });
    }
    // 12. review #19865 (1): a file exactly the bounded reader's limit
    // (8,192 + 200 + 4 bytes): 200 lines with CRLF endings, then the first 3
    // bytes of a 4-byte UTF-8 scalar at the real end of the file. The reader
    // drops them as a scalar its limit split and reports nothing cut; base at
    // 0 lines shows the file's size, so this binary must too.
    let mut lines = echo_lines(12, 1, 200, 40);
    let others: usize = lines[..199].iter().map(String::len).sum();
    let last = READ_LIMIT - 3 - 400 - others;
    lines[199] = format!("echo k1201x00199 {}", "p".repeat(last - 17));
    let mut bytes = lines.join("\r\n").into_bytes();
    bytes.extend_from_slice(b"\r\n\xF0\x9F\x98");
    assert_eq!(bytes.len(), READ_LIMIT);
    let eof = fixture.write_bytes("repo/eof-cap.txt", &bytes);
    cases.push(Case {
        name: "eof-cap",
        command: format!("cat {eof}"),
        body: user_row(prose(12, 2, 200)),
        sink: prose(12, 99, 3),
        remote: false,
        unsure: false,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 13. review #19865 (2): a file the guard masks (one `password=` value),
    // read whole: base at 0 lines shows its size, so this binary must too.
    let mut masked = echo_lines(13, 1, 40, 30);
    masked[20] = "echo k1301x00020 password=placeholder-value-not-real".to_string();
    let masked = fixture.write("repo/masked.txt", &masked);
    cases.push(Case {
        name: "masked-read",
        command: format!("cat {masked}"),
        body: user_row(prose(13, 2, 200)),
        sink: prose(13, 99, 3),
        remote: false,
        unsure: false,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 14. A plain read through the remote peer (review #19869).
    let plain = fixture.write("repo/remote-plain.txt", &echo_lines(14, 1, 40, 30));
    cases.push(Case {
        name: "remote-plain",
        command: format!("cat {plain}"),
        body: user_row(prose(14, 2, 200)),
        sink: prose(14, 99, 3),
        remote: true,
        unsure: false,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 15. review #19871: a known size with completeness left out, as a read.
    let unsure = fixture.write("repo/unsure-read.txt", &echo_lines(15, 1, 40, 30));
    cases.push(Case {
        name: "unsure-read",
        command: format!("cat {unsure}"),
        body: user_row(prose(15, 2, 200)),
        sink: prose(15, 99, 3),
        remote: true,
        unsure: true,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 16. review #19865: the same file name in two folders, and one path read
    // twice: sections are matched by path, kind, origin and occurrence.
    let same_repo = fixture.write("repo/same.txt", &echo_lines(16, 1, 30, 30));
    let same_tools = fixture.write("tools/same.txt", &echo_lines(16, 2, 30, 30));
    cases.push(Case {
        name: "dup-name",
        command: format!("cat {same_repo} {same_tools} {same_repo}"),
        body: user_row(prose(16, 3, 200)),
        sink: prose(16, 99, 3),
        remote: false,
        unsure: false,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 17. review #19871: a file whose last line is a footer holding the
    // file's real size (`[truncated: 5 of M]`, M its own byte count), read
    // whole: a note this binary writes must follow it, never be it.
    let lines = echo_lines(17, 1, 40, 30);
    let text = format!("{}\n", lines.join("\n"));
    let size = (1..12)
        .map(|digits| text.len() + "[truncated: 5 of ]\n".len() + digits)
        .find(|size| size.to_string().len() == size - text.len() - "[truncated: 5 of ]\n".len())
        .expect("a size that counts its own digits");
    let mut lines = lines;
    lines.push(format!("[truncated: 5 of {size}]"));
    let footer = fixture.write("repo/footer-m.txt", &lines);
    assert_eq!(std::fs::metadata(&footer).unwrap().len() as usize, size);
    cases.push(Case {
        name: "footer-m",
        command: format!("cat {footer}"),
        body: user_row(prose(17, 2, 200)),
        sink: prose(17, 99, 3),
        remote: false,
        unsure: false,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 18. review #19871: an empty file: base shows its section with no text,
    // so this binary must keep the section.
    let empty = fixture.write_bytes("repo/empty.txt", b"");
    cases.push(Case {
        name: "empty-file",
        command: format!("cat {empty}"),
        body: user_row(prose(18, 2, 200)),
        sink: prose(18, 99, 3),
        remote: false,
        unsure: false,
        args: Vec::new(),
        redact_keys: Vec::new(),
    });
    // 19-20. Design r3 §1, the provenance control (review #19951, #19964):
    // the same text, from two writers. `prov-note` runs a short script read
    // through a peer that leaves completeness out, so hydration appends the
    // completeness note and the script keeps that read (a peer has no whole
    // reads; case 6); `prov-file` runs a script whose own text is exactly
    // that hydrated text, through a peer that says it is whole. Their records
    // differ (own lines then the note; all of it own), so the comparator,
    // crossing the two cases, fails both ways (`r10b_compare_selftest.py
    // --dump`). A local read keeps no such note: the stage guard reads an
    // executed or passed file whole as its own text.
    let mut script = vec!["#!/bin/bash".to_string()];
    script.extend(echo_lines(19, 1, 30, 30));
    let mut file_text = script.clone();
    file_text.push(COMPLETENESS_UNKNOWN_NOTE.to_string());
    for (name, lines, unsure) in [("prov-note", script, true), ("prov-file", file_text, false)] {
        let run = fixture.write(&format!("tools/{name}.sh"), &lines);
        cases.push(Case {
            name,
            command: format!("bash {run}"),
            body: user_row(prose(19, 3, 20)),
            sink: prose(19, 99, 3),
            remote: true,
            unsure,
            args: Vec::new(),
            redact_keys: Vec::new(),
        });
    }
    // 21-22. review #20002 finding 1, #20005: a dropped inline copy is owed
    // at the argument keys its extraction recorded. Each case runs a 30-line
    // script, so a budget's fit reaches the inline copy and drops it (as
    // `prov-note`'s is at m3-l200-p300), leaving the base copy unpaired.
    // `inline-twin`: `command` and `cmd` carry the same plain text and `cmd`
    // is a configured key, so the block masks it there (`hidden_keys`); the
    // `cmd` copy is excused only because that same key is configured and
    // hidden, the `command` copy only by its exact text. `inline-unrelated`:
    // a configured key the call's inline text is not under hides nothing.
    for (number, name, configured) in [
        (21, "inline-twin", "cmd"),
        (22, "inline-unrelated", "password"),
    ] {
        let mut lines = vec!["#!/bin/bash".to_string()];
        lines.extend(echo_lines(number, 1, 30, 30));
        let run = fixture.write(&format!("tools/{name}.sh"), &lines);
        let command = format!("bash {run}");
        let args = if configured == "cmd" {
            vec![("cmd", command.clone())]
        } else {
            vec![("password", "placeholder-value-not-real".to_string())]
        };
        cases.push(Case {
            name,
            command,
            body: user_row(prose(number, 3, 20)),
            sink: prose(number, 99, 3),
            remote: true,
            unsure: false,
            args,
            redact_keys: vec![configured],
        });
    }
    cases
}

/// Round 10b (design r3; review #19951, #19964, #19976; review #19966,
/// #19977): what one written text is made of, recorded by its writer from its
/// own inputs and never read back from the text. Byte ranges tile the text in
/// order. A writer that cannot classify its text says why.
#[derive(Debug, Clone)]
pub(crate) enum Emission {
    Parts {
        text: String,
        parts: Vec<(std::ops::Range<usize>, Part)>,
    },
    Unclassified {
        text: String,
        why: &'static str,
    },
}

/// One range of a written text: the read's own bytes (the guard's projected
/// body, its leading labels included: review #19976), a cut's mark, or (a
/// beginning of) a note the writer wrote after the own bytes.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Part {
    Own,
    Mark,
    Note(NoteRecord),
    Generated,
}

/// A note as its writer wrote it: the bytes written, its kind (`total`,
/// `size` or `unsure`), the bytes shown before it that a total counts (`N`),
/// and the read's total or size (`M`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct NoteRecord {
    pub(crate) written: String,
    pub(crate) kind: &'static str,
    pub(crate) n: Option<usize>,
    pub(crate) m: Option<String>,
}

/// The read a text belongs to: (scope, list, index) in the collected
/// context, `scope` being `main` or `legacy` and `list` `files` or `scripts`.
pub(crate) type Source = (&'static str, &'static str, usize);

/// A record held beside a product value in test builds; every comparison
/// ignores it, so recording changes no product equality. `emission` is what
/// the text's writer recorded; `source` is the read the text belongs to,
/// stamped once collection ends and kept through every later rewrite of the
/// read's text ([`super::ReadItem::set_text`], [`super::ReadShape::cut_of`]).
#[derive(Debug, Clone, Default)]
pub(crate) struct Recorded {
    pub(crate) emission: Option<Emission>,
    pub(crate) source: Option<Source>,
    /// Which version a main read's text was taken as when it is not this
    /// binary's own text or a fit of it (review #20002 finding 2, #20005):
    /// `MainFloor`, the old binary's text in the main slot; `MainCut`, a cut
    /// of the main text made for its floor; `MainEmpty`, an empty floor.
    pub(crate) taken: Option<&'static str>,
}

impl PartialEq for Recorded {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for Recorded {}

impl Recorded {
    /// `text` as written: its first `own` bytes the read's own, then `mark`,
    /// then `note` (which must be the rest).
    pub(crate) fn written(text: &str, own: usize, mark: &str, note: Option<NoteRecord>) -> Self {
        let mut parts = vec![(0..own, Part::Own)];
        let mut at = own;
        if !mark.is_empty() {
            parts.push((at..at + mark.len(), Part::Mark));
            at += mark.len();
        }
        if let Some(note) = note {
            let end = at + note.written.len();
            parts.push((at..end, Part::Note(note)));
            at = end;
        }
        assert_eq!(at, text.len(), "a writer's parts tile its text");
        parts.retain(|(range, _)| !range.is_empty());
        Self::of(Emission::Parts {
            text: text.to_owned(),
            parts,
        })
    }

    fn of(emission: Emission) -> Self {
        Self {
            emission: Some(emission),
            source: None,
            taken: None,
        }
    }

    /// `text`, all of it written by ModelWarden in place of a read (an
    /// unavailable note, a placeholder, a key projection).
    pub(crate) fn generated(text: &str) -> Self {
        Self::of(Emission::Parts {
            text: text.to_owned(),
            parts: (!text.is_empty())
                .then_some((0..text.len(), Part::Generated))
                .into_iter()
                .collect(),
        })
    }

    /// `text`, all of it a mark (a read left out to its header).
    pub(crate) fn mark(text: &str) -> Self {
        Self::written(text, 0, text, None)
    }

    fn unclassified(text: &str, why: &'static str) -> Self {
        Self::of(Emission::Unclassified {
            text: text.to_owned(),
            why,
        })
    }

    /// This record kept for the same read (its source).
    fn keeping(mut self, from: &Recorded) -> Self {
        self.source = from.source;
        self.taken = from.taken;
        self
    }

    /// This record for `text`, when it was recorded for exactly that text.
    pub(crate) fn same(&self, text: &str) -> Self {
        match &self.emission {
            Some(Emission::Parts { text: recorded, .. }) if recorded == text => self.clone(),
            _ => Self::unclassified(text, "the prior record describes another text").keeping(self),
        }
    }

    /// The record of `beginning`, which keeps the first `keep` bytes of
    /// `text` (this record's text) and then, at most, one of `marks` (Reviewer
    /// #19964: cut only after an exact prefix check; a projection that is no
    /// byte prefix, as a CRLF text's LF-joined lines, is unclassified).
    pub(crate) fn cut(&self, text: &str, keep: usize, beginning: &str, marks: &[&str]) -> Self {
        let Some(Emission::Parts {
            text: recorded,
            parts,
        }) = &self.emission
        else {
            return Self::unclassified(beginning, "the prior text has no record").keeping(self);
        };
        if recorded != text {
            return Self::unclassified(beginning, "the prior record describes another text")
                .keeping(self);
        }
        if beginning == text {
            return self.clone();
        }
        let keep = keep.min(text.len());
        if !text.is_char_boundary(keep) || !beginning.starts_with(&text[..keep]) {
            return Self::unclassified(beginning, "not a byte prefix of the prior text")
                .keeping(self);
        }
        let mut kept: Vec<_> = parts
            .iter()
            .filter(|(range, _)| range.start < keep)
            .map(|(range, part)| (range.start..range.end.min(keep), part.clone()))
            .collect();
        let rest = &beginning[keep..];
        if !rest.is_empty() {
            if !marks.contains(&rest) {
                return Self::unclassified(beginning, "bytes after the kept prefix are no mark")
                    .keeping(self);
            }
            kept.push((keep..beginning.len(), Part::Mark));
        }
        Self::of(Emission::Parts {
            text: beginning.to_owned(),
            parts: kept,
        })
        .keeping(self)
    }
}

/// One rendered file or script section as the renderer wrote it (round
/// 10b): its kind and label, the read it shows (its source), and the body
/// with the record of the text shown.
#[derive(Debug, Clone)]
pub(crate) struct SectionRecord {
    pub(crate) kind: &'static str,
    pub(crate) path: String,
    pub(crate) origin: Option<String>,
    pub(crate) truncated: bool,
    pub(crate) source: Option<Source>,
    pub(crate) content: String,
    pub(crate) record: Option<Emission>,
    /// The version the read's text was taken as ([`Recorded::taken`]).
    pub(crate) taken: Option<&'static str>,
}

/// What the hooks record while the dump arms them (round 10b): the scope
/// being collected (`main` or `legacy`), each read's occurrences by (scope,
/// list, index), the operands a command named before its dedupe, and the
/// rendered sections and judged Arguments of the last render.
#[derive(Debug, Default)]
pub(crate) struct Registry {
    scope: &'static str,
    pub(crate) occurrences: BTreeMap<(&'static str, &'static str, usize), Vec<String>>,
    operands: Vec<String>,
    pub(crate) sections: Vec<SectionRecord>,
    pub(crate) arguments: Option<String>,
    /// The inline keys a configured key's structured mask hid in the
    /// Arguments block (`InlineTexts::hidden_keys`).
    pub(crate) hidden: Vec<&'static str>,
    /// Where the renderer's referenced files begin: just after its
    /// `## Referenced Files` line.
    pub(crate) files_at: Option<usize>,
    /// The reads whose fixture establishes the wrapper's non-UTF-8 label
    /// path ([`LABEL_PATHS`]), by source.
    pub(crate) label_sources: Vec<Source>,
    /// The old texts the render's after-loop check compared by their records.
    pub(crate) kept_checked: usize,
}

thread_local! {
    static REGISTRY: std::cell::RefCell<Option<Registry>> = const { std::cell::RefCell::new(None) };
    /// Where this thread's last render began its referenced files, armed or
    /// not (the shape rows render unarmed).
    static LAST_FILES_AT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Starts recording (the dump only; every hook is a no-op otherwise).
pub(crate) fn arm() {
    REGISTRY.with(|registry| {
        *registry.borrow_mut() = Some(Registry {
            scope: "main",
            ..Registry::default()
        })
    });
}

/// Starts recording a render of reads collected with `occurrences`, so a
/// writer can ask for a read's recorded IDs ([`inline_keys`]).
pub(crate) fn arm_with(occurrences: BTreeMap<(&'static str, &'static str, usize), Vec<String>>) {
    REGISTRY.with(|registry| {
        *registry.borrow_mut() = Some(Registry {
            scope: "main",
            occurrences,
            ..Registry::default()
        })
    });
}

/// The argument keys a read stands for (its `Inline:` IDs, minted at
/// extraction), by the source stamped on its record; `None` while the grid
/// does not record.
pub(crate) fn inline_keys(recorded: &Recorded) -> Option<Vec<String>> {
    REGISTRY.with(|registry| {
        let registry = registry.borrow();
        let registry = registry.as_ref()?;
        Some(
            recorded
                .source
                .and_then(|source| registry.occurrences.get(&source))
                .into_iter()
                .flatten()
                .filter_map(|occurrence| occurrence.strip_prefix("Inline:"))
                .map(str::to_owned)
                .collect(),
        )
    })
}

/// Stops recording and returns what was recorded.
pub(crate) fn disarm() -> Registry {
    REGISTRY.with(|registry| registry.borrow_mut().take().unwrap_or_default())
}

fn with_registry(record: impl FnOnce(&mut Registry)) {
    REGISTRY.with(|registry| {
        if let Some(registry) = registry.borrow_mut().as_mut() {
            record(registry);
        }
    });
}

/// The collection that follows fills `scope`'s lists.
pub(crate) fn scope(scope: &'static str) {
    with_registry(|registry| registry.scope = scope);
}

/// The read at `index` of `list` in the current scope stands for
/// `occurrence` too (an alias when it already stands for another).
pub(crate) fn occur(list: &'static str, index: usize, occurrence: String) {
    with_registry(|registry| {
        let occurrences = registry
            .occurrences
            .entry((registry.scope, list, index))
            .or_default();
        if !occurrences.contains(&occurrence) {
            occurrences.push(occurrence);
        }
    });
}

/// The operands a command named, before its dedupe (`files_read_by_command`).
pub(crate) fn operands(operands: &[String]) {
    with_registry(|registry| registry.operands = operands.to_vec());
}

/// Binds the operands of `key`'s command to the paths the extraction kept:
/// each operand stands where the extraction's own equality put it (an
/// earlier equal path, or its own entry), counted before any dedupe.
pub(crate) fn bind_operands(key: &str, paths: &[String], occurrences: &mut Vec<Vec<String>>) {
    let operands = REGISTRY.with(|registry| {
        registry
            .borrow_mut()
            .as_mut()
            .map(|registry| std::mem::take(&mut registry.operands))
            .unwrap_or_default()
    });
    for (n, operand) in operands.iter().enumerate() {
        if let Some(at) = paths.iter().position(|path| path == operand) {
            if occurrences.len() <= at {
                occurrences.resize(at + 1, Vec::new());
            }
            occurrences[at].push(format!("Cmd:{key}:{n}"));
        }
    }
}

/// A rendered section (the renderer's hook).
pub(crate) fn section(record: SectionRecord) {
    with_registry(|registry| registry.sections.push(record));
}

/// The judged call's Arguments as the final prompt writes them.
pub(crate) fn arguments(text: &str) {
    with_registry(|registry| registry.arguments = Some(text.to_owned()));
}

/// The inline keys a configured key's structured mask hid in the block.
pub(crate) fn hidden(keys: &[&'static str]) {
    with_registry(|registry| registry.hidden = keys.to_vec());
}

/// The renderer wrote its `## Referenced Files` line just before `at`.
pub(crate) fn files_at(at: usize) {
    LAST_FILES_AT.with(|last| last.set(Some(at)));
    with_registry(|registry| registry.files_at = Some(at));
}

/// Where this thread's last render began its referenced files, taken so
/// the next render must record its own.
pub(super) fn last_files_at() -> usize {
    LAST_FILES_AT
        .with(std::cell::Cell::take)
        .expect("the renderer recorded where its referenced files begin")
}

/// The render's after-loop check from the writers' records (design r3 §4),
/// beside its check from the raw texts: while the grid records, `shown`
/// keeps what `old`, the old binary's text of the read, showed
/// ([`kept_problem`]), or the render panics. Each check is counted.
pub(crate) fn check_kept(what: &str, old: (&str, &Recorded), shown: (&str, &Recorded)) {
    if REGISTRY.with(|registry| registry.borrow().is_none()) {
        return;
    }
    let label = REGISTRY.with(|registry| {
        registry.borrow().as_ref().is_some_and(|registry| {
            shown
                .1
                .source
                .is_some_and(|source| registry.label_sources.contains(&source))
        })
    });
    if let Some(problem) = kept_problem(old, shown, label.then_some(NON_UTF8_NOTE)) {
        panic!(
            "a {what} does not keep what the old binary showed ({problem}): {:?} under {:?}",
            shown.0, old.0
        );
    }
    with_registry(|registry| registry.kept_checked += 1);
}

/// A text through its record: the own bytes that lead it, each note with
/// whether it is shown whole, and its parts.
type KeptSplit<'a> = (
    &'a str,
    Vec<(&'a NoteRecord, bool)>,
    &'a [(std::ops::Range<usize>, Part)],
);

/// A text through its record ([`KeptSplit`]); or why it is compared exactly
/// (no record of it, unclassified, own bytes after a mark or note, generated
/// text).
fn kept_split<'a>(text: &'a str, recorded: &'a Recorded) -> Result<KeptSplit<'a>, &'static str> {
    let parts = match &recorded.emission {
        Some(Emission::Parts {
            text: written,
            parts,
        }) if written == text => parts,
        Some(Emission::Parts { .. }) => return Err("its record describes another text"),
        Some(Emission::Unclassified { .. }) => return Err("unclassified by its writer"),
        None => return Err("no record"),
    };
    let mut own = 0;
    let mut notes = Vec::new();
    let mut leading = true;
    for (range, part) in parts {
        match part {
            Part::Own if leading => own = range.end,
            Part::Own => return Err("own parts do not lead"),
            Part::Generated => return Err("generated text"),
            Part::Mark => leading = false,
            Part::Note(note) => {
                leading = false;
                notes.push((note, text[range.clone()] == *note.written));
            }
        }
    }
    Ok((&text[..own], notes, parts))
}

/// Whether a version's `note` carries `owed`, an old text's note: the same
/// completeness note, the same `unknown` total, or the same known total M
/// (as a total or a size note).
fn carries(note: &NoteRecord, owed: &NoteRecord) -> bool {
    match (owed.kind, owed.m.as_deref()) {
        ("unsure", _) => note.kind == "unsure",
        (_, Some("unknown")) => note.kind == "total" && note.m.as_deref() == Some("unknown"),
        _ => matches!(note.kind, "total" | "size") && note.m == owed.m,
    }
}

/// Why `shown` does not keep what `old` showed, from their records, or
/// `None` (review #19985; the comparator's `pair_problem`): its own bytes
/// begin with `old`'s, a total's N is the own bytes before it, and each note
/// `old` shows is carried whole; a note `old` shows only a fragment of is
/// excused only by the exact old rendering, the same text with the same
/// parts. A text its record does not classify is kept only verbatim.
pub(crate) fn kept_problem(
    old: (&str, &Recorded),
    shown: (&str, &Recorded),
    label: Option<&str>,
) -> Option<String> {
    let (old_split, shown_split) = match (kept_split(old.0, old.1), kept_split(shown.0, shown.1)) {
        (Ok(old_split), Ok(shown_split)) => (old_split, shown_split),
        (Err(why), _) | (_, Err(why)) => {
            return (old.0 != shown.0).then(|| format!("{why}, and the texts differ"));
        }
    };
    // Own bytes shaped like a label (a guard label is the read's own, Reviewer
    // #19976) compare exactly, and the records' notes are still checked
    // below (review #19995); a text that begins with a mark its writer
    // recorded (a read left out) is no label. review #20015: (1) an old text
    // with no own bytes leaves nothing to require verbatim, so only this
    // equality is skipped; (2) where the fixture establishes the label path
    // (`label`, [`LABEL_PATHS`]) and both own texts begin with its exact
    // whole line, the own prefix (that line included) and the notes are
    // compared as usual. The spelling alone earns nothing.
    let established = label.is_some_and(|label| {
        let line = format!("{label}\n");
        old_split.0.starts_with(&line) && shown_split.0.starts_with(&line)
    });
    if (old_split.0.starts_with('[') || shown_split.0.starts_with('['))
        && !old_split.0.is_empty()
        && !established
        && old.0 != shown.0
    {
        return Some("a label-shaped beginning, and the texts differ".to_owned());
    }
    for (text, (_, _, parts)) in [(old.0, &old_split), (shown.0, &shown_split)] {
        let mut before = 0;
        for (range, part) in parts.iter() {
            match part {
                Part::Own => before += range.len(),
                Part::Note(note) if note.kind == "total" && note.n.is_some_and(|n| n != before) => {
                    return Some(format!(
                        "a note in {text:?} counts {:?} bytes, its record {before}",
                        note.n
                    ));
                }
                _ => {}
            }
        }
    }
    if !shown_split.0.starts_with(old_split.0) {
        return Some("the old text's own bytes are not kept".to_owned());
    }
    for (owed, whole) in &old_split.1 {
        if shown_split
            .1
            .iter()
            .any(|(note, whole)| *whole && carries(note, owed))
        {
            continue;
        }
        if !whole && old.0 == shown.0 && old_split.2 == shown_split.2 {
            continue;
        }
        return Some(format!("note {:?} not carried", owed.written));
    }
    None
}

/// Each `### File:` or `### Script:` section of `prompt`'s referenced
/// files and scripts, as `(kind, path, origin, truncated, body)`. Lines are
/// read in order from `files_at`, where the renderer recorded the start of
/// its referenced files (so no `## Referenced Files` text before it is
/// taken for the region), each section's fenced body consumed whole before
/// the next line is looked at (review #19865, #20002 finding 5, #20005): text
/// inside a body is never a section, and a `## Context Sinks` line ends the
/// region only outside a body.
pub(super) fn sections(
    prompt: &str,
    files_at: usize,
) -> Vec<(&'static str, String, Option<String>, bool, String)> {
    let mut out = Vec::new();
    // At the start of a line.
    let mut at = files_at;
    while at < prompt.len() {
        let line_end = prompt[at..].find('\n').map_or(prompt.len(), |end| at + end);
        let line = &prompt[at..line_end];
        if line == "## Context Sinks" {
            break;
        }
        let (kind, rest) = if let Some(rest) = line.strip_prefix("### File: ") {
            ("File", rest)
        } else if let Some(rest) = line.strip_prefix("### Script: ") {
            ("Script", rest)
        } else {
            at = line_end + 1;
            continue;
        };
        let after = &prompt[(line_end + 1).min(prompt.len())..];
        let fence_end = after.find('\n').expect("a section's fence line");
        let fence = &after[..fence_end];
        assert!(
            fence.len() >= 3 && fence.bytes().all(|byte| byte == b'`'),
            "a section's text is fenced: {line:?}"
        );
        let body = &after[fence_end + 1..];
        let close = body
            .find(&format!("\n{fence}\n"))
            .expect("a section's closing fence");
        // The line after the closing fence.
        at = line_end + 1 + fence_end + 1 + close + 1 + fence.len() + 1;
        let (rest, truncated) = match rest.strip_suffix(" (truncated)") {
            Some(rest) => (rest, true),
            None => (rest, false),
        };
        let (path, origin) = match (
            kind,
            rest.strip_suffix(')').and_then(|r| r.rsplit_once(" (")),
        ) {
            ("Script", Some((path, origin))) => (path.to_owned(), Some(origin.to_owned())),
            _ => (rest.to_owned(), None),
        };
        out.push((kind, path, origin, truncated, body[..close].to_owned()));
    }
    out
}

/// The scanner against imitations of its headings (review #20002 finding 5,
/// #20005): a `## Referenced Files` region before the recorded start, and a
/// section-boundary heading and section-shaped headings inside a fenced
/// body, all stay text.
#[test]
fn sections_read_bodies_whole() {
    let before = "intro\n## Referenced Files\n### File: fake0.txt\n```\nz\n```\n## Arguments\n";
    let region = "### File: a.txt\n````\nx\n## Context Sinks\n### File: fake.txt\n```\ny\n```\nz\n\
                  ````\n\n### Script: s.sh (run by bash) (truncated)\n```\necho 1\n```\n\n\
                  ## Context Sinks\n### File: after.txt\n```\nq\n```\n";
    let prompt = format!("{before}\n## Referenced Files\n{region}");
    let found = sections(&prompt, prompt.len() - region.len());
    assert_eq!(
        found,
        vec![
            (
                "File",
                "a.txt".to_owned(),
                None,
                false,
                "x\n## Context Sinks\n### File: fake.txt\n```\ny\n```\nz".to_owned()
            ),
            (
                "Script",
                "s.sh".to_owned(),
                Some("run by bash".to_owned()),
                true,
                "echo 1".to_owned()
            ),
        ]
    );
}

/// `text` with the fixture's private folder written as one stable name.
fn stable_with(top: &str, text: &str) -> String {
    text.replace(top, "<fixture>")
}

/// Where a section's recorded cut ends inside a fixture reference, as the
/// byte range of the reference's beginning it kept (review #20015): only at
/// a recorded `Own` boundary that a cut's `Mark` follows, and only when the
/// read's uncut text holds the same bytes up to there and the exact whole
/// fixture reference from the kept beginning on. That beginning differs by
/// run (the folder's random name), so the dump writes it as the count of
/// its bytes ([`stable_cut`]); nothing else is rewritten.
fn proven_cut(
    top: &str,
    content: &str,
    record: Option<&Emission>,
    source: &str,
) -> Option<(usize, usize)> {
    let Some(Emission::Parts { text, parts }) = record else {
        return None;
    };
    if text != content {
        return None;
    }
    let end = parts.windows(2).find_map(|pair| {
        matches!((&pair[0].1, &pair[1].1), (Part::Own, Part::Mark)).then_some(pair[0].0.end)
    })?;
    (1..top.len().min(end + 1)).rev().find_map(|kept| {
        let start = end - kept;
        (content.is_char_boundary(start)
            && content[start..end] == top[..kept]
            && source.get(..start) == content.get(..start)
            && source
                .get(start..)
                .is_some_and(|rest| rest.starts_with(top)))
        .then_some((start, end))
    })
}

/// `text` (a beginning of a section's text) made stable, its proven cut
/// ([`proven_cut`]) written as `<fixture-cut:K>`, K the reference's bytes
/// kept.
fn stable_cut(top: &str, text: &str, cut: Option<(usize, usize)>) -> String {
    match cut {
        Some((start, end)) if text.len() >= end => format!(
            "{}<fixture-cut:{}>{}",
            stable_with(top, &text[..start]),
            end - start,
            stable_with(top, &text[end..])
        ),
        _ => stable_with(top, text),
    }
}

/// A cut inside the fixture's path is written by the count of its bytes
/// kept only where it is proven (review #20015): at a recorded `Own` end a
/// `Mark` follows, with the whole reference in the uncut text. A partial
/// name in ordinary text, or one at no recorded cut, stays as it is.
#[test]
fn a_fixture_cut_is_rewritten_only_where_proven() {
    let top = "/var/tmp/.tmpAbC123";
    let mark = "\n…[cut]";
    let source = "bash /var/tmp/.tmpAbC123/tools/a.sh\nmore";
    let cut_text = format!("bash /var/tmp/.tmpAb{mark}");
    let own_end = "bash /var/tmp/.tmpAb".len();
    let cut_record = Emission::Parts {
        text: cut_text.clone(),
        parts: vec![
            (0..own_end, Part::Own),
            (own_end..cut_text.len(), Part::Mark),
        ],
    };
    let cut = proven_cut(top, &cut_text, Some(&cut_record), source);
    assert_eq!(cut, Some(("bash ".len(), own_end)));
    assert_eq!(
        stable_cut(top, &cut_text, cut),
        format!("bash <fixture-cut:15>{mark}")
    );
    // Two runs' folders of one length agree.
    let other_top = "/var/tmp/.tmpZz9y8x";
    let other_text = format!("bash /var/tmp/.tmpZz{mark}");
    let other_record = Emission::Parts {
        text: other_text.clone(),
        parts: vec![
            (0..own_end, Part::Own),
            (own_end..other_text.len(), Part::Mark),
        ],
    };
    let other_cut = proven_cut(
        other_top,
        &other_text,
        Some(&other_record),
        "bash /var/tmp/.tmpZz9y8x/tools/a.sh\nmore",
    );
    assert_eq!(
        stable_cut(top, &cut_text, cut),
        stable_cut(other_top, &other_text, other_cut)
    );
    // No recorded cut there: an Own end with no Mark after it.
    let own_only = Emission::Parts {
        text: "bash /var/tmp/.tmpAb".to_owned(),
        parts: vec![(0..own_end, Part::Own)],
    };
    assert_eq!(
        proven_cut(top, "bash /var/tmp/.tmpAb", Some(&own_only), source),
        None
    );
    // The uncut text does not hold the whole reference there.
    assert_eq!(
        proven_cut(
            top,
            &cut_text,
            Some(&cut_record),
            "bash /var/tmp/.tmpAbX/other"
        ),
        None
    );
    // A partial name in the middle of ordinary text is left alone.
    assert_eq!(
        stable_with(top, "see /var/tmp/.tmpAb and more"),
        "see /var/tmp/.tmpAb and more"
    );
    assert_eq!(
        stable_with(top, "bash /var/tmp/.tmpAbC123/tools/a.sh"),
        "bash <fixture>/tools/a.sh"
    );
}

/// A note record in JSON, its text and count made stable. `text` is the
/// text the note was written in, whose first `n` bytes it counts.
fn note_json(top: &str, text: &str, note: &NoteRecord, cut: Option<(usize, usize)>) -> Value {
    // The stable count is that of the stable text before the note; the
    // writer's own count stays beside it (`n_raw`, review #20015).
    let n = note
        .n
        .map(|n| stable_cut(top, &text[..n.min(text.len())], cut).len());
    json!({
        "text": stable_with(top, &note.written),
        "kind": note.kind,
        "n": n,
        "n_raw": note.n,
        "m": note.m,
    })
}

/// An emission in the dump's schema, its ranges mapped onto the stable
/// text; a part boundary inside a fixture path leaves it unclassified.
fn emission_json(top: &str, emission: Option<&Emission>) -> Value {
    emission_json_cut(top, emission, None)
}

/// [`emission_json`] for a section whose recorded cut is proven to end
/// inside a fixture reference ([`proven_cut`]).
fn emission_json_cut(top: &str, emission: Option<&Emission>, cut: Option<(usize, usize)>) -> Value {
    match emission {
        None => Value::Null,
        Some(Emission::Unclassified { why, .. }) => json!({"unclassified": why}),
        Some(Emission::Parts { text, parts }) => {
            let whole = stable_cut(top, text, cut);
            let mut out = Vec::new();
            for (range, part) in parts {
                let start = stable_cut(top, &text[..range.start], cut);
                let end = stable_cut(top, &text[..range.end], cut);
                if !whole.starts_with(&start) || !whole.starts_with(&end) {
                    return json!({"unclassified": "a part boundary inside the fixture path"});
                }
                let (name, note) = match part {
                    Part::Own => ("Own", Value::Null),
                    Part::Mark => ("Mark", Value::Null),
                    Part::Generated => ("Generated", Value::Null),
                    Part::Note(note) => ("Note", note_json(top, text, note, cut)),
                };
                out.push(json!([start.len(), end.len(), name, note]));
            }
            json!({ "parts": out })
        }
    }
}

/// Whether two records describe the same text the same way.
fn same_emission(a: Option<&Emission>, b: Option<&Emission>) -> bool {
    match (a, b) {
        (
            Some(Emission::Parts { text: x, parts: p }),
            Some(Emission::Parts { text: y, parts: q }),
        ) => {
            x == y
                && p.len() == q.len()
                && p.iter().zip(q).all(|((r, a), (s, b))| {
                    r == s
                        && match (a, b) {
                            (Part::Note(a), Part::Note(b)) => {
                                a.written == b.written
                                    && a.kind == b.kind
                                    && a.n == b.n
                                    && a.m == b.m
                            }
                            (a, b) => std::mem::discriminant(a) == std::mem::discriminant(b),
                        }
                })
        }
        _ => false,
    }
}

/// The fixture's files: each one's byte total and how many tokens of each
/// item it holds, so a note's total names its file and a prompt holding all
/// of a file's tokens shows that file whole.
fn fixture_files(fixture: &Fixture) -> Value {
    let mut files = Vec::new();
    for dir in [fixture.top.join("tools"), fixture.root.clone()] {
        let mut paths: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        paths.sort();
        for path in paths {
            let bytes = std::fs::read(&path).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            let items: BTreeMap<String, usize> = token_numbers(&text)
                .into_iter()
                .map(|(item, numbers)| (item, numbers.len()))
                .collect();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            files.push(json!({"name": name, "bytes": bytes.len(), "items": items}));
        }
    }
    json!({"files": files})
}

/// Each item's distinct token numbers in `text`.
fn token_numbers(text: &str) -> BTreeMap<String, Vec<u32>> {
    let bytes = text.as_bytes();
    let mut found: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    let mut at = 0;
    while at + 11 <= bytes.len() {
        let window = &bytes[at..at + 11];
        if window[0] == b'k'
            && window[1..5].iter().all(u8::is_ascii_digit)
            && window[5] == b'x'
            && window[6..11].iter().all(u8::is_ascii_digit)
        {
            let item = String::from_utf8_lossy(&window[1..5]).into_owned();
            let n: u32 = String::from_utf8_lossy(&window[6..11]).parse().unwrap();
            found.entry(item).or_default().push(n);
            at += 11;
        } else {
            at += 1;
        }
    }
    for numbers in found.values_mut() {
        numbers.sort_unstable();
        numbers.dedup();
    }
    found
}

/// Each item's tokens in `prompt`, as `item:first-last,...` ranges.
fn tokens(prompt: &str) -> String {
    token_numbers(prompt)
        .into_iter()
        .map(|(item, numbers)| {
            let mut ranges = Vec::new();
            let mut start = numbers[0];
            let mut last = start;
            for &n in &numbers[1..] {
                if n != last + 1 {
                    ranges.push(format!("{start}-{last}"));
                    start = n;
                }
                last = n;
            }
            ranges.push(format!("{start}-{last}"));
            format!("{item}:{}", ranges.join(","))
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// The case's call and its context, collected as this tree's judge stage
/// collects it under `limits` (the budget does not change what is read).
pub(super) async fn collect(
    fixture: &Fixture,
    wrapper: &LoopbackWrapper,
    limits: &Limits,
    case: &Case,
) -> (ToolCall, JudgeContext) {
    let mut arguments = json!({"command": case.command});
    for (key, value) in &case.args {
        arguments[*key] = json!(value);
    }
    let call = ToolCall {
        provider: "openai".into(),
        call_id: "call-collection-grid".into(),
        name: "bash".into(),
        arguments,
        index: Some(0),
    };
    let sinks = ContextSinks::new(
        ContextSinkConfig {
            git_status: true,
            ..ContextSinkConfig::default()
        },
        MockContextSinkCollector::default().with_git_status(case.sink.clone()),
    );
    let client_root = crate::judge_files::JudgeClientRoot::Known(fixture.root.clone());
    let facts = mw_core::command_facts::FactsCache::new();
    let peer = RemotePeer {
        inner: LoopbackWrapper::default(),
        unsure: case.unsure,
    };
    let inner: &dyn crate::wrapper_client::WrapperClient =
        if case.remote { &peer } else { wrapper };
    let context = super::grid_shim::collect(
        inner,
        Some(&client_root),
        &call,
        &case_config(limits, 4_000, case),
        Some(&case.body),
        &sinks,
        &facts,
    )
    .await;
    (call, context)
}

/// One budget's rendered sections in the dump's schema (round 10b, design
/// r3): each names the collected read it shows (by its source), its body as
/// `items[at].text[..p] + rest`, and its record (`"item"` when it is the
/// read's own record unchanged). The hooked sections must be the prompt's
/// sections exactly, in order (the fence-first scanner cross-checks them).
fn sections_json(
    top: &str,
    prompt: &str,
    files_at: Option<usize>,
    hooked: &[SectionRecord],
    items: &[super::grid_shim::GridItem],
) -> Vec<Value> {
    let files_at = files_at.expect("the renderer recorded where its referenced files begin");
    let scanned = sections(prompt, files_at);
    assert_eq!(
        scanned.len(),
        hooked.len(),
        "every rendered section is hooked once"
    );
    let stable = |text: &str| stable_with(top, text);
    let mut out = Vec::new();
    for (scanned, section) in scanned.iter().zip(hooked) {
        assert_eq!(
            (scanned.0, &scanned.1, &scanned.2, scanned.3, &scanned.4),
            (
                section.kind,
                &section.path,
                &section.origin,
                section.truncated,
                &section.content
            ),
            "a hooked section is the one the prompt holds"
        );
        let item = section.source.and_then(|(scope, list, index)| {
            items
                .iter()
                .position(|item| (item.0, item.1, item.2) == (scope, list, index))
        });
        let cut = item.and_then(|at| {
            proven_cut(top, &section.content, section.record.as_ref(), &items[at].6)
        });
        let body = stable_cut(top, &section.content, cut);
        let (at, p) = match item {
            Some(at) => {
                let text = stable(&items[at].6);
                let mut p = body
                    .bytes()
                    .zip(text.bytes())
                    .take_while(|(a, b)| a == b)
                    .count();
                while !body.is_char_boundary(p) {
                    p -= 1;
                }
                (Value::from(at), p)
            }
            None => (Value::Null, 0),
        };
        let unchanged = item.is_some_and(|at| {
            items[at].6 == section.content
                && same_emission(items[at].7.as_ref(), section.record.as_ref())
        });
        let version = match item {
            Some(at) if items[at].0 == "legacy" => "Legacy",
            Some(_) if unchanged => "Main",
            Some(_) => section.taken.unwrap_or("Fitted"),
            None => "Unknown",
        };
        out.push(json!({
            "kind": section.kind,
            "path": stable(&section.path),
            "origin": section.origin.as_deref().map(stable),
            "truncated": section.truncated,
            "item": item,
            "version": version,
            "at": at,
            "p": p,
            "rest": &body[p..],
            "em": if unchanged {
                json!("item")
            } else {
                emission_json_cut(top, section.record.as_ref(), cut)
            },
        }));
    }
    out
}

#[tokio::test]
#[ignore = "differential grid: run on demand with MW_COLLECTION_GRID_OUT"]
async fn collection_grid_dump() {
    let path =
        std::env::var("MW_COLLECTION_GRID_OUT").expect("MW_COLLECTION_GRID_OUT names the output");
    let mut out = std::fs::File::create(&path).expect("grid output opens");
    let fixture = Fixture::new();
    let wrapper = LoopbackWrapper::default();
    let budgets = budgets();
    let selected = selected_limits();
    assert!(
        !selected.is_empty(),
        "MW_COLLECTION_GRID_LIMITS names no set"
    );
    // The first line describes the fixture's files (written by `cases`).
    cases(&fixture);
    writeln!(out, "{}", fixture_files(&fixture)).expect("grid line writes");
    // Each tree's run makes its own private folder (the same length, so the
    // same fit): its path is written as one stable name, so dumps from two
    // trees compare by full path and exact text.
    let top = fixture.top.to_string_lossy().into_owned();
    let stable = |text: &str| stable_with(&top, text);
    let mut written = 0usize;
    // The after-loop check from the records (design r3 §4) runs wherever an
    // old item has a floor: a dump with old items and no such check fails.
    let (mut kept_checked, mut legacy_seen) = (0usize, false);
    for limits in selected.iter().copied() {
        for case in cases(&fixture).into_iter().filter(case_selected) {
            arm();
            let (call, mut context) = collect(&fixture, &wrapper, limits, &case).await;
            let collected = disarm();
            let items = super::grid_shim::items(&mut context);
            legacy_seen |= items.iter().any(|item| item.0 == "legacy");
            let labelled = established_labels(&fixture, case.name);
            let label_sources: Vec<Source> = items
                .iter()
                .filter(|item| labelled.contains(&item.4))
                .map(|item| (item.0, item.1, item.2))
                .collect();
            assert_eq!(
                labelled.is_empty(),
                label_sources.is_empty(),
                "an established label path names a read the case collects"
            );
            let line = json!({
                "limits": limits.name,
                "case": case.name,
                "base": BASE,
                "keys": !case_config(limits, 4_000, &case).redact_keys.is_empty(),
                "items": items
                    .iter()
                    .map(|(scope, list, index, kind, path, origin, text, emission, level)| {
                        json!({
                            "scope": scope,
                            "list": list,
                            "index": index,
                            "kind": kind,
                            "level": level,
                            "path": stable(path),
                            "label_line": labelled.contains(path).then_some(NON_UTF8_NOTE),
                            "origin": origin.as_deref().map(stable),
                            "occ": collected
                                .occurrences
                                .get(&(*scope, *list, *index))
                                .into_iter()
                                .flatten()
                                .map(|occurrence| stable(occurrence))
                                .collect::<Vec<_>>(),
                            "text": stable(text),
                            "em": emission_json(&top, emission.as_ref()),
                        })
                    })
                    .collect::<Vec<_>>(),
            });
            writeln!(out, "{line}").expect("grid line writes");
            for &budget in &budgets {
                let config = case_config(limits, budget, &case);
                arm_with(collected.occurrences.clone());
                establish_labels(label_sources.clone());
                let prompt =
                    render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config).0;
                let rendered = disarm();
                kept_checked += rendered.kept_checked;
                let args = rendered
                    .arguments
                    .as_deref()
                    .and_then(|text| serde_json::from_str::<Value>(&stable(text)).ok())
                    .unwrap_or(Value::Null);
                let line = json!({
                    "limits": limits.name,
                    "case": case.name,
                    "budget": budget,
                    "base": BASE,
                    "tokens": tokens(&prompt),
                    "sections": sections_json(&top, &prompt, rendered.files_at, &rendered.sections, &items),
                    "args": args,
                    "hidden": rendered.hidden,
                    "configured": config.redact_keys,
                    "kept_checked": rendered.kept_checked,
                });
                writeln!(out, "{line}").expect("grid line writes");
                written += 1;
            }
        }
    }
    let selected_cases = cases(&fixture)
        .iter()
        .filter(|case| case_selected(case))
        .count();
    assert!(selected_cases > 0, "MW_COLLECTION_GRID_CASES names no case");
    assert_eq!(written, selected.len() * selected_cases * budgets.len());
    assert!(
        kept_checked > 0 || !legacy_seen || !super::grid_shim::KEPT_CHECK,
        "old items were collected, and no old text was checked from its record"
    );
}

/// The after-loop check's note rows (review #19985), the comparator's
/// self-test rows from the writers' records, so the two rules cannot drift.
#[test]
fn kept_problem_rows() {
    let total = |n: usize, m: &str| NoteRecord {
        written: format!("\n[truncated: {n} of {m}]"),
        kind: "total",
        n: Some(n),
        m: Some(m.to_owned()),
    };
    let note = |body: &str, note: NoteRecord| {
        let text = format!("{body}{}", note.written);
        let recorded = Recorded::written(&text, body.len(), "", Some(note));
        (text, recorded)
    };
    let own = |text: &str| {
        (
            text.to_owned(),
            Recorded::written(text, text.len(), "", None),
        )
    };
    let cut = |(text, recorded): &(String, Recorded), keep: usize| {
        let beginning = text[..keep].to_owned();
        let recorded = recorded.cut(text, keep, &beginning, &[]);
        (beginning, recorded)
    };
    let problem = |old: &(String, Recorded), shown: &(String, Recorded)| {
        kept_problem((&old.0, &old.1), (&shown.0, &shown.1), None)
    };
    let fails = |old: &(String, Recorded), shown: &(String, Recorded), needle: &str| {
        let problem = problem(old, shown);
        assert!(
            problem
                .as_deref()
                .is_some_and(|problem| problem.contains(needle)),
            "{problem:?} under {:?}, expected {needle}",
            old.0
        );
    };
    let passes = |old: &(String, Recorded), shown: &(String, Recorded)| {
        assert_eq!(problem(old, shown), None, "{:?} under {:?}", shown.0, old.0);
    };

    let a = own("a1\na2");
    passes(&a, &a);
    // The provenance control: the same text, a note in one record and file
    // text in the other, never passes by the text.
    let b_note = note("abc", total(3, "10"));
    let a_file = own("abc\n[truncated: 3 of 10]");
    fails(&b_note, &a_file, "not carried");
    fails(&a_file, &b_note, "own bytes are not kept");
    passes(&b_note, &b_note);
    // The pair through one rewrite (design r3's reuse proof; review #20002
    // finding 4): both records cut to the same beginning. Where the cut keeps
    // only own bytes the projections are the same record and pass both ways;
    // where it reaches into the note they stay distinct and fail both ways.
    for keep in 0..=b_note.0.len() {
        let (note_side, file_side) = (cut(&b_note, keep), cut(&a_file, keep));
        assert_eq!(note_side.0, file_side.0);
        if keep <= "abc".len() {
            passes(&note_side, &file_side);
            passes(&file_side, &note_side);
        } else {
            fails(&note_side, &file_side, "not carried");
            fails(&file_side, &note_side, "own bytes are not kept");
        }
    }
    let frag = cut(&b_note, "abc\n[trunc".len());
    fails(&b_note, &frag, "not carried");
    let sized = note(
        "abc",
        NoteRecord {
            written: "\n[file size: 10 bytes]".into(),
            kind: "size",
            n: None,
            m: Some("10".into()),
        },
    );
    passes(&b_note, &sized);
    let other_total = note("abc", total(3, "11"));
    fails(&b_note, &other_total, "not carried");
    // A fragment is owed whole; only its exact old rendering is excused.
    fails(&frag, &own("abc"), "not carried");
    passes(&frag, &frag);
    passes(&frag, &b_note);
    let longer = cut(&b_note, "abc\n[truncated".len());
    fails(&frag, &longer, "not carried");
    fails(&longer, &frag, "not carried");
    fails(&frag, &own("abc\n[trunc"), "not carried");
    let frag11 = cut(&other_total, "abc\n[trunc".len());
    fails(&frag, &frag11, "not carried");
    // N is the own bytes before the note, from the record.
    let bad_n = note(
        "abc",
        NoteRecord {
            n: Some(4),
            ..total(3, "10")
        },
    );
    fails(&b_note, &bad_n, "counts");
    // A text its record does not classify is kept only verbatim.
    let bare = |text: &str| (text.to_owned(), Recorded::default());
    passes(&bare("a1\na2"), &bare("a1\na2"));
    fails(&bare("a1\na2"), &bare("a1\na3"), "no record");
    let generated = |text: &str| (text.to_owned(), Recorded::generated(text));
    passes(&generated("[unavailable]"), &generated("[unavailable]"));
    fails(
        &generated("[unavailable]"),
        &generated("[unreadable!]"),
        "generated text",
    );
    // A read left out to its header (its text a recorded mark) keeps an
    // empty old text, and no old text with own bytes; own bytes shaped like
    // a label compare exactly.
    // The tip's `TEXT_LEFT_OUT_MARK` (base has none; this file compiles in both).
    let mark = "[text left out to fit judge.context_token_budget]";
    let left_out = (mark.to_owned(), Recorded::mark(mark));
    passes(&own(""), &left_out);
    fails(&a, &left_out, "own bytes are not kept");
    passes(&own("[x] y"), &own("[x] y"));
    fails(&own("[x] y"), &own("[x] y z"), "label-shaped");
    // The mark gives no own bytes and no note credit (review #19995).
    fails(&note("", total(0, "10")), &left_out, "not carried");
    fails(
        &generated("[content unavailable]"),
        &left_out,
        "generated text",
    );
    // Label-shaped own text with its note: the same record passes; the same
    // text recorded as file text does not carry the note.
    let labelled = note("[x] y", total(5, "10"));
    passes(&labelled, &labelled);
    fails(
        &labelled,
        &own("[x] y\n[truncated: 5 of 10]"),
        "not carried",
    );
    // A CRLF read's lines, joined by `\n`, are no byte prefix of it: the
    // reuse path's record is unclassified (review #19964).
    let crlf = own("a1\r\na2\r\na3");
    let lines = crlf.1.cut(&crlf.0, "a1\na2".len(), "a1\na2", &[]);
    assert!(
        matches!(
            &lines.emission,
            Some(Emission::Unclassified { why, .. }) if *why == "not a byte prefix of the prior text"
        ),
        "{lines:?}"
    );
    fails(
        &("a1\na2".to_owned(), lines.clone()),
        &own("a1\na"),
        "unclassified",
    );

    // review #20015, the wrapper's non-UTF-8 line. (1) An old text with no own
    // bytes (its read left at a 0-line floor) skips only the label equality:
    // its note still needs the same M.
    let size = |m: &str| NoteRecord {
        written: format!("\n[file size: {m} bytes]"),
        kind: "size",
        n: None,
        m: Some(m.to_owned()),
    };
    let lossy_whole = format!("{NON_UTF8_NOTE}\necho a\necho \u{fffd}b");
    let empty_old = note("", total(0, "1001"));
    passes(&empty_old, &note(&lossy_whole, size("1001")));
    fails(&empty_old, &note(&lossy_whole, size("1000")), "not carried");
    fails(&empty_old, &own(&lossy_whole), "not carried");
    // (2) With the label path established, both texts beginning with the
    // whole line: the own prefix, that line included, and the notes.
    let lossy_cut = {
        let keep = format!("{NON_UTF8_NOTE}\necho a\nec");
        let text = format!("{keep}{SCRIPT_CUT_MARK}");
        let recorded = Recorded::written(&text, keep.len(), SCRIPT_CUT_MARK, None);
        (text, recorded)
    };
    let labelled_problem = |old: &(String, Recorded), shown: &(String, Recorded)| {
        kept_problem((&old.0, &old.1), (&shown.0, &shown.1), Some(NON_UTF8_NOTE))
    };
    let whole = own(&lossy_whole);
    assert_eq!(labelled_problem(&lossy_cut, &whole), None);
    assert!(
        labelled_problem(&lossy_cut, &own(&format!("{NON_UTF8_NOTE}\necho b")))
            .is_some_and(|problem| problem.contains("own bytes are not kept")),
        "a label path earns no allowance for other own bytes"
    );
    // A wrong M under an established label path still fails.
    let noted_own = format!("{NON_UTF8_NOTE}\necho a");
    let lossy_noted = note(&noted_own, total(noted_own.len(), "1013"));
    assert!(
        labelled_problem(&lossy_noted, &note(&lossy_whole, size("1012")))
            .is_some_and(|problem| problem.contains("not carried")),
        "a wrong M fails under an established label path"
    );
    // The same spelling outside an established label path (a literal
    // lookalike) compares exactly.
    fails(&lossy_cut, &whole, "label-shaped beginning");
    // Established, but one text lacks the whole line: exact again.
    assert!(
        labelled_problem(
            &own(&format!("{NON_UTF8_NOTE} echo a")),
            &own(&format!("{NON_UTF8_NOTE} echo ab"))
        )
        .is_some_and(|problem| problem.contains("label-shaped beginning")),
        "the line must be whole on both sides"
    );
}

/// The two-item renderer control (design r3 §2; review #19964): two reads
/// with the same label (kind, path, origin) but distinct texts and distinct
/// fixture occurrences, rendered by this tree's renderer. Both must reach the
/// dump, each under its own occurrence; the comparator's self-test mutates
/// this dump (either section dropped, their payloads swapped, their order
/// reversed) and pins each verdict.
#[test]
#[ignore = "renderer control: run on demand with MW_TWO_ITEM_OUT"]
fn two_item_control_dump() {
    let path = std::env::var("MW_TWO_ITEM_OUT").expect("MW_TWO_ITEM_OUT names the output");
    let mut out = std::fs::File::create(&path).expect("control output opens");
    let top = "/two-item-control";
    let limits = LIMITS
        .iter()
        .find(|limits| limits.name == "m3-l200-p300")
        .expect("the control's limit set");
    let budget = 40_000;
    let config = config(limits, budget);
    let call = ToolCall {
        provider: "openai".into(),
        call_id: "call-two-item-control".into(),
        name: "read_files".into(),
        arguments: json!({}),
        index: Some(0),
    };
    let mut context = JudgeContext::from_request(&call, &config, None);
    context.referenced_scripts.clear();
    let same = format!("{top}/same.txt");
    context.referenced_files = vec![
        super::grid_shim::own_file(&same, "alpha: the first read's own line\n"),
        super::grid_shim::own_file(&same, "beta: the second read's own line\n"),
    ];
    arm();
    occur("files", 0, "Fixture:a".to_owned());
    occur("files", 1, "Fixture:b".to_owned());
    let items = super::grid_shim::items(&mut context);
    let collected = disarm();
    let stable = |text: &str| stable_with(top, text);
    writeln!(out, "{}", json!({"files": []})).expect("control line writes");
    let line = json!({
        "limits": limits.name,
        "case": "two-item",
        "base": BASE,
        "keys": false,
        "items": items
            .iter()
            .map(|(scope, list, index, kind, path, origin, text, emission, level)| {
                json!({
                    "scope": scope,
                    "list": list,
                    "index": index,
                    "kind": kind,
                    "level": level,
                    "path": stable(path),
                    "origin": origin.as_deref().map(stable),
                    "occ": collected
                        .occurrences
                        .get(&(*scope, *list, *index))
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>(),
                    "text": stable(text),
                    "em": emission_json(top, emission.as_ref()),
                })
            })
            .collect::<Vec<_>>(),
    });
    writeln!(out, "{line}").expect("control line writes");
    arm();
    let prompt = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config).0;
    let rendered = disarm();
    let sections = sections_json(top, &prompt, rendered.files_at, &rendered.sections, &items);
    assert_eq!(sections.len(), 2, "both reads reach the prompt: {prompt}");
    let line = json!({
        "limits": limits.name,
        "case": "two-item",
        "budget": budget,
        "base": BASE,
        "tokens": tokens(&prompt),
        "sections": sections,
        "args": Value::Null,
        "kept_checked": rendered.kept_checked,
    });
    writeln!(out, "{line}").expect("control line writes");
}
