//! Seeded invariant sweeps for SSE stream framing at the stateful consumer,
//! `StreamPipeline` (standing testing rule, Orchestrator #26227; property
//! backfill Batch A (b), #26391).
//!
//! - Any chunking of an upstream stream (one-byte chunks, splits inside a
//!   UTF-8 character or a delimiter) gives the same total output as the whole
//!   stream in one chunk.
//! - A text-only stream passes through byte for byte, except that an event
//!   holding a lone CR goes out with LF line ends (review #27062).
//! - Every client reads what the proxy read: an event holding a lone CR, inside
//!   its JSON too, reaches a client that splits lines on LF only as the lines the
//!   proxy evaluated, and no CR reaches any client outside a CRLF.
//! - A blocked tool call's raw argument bytes never reach the client, under any
//!   chunking and under every blank-line form the SSE specification gives an
//!   event's end (LF, CRLF or CR line ends, mixed), in every SSE provider format
//!   (OpenAI, Anthropic, OpenAI Responses, Gemini), the call's event mid-stream or
//!   last.
//! - Differential: a stream written with any line end gives the client the events
//!   the same stream written with LF gives (reviewer's Batch A review: consumers that
//!   re-read a frame already cut out must read every form as the framer does).
//!
//! Deterministic: SplitMix64 from `MW_SWEEP_SEED`, `MW_SWEEP_CASES` cases; a
//! failure prints the seed, the case, the stream and its chunk sizes.

use std::path::PathBuf;

use mw_core::config::ModelWardenConfig;
use mw_core::types::ProviderFormat;
use mw_proxy::streaming::StreamPipeline;
use serde_json::{Value, json};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }
}

fn sweep_setting(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn config() -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "stream-chunking-sweep",
        "enabled": true,
        "heuristics_only": true,
        "route": {},
        "judge": {"provider_chain": []},
        "audit": {"log_dir": "/tmp/modelwarden-stream-chunking-sweep", "retention_days": 7}
    }))
    .expect("sweep config")
}

/// The pipeline's whole output for `chunks`, then its finish.
async fn run(format: ProviderFormat, chunks: &[&[u8]], config: &ModelWardenConfig) -> Vec<u8> {
    let mut pipeline = StreamPipeline::new(
        format,
        "chunking-sweep".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    );
    let mut output = Vec::new();
    for chunk in chunks {
        output.extend(pipeline.process_chunk(chunk, config).await);
    }
    output.extend(pipeline.finish(config).await);
    output
}

/// Random chunk sizes: many one- and two-byte chunks, some larger.
fn chunk_sizes(rng: &mut SplitMix64, len: usize) -> Vec<usize> {
    let mut sizes = Vec::new();
    let mut left = len;
    while left > 0 {
        let size = match rng.below(4) {
            0 => 1,
            1 => 2,
            2 => 1 + rng.below(16),
            _ => 1 + rng.below(200),
        }
        .min(left);
        sizes.push(size);
        left -= size;
    }
    sizes
}

fn split<'a>(stream: &'a [u8], sizes: &[usize]) -> Vec<&'a [u8]> {
    let mut at = 0;
    sizes
        .iter()
        .map(|size| {
            let chunk = &stream[at..at + size];
            at += size;
            chunk
        })
        .collect()
}

fn fixture(name: &str) -> Vec<u8> {
    // As streaming_test.rs reads them: events end in a blank line, the last one too.
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/streaming-events")
        .join(name);
    let content = std::fs::read_to_string(&path).expect("fixture");
    content
        .split_inclusive("\n\n")
        .filter(|chunk| !chunk.is_empty())
        .map(|chunk| {
            if chunk.ends_with("\n\n") {
                chunk.to_string()
            } else {
                format!("{chunk}\n")
            }
        })
        .collect::<String>()
        .into_bytes()
}

/// Text that JSON-encodes to every kind of escape and to multi-byte UTF-8.
const TEXT: [&str; 14] = [
    "Hello",
    " world",
    "é",
    "漢字",
    "😀",
    "e\u{301}",
    "\n",
    "\t",
    "\"quoted\"",
    "\\",
    "data: x",
    "\r\n\r\n",
    "{}",
    "\u{2028}",
];

/// Every way the SSE specification lets an event end: a line terminator (CRLF, LF or
/// a lone CR) followed by another. (A CR then an LF is one CRLF, never two.)
const BLANK_LINES: [&str; 8] = [
    "\n\n", "\n\r\n", "\n\r", "\r\n\n", "\r\n\r\n", "\r\n\r", "\r\r\n", "\r\r",
];

/// The event ends the generated streams draw from.
const EVENT_ENDS: &[&str] = &BLANK_LINES;

fn openai_event(delta: Value, finish: Option<&str>) -> String {
    format!(
        "data: {}",
        json!({"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
    )
}

/// An OpenAI text-only stream with random content, each event ending with one of `EVENT_ENDS`.
fn text_stream(rng: &mut SplitMix64) -> Vec<u8> {
    let mut events = vec![openai_event(json!({"role": "assistant"}), None)];
    for _ in 0..1 + rng.below(6) {
        let content: String = (0..1 + rng.below(4)).map(|_| rng.pick(&TEXT)).collect();
        events.push(openai_event(json!({"content": content}), None));
    }
    events.push(openai_event(json!({}), Some("stop")));
    events.push("data: [DONE]".to_string());
    events
        .iter()
        .map(|event| format!("{event}{}", rng.pick(EVENT_ENDS)))
        .collect::<String>()
        .into_bytes()
}

/// An OpenAI stream whose `bash` tool call runs a recursive delete of the root, its
/// arguments split over several deltas; each event ends with `ends(index)`. Returns
/// the stream and the raw bytes of each argument delta as they stand in the stream.
fn blocked_stream(
    rng: &mut SplitMix64,
    mut ends: impl FnMut(usize) -> String,
) -> (Vec<u8>, Vec<String>) {
    let arguments = json!({"command": "rm -rf /"}).to_string();
    let mut cuts: Vec<usize> = (0..1 + rng.below(3))
        .map(|_| 1 + rng.below(arguments.len() - 1))
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    let mut pieces = Vec::new();
    let mut from = 0;
    for cut in cuts.into_iter().chain([arguments.len()]) {
        pieces.push(arguments[from..cut].to_string());
        from = cut;
    }
    let mut events = vec![openai_event(json!({"content": "Preparing command."}), None)];
    let mut raw = Vec::new();
    for (index, piece) in pieces.iter().enumerate() {
        let mut function = json!({"arguments": piece});
        let mut call = json!({"index": 0});
        if index == 0 {
            function["name"] = json!("bash");
            call["id"] = json!("call-danger");
            call["type"] = json!("function");
        }
        call["function"] = function;
        raw.push(format!(
            "\"arguments\":{}",
            serde_json::to_string(piece).expect("json")
        ));
        events.push(openai_event(json!({"tool_calls": [call]}), None));
    }
    events.push(openai_event(json!({}), Some("tool_calls")));
    events.push("data: [DONE]".to_string());
    let last = events.len() - 1;
    let stream = events
        .iter()
        .enumerate()
        .map(|(index, event)| {
            format!(
                "{event}{}",
                if index == last {
                    "\n\n".to_string()
                } else {
                    ends(index)
                }
            )
        })
        .collect::<String>();
    (stream.into_bytes(), raw)
}

fn leak<'a>(output: &[u8], raw: &'a [String]) -> Option<&'a String> {
    let text = String::from_utf8_lossy(output);
    raw.iter().find(|fragment| text.contains(fragment.as_str()))
}

fn shown(bytes: &[u8]) -> String {
    format!("{:?}", String::from_utf8_lossy(bytes))
}

#[tokio::test]
async fn sweep_any_chunking_gives_the_whole_stream_output_and_text_passes_byte_for_byte() {
    let config = config();
    let seed = sweep_setting("MW_SWEEP_SEED", 26391);
    let cases = sweep_setting("MW_SWEEP_CASES", 60);
    let mut rng = SplitMix64(seed);
    let fixtures = [
        (ProviderFormat::OpenAI, "openai-text-only.jsonl"),
        (ProviderFormat::OpenAI, "openai-mixed.jsonl"),
        (ProviderFormat::OpenAI, "openai-blocked.jsonl"),
        (ProviderFormat::Anthropic, "anthropic-blocked.jsonl"),
        (ProviderFormat::Anthropic, "anthropic-tool.jsonl"),
    ];
    for case in 0..cases {
        let (format, name, stream, text_only) = match rng.below(3) {
            0 => {
                let (format, name) = fixtures[rng.below(fixtures.len())].clone();
                (
                    format,
                    name.to_string(),
                    fixture(name),
                    name == "openai-text-only.jsonl",
                )
            }
            1 => (
                ProviderFormat::OpenAI,
                "generated text".to_string(),
                text_stream(&mut rng),
                true,
            ),
            _ => {
                let picks: Vec<&str> = (0..16).map(|_| rng.pick(EVENT_ENDS)).collect();
                let (stream, _) =
                    blocked_stream(&mut rng, |index| picks[index % picks.len()].to_string());
                (
                    ProviderFormat::OpenAI,
                    "generated blocked".to_string(),
                    stream,
                    false,
                )
            }
        };
        let whole = run(format.clone(), &[&stream], &config).await;
        // Byte for byte, except an event holding a lone CR, which goes out with LF
        // line ends (review #27062).
        if text_only && whole != forwarded_form(&stream) {
            panic!(
                "seed={seed} case={case} {name}: text-only output differs from its forwarded form\nin  {}\nout {}",
                shown(&stream),
                shown(&whole)
            );
        }
        let sizes = chunk_sizes(&mut rng, stream.len());
        let chunked = run(format, &split(&stream, &sizes), &config).await;
        if chunked != whole {
            panic!(
                "seed={seed} case={case} {name}: chunking changed the output\nsizes {sizes:?}\nstream {}\nwhole   {}\nchunked {}",
                shown(&stream),
                shown(&whole),
                shown(&chunked)
            );
        }
    }
}

#[tokio::test]
async fn sweep_a_blocked_call_never_reaches_the_client_under_any_chunking() {
    let config = config();
    let seed = sweep_setting("MW_SWEEP_SEED", 26391);
    let cases = sweep_setting("MW_SWEEP_CASES", 60);
    let mut rng = SplitMix64(seed);
    for case in 0..cases {
        let picks: Vec<&str> = (0..16).map(|_| rng.pick(EVENT_ENDS)).collect();
        let (stream, raw) =
            blocked_stream(&mut rng, |index| picks[index % picks.len()].to_string());
        let sizes = chunk_sizes(&mut rng, stream.len());
        let output = run(ProviderFormat::OpenAI, &split(&stream, &sizes), &config).await;
        if let Some(fragment) = leak(&output, &raw) {
            panic!(
                "seed={seed} case={case}: raw {fragment} reached the client\nsizes {sizes:?}\nstream {}\noutput {}",
                shown(&stream),
                shown(&output)
            );
        }
        assert!(
            !output.is_empty(),
            "seed={seed} case={case}: the client got nothing at all"
        );
    }
}

#[tokio::test]
async fn a_blocked_call_never_reaches_the_client_whatever_blank_line_ends_its_events() {
    let config = config();
    let seed = sweep_setting("MW_SWEEP_SEED", 26391);
    let mut rng = SplitMix64(seed);
    let mut leaks = Vec::new();
    for end in BLANK_LINES {
        // The tool-call events and the one after them end with `end`; the others with LF LF.
        let (stream, raw) = blocked_stream(&mut rng, |index| {
            if index == 0 {
                "\n\n".to_string()
            } else {
                end.to_string()
            }
        });
        for chunked in [false, true] {
            let sizes = if chunked {
                chunk_sizes(&mut rng, stream.len())
            } else {
                vec![stream.len()]
            };
            let output = run(ProviderFormat::OpenAI, &split(&stream, &sizes), &config).await;
            if let Some(fragment) = leak(&output, &raw) {
                leaks.push(format!(
                    "events ending {end:?} (chunked: {chunked}): raw {fragment} reached the client\nstream {}\noutput {}",
                    shown(&stream),
                    shown(&output)
                ));
            }
        }
    }
    assert!(
        leaks.is_empty(),
        "seed={seed}: {} leaks\n{}",
        leaks.len(),
        leaks.join("\n\n")
    );
}

/// The recorded blocked streams with every line written with one terminator: an
/// Anthropic event's `event:` and `data:` lines are split by it too, so a lone CR must
/// end a line inside an event as well as end the event.
#[tokio::test]
async fn a_recorded_blocked_call_never_reaches_the_client_under_any_line_terminator() {
    let config = config();
    let seed = sweep_setting("MW_SWEEP_SEED", 26391);
    let mut rng = SplitMix64(seed);
    let mut leaks = Vec::new();
    for (format, name) in [
        (ProviderFormat::OpenAI, "openai-blocked.jsonl"),
        (ProviderFormat::Anthropic, "anthropic-blocked.jsonl"),
    ] {
        let recorded = String::from_utf8(fixture(name)).expect("utf8 fixture");
        for terminator in ["\n", "\r\n", "\r"] {
            let stream = recorded.replace('\n', terminator).into_bytes();
            for chunked in [false, true] {
                let sizes = if chunked {
                    chunk_sizes(&mut rng, stream.len())
                } else {
                    vec![stream.len()]
                };
                let output = run(format.clone(), &split(&stream, &sizes), &config).await;
                let text = String::from_utf8_lossy(&output);
                if text.contains("-rf /") || !text.contains("BLOCKED") {
                    leaks.push(format!(
                        "{name} with {terminator:?} lines (chunked: {chunked}): the call reached the client or no block notice\noutput {}",
                        shown(&output)
                    ));
                }
            }
        }
    }
    assert!(
        leaks.is_empty(),
        "seed={seed}: {} failures\n{}",
        leaks.len(),
        leaks.join("\n\n")
    );
}

/// One SSE event as its lines (`event:`, `data:`, comments), without terminators.
type Event = Vec<String>;

fn data_event(value: Value) -> Event {
    vec![format!("data: {value}")]
}

fn named_event(value: Value) -> Event {
    let name = value["type"].as_str().expect("event type").to_string();
    vec![format!("event: {name}"), format!("data: {value}")]
}

/// The stream with every line inside an event ended by the blank-line form's first
/// terminator and every event ended by `blank` (its last line's terminator and the
/// empty line).
fn render(events: &[Event], blank: &str) -> Vec<u8> {
    let line_end = if blank.starts_with("\r\n") {
        "\r\n"
    } else {
        &blank[..1]
    };
    events
        .iter()
        .map(|lines| format!("{}{blank}", lines.join(line_end)))
        .collect::<String>()
        .into_bytes()
}

/// A recorded stream's events, as `fixture` writes them (LF lines, LF LF ends).
fn fixture_events(name: &str) -> Vec<Event> {
    String::from_utf8(fixture(name))
        .expect("utf8 fixture")
        .split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .map(|block| block.split('\n').map(str::to_string).collect())
        .collect()
}

/// `{"command":"rm -rf /"}`: the call every blocked stream below carries.
fn danger_arguments() -> String {
    json!({"command": "rm -rf /"}).to_string()
}

fn openai_blocked_events() -> Vec<Event> {
    let arguments = danger_arguments();
    let (head, tail) = arguments.split_at(9);
    vec![
        data_event(json!({"choices": [{"index": 0, "delta": {"content": "Preparing command."}}]})),
        data_event(
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0,
            "id": "call-danger", "type": "function",
            "function": {"name": "bash", "arguments": head}}]}}]}),
        ),
        data_event(
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0,
            "function": {"arguments": tail}}]}}]}),
        ),
        data_event(json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})),
        vec!["data: [DONE]".to_string()],
    ]
}

/// An OpenAI Responses stream whose `bash` call is streamed, then repeated whole in
/// the terminal snapshot, the event a lone-CR line end hid (Reviewer, Batch A). With
/// `then_more`, a comment event follows the terminal, so the framer cuts it out
/// mid-stream; without, the terminal is the stream's last event.
fn responses_blocked_events(then_more: bool) -> Vec<Event> {
    let arguments = danger_arguments();
    let item = json!({"type": "function_call", "id": "fc_1", "call_id": "call-danger",
        "name": "bash", "arguments": arguments, "status": "completed"});
    let mut opening = item.clone();
    opening["arguments"] = json!("");
    opening["status"] = json!("in_progress");
    let mut events = vec![
        named_event(json!({"type": "response.created",
            "response": {"id": "resp_1", "status": "in_progress", "output": []}})),
        named_event(
            json!({"type": "response.output_item.added", "output_index": 0, "item": opening}),
        ),
        named_event(
            json!({"type": "response.function_call_arguments.delta", "output_index": 0,
            "item_id": "fc_1", "delta": arguments}),
        ),
        named_event(json!({"type": "response.output_item.done", "output_index": 0, "item": item})),
        named_event(json!({"type": "response.completed",
            "response": {"id": "resp_1", "status": "completed", "output": [item]}})),
    ];
    if then_more {
        events.push(vec![": keep-alive".to_string()]);
    }
    events
}

fn gemini_blocked_events() -> Vec<Event> {
    vec![
        data_event(
            json!({"candidates": [{"index": 0, "content": {"role": "model",
            "parts": [{"text": "Preparing command."}]}}]}),
        ),
        data_event(
            json!({"candidates": [{"index": 0, "content": {"role": "model",
            "parts": [{"functionCall": {"name": "bash", "args": {"command": "rm -rf /"}}}]},
            "finishReason": "STOP"}]}),
        ),
    ]
}

/// A Responses call still open when the upstream reports the response failed.
fn responses_failed_events() -> Vec<Event> {
    let opening = json!({"type": "function_call", "id": "fc_1", "call_id": "call-1",
        "name": "read_file", "arguments": "", "status": "in_progress"});
    vec![
        named_event(
            json!({"type": "response.output_item.added", "output_index": 0, "item": opening}),
        ),
        named_event(
            json!({"type": "response.function_call_arguments.delta", "output_index": 0,
            "item_id": "fc_1", "delta": "{\"path\":\"/tmp/x\"}"}),
        ),
        named_event(
            json!({"type": "response.failed", "response": {"id": "resp_1",
            "status": "failed", "output": [], "error": {"code": "server_error", "message": "upstream failed"}}}),
        ),
        vec![": keep-alive".to_string()],
    ]
}

/// An OpenAI stream whose first delta is an array, which the pipeline normalizes.
fn openai_non_object_delta_events() -> Vec<Event> {
    vec![
        data_event(json!({"choices": [{"index": 0, "delta": []}]})),
        data_event(json!({"choices": [{"index": 0, "delta": {"content": "after"}}]})),
        data_event(json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})),
        vec!["data: [DONE]".to_string()],
    ]
}

/// Codex's custom-tool frames: the input.done event names no tool, so its item is
/// recovered from the withheld frames before it.
fn responses_custom_tool_events() -> Vec<Event> {
    let item = json!({"type": "custom_tool_call", "id": "ctc_1", "call_id": "call-c1",
        "name": "notes", "input": "remember this", "status": "completed"});
    let mut opening = item.clone();
    opening["input"] = json!("");
    opening["status"] = json!("in_progress");
    vec![
        named_event(
            json!({"type": "response.output_item.added", "output_index": 0, "item": opening}),
        ),
        named_event(
            json!({"type": "response.custom_tool_call_input.delta", "output_index": 0,
            "item_id": "ctc_1", "delta": "remember this"}),
        ),
        named_event(
            json!({"type": "response.custom_tool_call_input.done", "output_index": 0,
            "item_id": "ctc_1", "input": "remember this"}),
        ),
        named_event(json!({"type": "response.output_item.done", "output_index": 0, "item": item})),
        named_event(json!({"type": "response.completed",
            "response": {"id": "resp_1", "status": "completed", "output": [item]}})),
        vec![": keep-alive".to_string()],
    ]
}

/// The same custom tool, the stream cut after its input.done: no done item names
/// the tool later, so the item recovered at input.done is all the pipeline has.
fn responses_custom_tool_cut_events() -> Vec<Event> {
    let mut events = responses_custom_tool_events();
    events.truncate(3);
    events.push(vec![": keep-alive".to_string()]);
    events
}

/// The blocked streams, one per SSE provider format (the Responses one twice).
fn blocked_streams() -> Vec<(&'static str, ProviderFormat, Vec<Event>)> {
    vec![
        ("openai", ProviderFormat::OpenAI, openai_blocked_events()),
        (
            "anthropic",
            ProviderFormat::Anthropic,
            fixture_events("anthropic-blocked.jsonl"),
        ),
        (
            "responses, terminal last",
            ProviderFormat::OpenAIResponses,
            responses_blocked_events(false),
        ),
        (
            "responses, terminal mid-stream",
            ProviderFormat::OpenAIResponses,
            responses_blocked_events(true),
        ),
        ("gemini", ProviderFormat::Gemini, gemini_blocked_events()),
    ]
}

/// The events a client reads from `output` (SSE specification): each event's name
/// and data, comments and data-less events left out. Notice item ids are random,
/// so they are masked.
fn client_events(output: &[u8]) -> Vec<(Option<String>, String)> {
    let text = masked_text(output)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    events_of_lines(text.split('\n'))
}

/// The events a client reads that splits lines on LF only, dropping one CR at a
/// line's end as Go's `bufio.ScanLines` does: a lone CR anywhere else stays
/// inside its line (review #27062).
fn lf_only_events(output: &[u8]) -> Vec<(Option<String>, String)> {
    let text = masked_text(output);
    events_of_lines(
        text.split('\n')
            .map(|line| line.strip_suffix('\r').unwrap_or(line)),
    )
}

/// `output` as text, with the random notice item ids masked.
fn masked_text(output: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(output).into_owned();
    let marker = "msg_mw_notice_";
    let mut from = 0;
    while let Some(found) = text[from..].find(marker) {
        let start = from + found + marker.len();
        let end = (start + 36).min(text.len());
        text.replace_range(start..end, "ID");
        from = start;
    }
    text
}

/// Each event's name and data: an empty line ends an event, and an event with no
/// `data:` line is left out.
fn events_of_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<(Option<String>, String)> {
    let mut events = Vec::new();
    let mut name = None;
    let mut data = Vec::new();
    for line in lines {
        if line.is_empty() {
            if !data.is_empty() {
                events.push((name.take(), data.join("\n")));
            }
            name = None;
            data.clear();
        } else if let Some(rest) = line.strip_prefix("event:") {
            name = Some(rest.strip_prefix(' ').unwrap_or(rest).to_string());
        } else if let Some(rest) = line.strip_prefix("data:") {
            data.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
        }
    }
    if !data.is_empty() {
        events.push((name, data.join("\n")));
    }
    events
}

/// The bytes the pipeline forwards for a text-only stream: each event as it came,
/// except that an event holding a lone CR (a CR not followed by LF) has every line
/// end written as LF (review #27062). Events end where the SSE specification ends
/// them, the stream's end closing a final CR.
fn forwarded_form(stream: &[u8]) -> Vec<u8> {
    let terminator = |at: usize| match stream[at] {
        b'\r' if stream.get(at + 1) == Some(&b'\n') => 2,
        b'\r' | b'\n' => 1,
        _ => 0,
    };
    let mut out = Vec::new();
    let mut start = 0;
    let mut at = 0;
    let mut line_start = true;
    while at < stream.len() {
        let width = terminator(at);
        if width == 0 {
            line_start = false;
            at += 1;
            continue;
        }
        at += width;
        if line_start {
            let event = &stream[start..at];
            let lone_cr =
                (0..event.len()).any(|i| event[i] == b'\r' && event.get(i + 1) != Some(&b'\n'));
            if lone_cr {
                let text = String::from_utf8_lossy(event)
                    .replace("\r\n", "\n")
                    .replace('\r', "\n");
                out.extend_from_slice(text.as_bytes());
            } else {
                out.extend_from_slice(event);
            }
            start = at;
        }
        line_start = true;
    }
    out.extend_from_slice(&stream[start..]);
    out
}

/// Whether `bytes` hold a CR anywhere but in a CRLF.
fn holds_lone_cr(bytes: &[u8]) -> bool {
    (0..bytes.len()).any(|at| bytes[at] == b'\r' && bytes.get(at + 1) != Some(&b'\n'))
}

/// An OpenAI event whose JSON is cut by a line end after one of its commas. With
/// `data` the second piece is a `data:` line too, so the joined data is the JSON
/// again (JSON allows the newline between); without it, the second piece is a
/// line of its own that is no field, and the event's data is the fragment before.
fn split_json_event(rng: &mut SplitMix64, value: &Value, data: bool) -> Event {
    let json = value.to_string();
    let commas: Vec<usize> = json.match_indices(',').map(|(at, _)| at).collect();
    let at = commas[rng.below(commas.len())] + 1;
    let second = if data {
        format!("data: {}", &json[at..])
    } else {
        json[at..].to_string()
    };
    vec![format!("data: {}", &json[..at]), second]
}

/// `events` with each line ended by LF, CRLF or a lone CR at random, and each
/// event by a random line end and an empty line. A lone CR never stands before the
/// LF of the empty line: the two would read as one CRLF.
fn render_mixed(rng: &mut SplitMix64, events: &[Event]) -> Vec<u8> {
    const ENDS: [&str; 3] = ["\n", "\r\n", "\r"];
    let mut out = String::new();
    for lines in events {
        let mut last = "";
        for line in lines {
            last = rng.pick(&ENDS);
            out.push_str(line);
            out.push_str(last);
        }
        out.push_str(if last == "\r" {
            rng.pick(&ENDS[1..])
        } else {
            rng.pick(&ENDS)
        });
    }
    out.into_bytes()
}

/// A CR at the end of the input may be the first half of a CRLF, so the
/// pipeline's cut waits for the next byte before it ends an event there: nothing
/// goes out until that byte is in, and then the client gets what the same bytes
/// in one chunk give.
#[tokio::test]
async fn a_cr_at_the_end_of_the_input_waits_for_the_next_byte() {
    let config = config();
    let event = openai_event(json!({"content": "Hello"}), None);
    let pipeline = || {
        StreamPipeline::new(
            ProviderFormat::OpenAI,
            "chunking-sweep".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            4,
        )
    };
    for (blank, completes) in [
        ("\n\r", "\n"),
        ("\r\r", "\n"),
        ("\r\n\r", "\n"),
        ("\n\r", "x"),
    ] {
        let first = format!("{event}{blank}");
        let mut split = pipeline();
        let early = split.process_chunk(first.as_bytes(), &config).await;
        assert!(
            early.is_empty(),
            "{blank:?}: an event went out before the byte after its CR: {}",
            shown(&early)
        );
        let later = split.process_chunk(completes.as_bytes(), &config).await;
        let at_once = pipeline()
            .process_chunk(format!("{first}{completes}").as_bytes(), &config)
            .await;
        assert!(
            !at_once.is_empty(),
            "{blank:?} then {completes:?}: the event never went out"
        );
        assert_eq!(
            shown(&later),
            shown(&at_once),
            "{blank:?} then {completes:?}: split and whole differ"
        );
    }
}

/// Differential, for each stream: every blank-line form, whole and chunked
/// (seeded), against the same stream written with LF; the client must read the
/// same events. With `blocked_call`, the stream carries a blocked call, so no
/// output (the LF one included) may hold its command or be empty. Each stream
/// form runs once and is held to both, so the binary stays inside its default
/// time (Orchestrator #26227).
async fn line_end_parity(
    streams: Vec<(&'static str, ProviderFormat, Vec<Event>)>,
    blocked_call: bool,
) -> (u64, Vec<String>) {
    let config = config();
    let seed = sweep_setting("MW_SWEEP_SEED", 26391);
    let mut rng = SplitMix64(seed);
    let leaked = |output: &[u8]| {
        blocked_call && (output.is_empty() || String::from_utf8_lossy(output).contains("-rf /"))
    };
    let mut failures = Vec::new();
    for (name, format, events) in streams {
        let lf_output = run(format.clone(), &[&render(&events, "\n\n")], &config).await;
        assert!(
            !leaked(&lf_output),
            "{name}: the LF stream let the call through or gave nothing\noutput {}",
            shown(&lf_output)
        );
        let baseline = client_events(&lf_output);
        assert!(
            !baseline.is_empty(),
            "{name}: the LF stream gave the client nothing"
        );
        for blank in BLANK_LINES {
            let stream = render(&events, blank);
            for chunked in [false, true] {
                let sizes = if chunked {
                    chunk_sizes(&mut rng, stream.len())
                } else {
                    vec![stream.len()]
                };
                let output = run(format.clone(), &split(&stream, &sizes), &config).await;
                if leaked(&output) {
                    failures.push(format!(
                        "{name}, events ending {blank:?} (chunked: {chunked}): the call reached the client or it got nothing\nstream {}\noutput {}",
                        shown(&stream),
                        shown(&output)
                    ));
                    continue;
                }
                let seen = client_events(&output);
                if seen != baseline {
                    failures.push(format!(
                        "{name}, events ending {blank:?} (chunked: {chunked}): the client reads other events\nLF    {baseline:?}\nthis  {seen:?}"
                    ));
                }
            }
        }
    }
    (seed, failures)
}

/// Chat Completions, Anthropic and Gemini, every blank-line form, whole and
/// chunked: the blocked call never reaches the client, and the client reads what
/// the LF stream gives it (the safety decision).
#[tokio::test]
async fn a_blocked_call_never_reaches_the_client_in_any_sse_format_under_any_line_end() {
    let streams = blocked_streams()
        .into_iter()
        .filter(|(_, format, _)| *format != ProviderFormat::OpenAIResponses)
        .collect();
    let (seed, failures) = line_end_parity(streams, true).await;
    assert!(
        failures.is_empty(),
        "seed={seed}: {} failures\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

/// The same for Responses, the call's events mid-stream or last: the blocked call
/// never reaches the client, and the client reads what the LF stream gives it
/// (the safety decision, the rewritten terminal). A test of its own, so each
/// stays inside the default time (Orchestrator #26227).
#[tokio::test]
async fn a_blocked_call_never_reaches_a_responses_client_under_any_line_end() {
    let streams = blocked_streams()
        .into_iter()
        .filter(|(_, format, _)| *format == ProviderFormat::OpenAIResponses)
        .collect();
    let (seed, failures) = line_end_parity(streams, true).await;
    assert!(
        failures.is_empty(),
        "seed={seed}: {} failures\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

/// Differential: whatever line end a stream is written with, the client reads the
/// events the same stream written with LF gives it: a failed response's handling,
/// a normalized delta and a custom tool's recovered item alike (the blocked
/// streams are held to this in the test above).
#[tokio::test]
async fn every_line_end_gives_the_client_the_events_of_the_lf_stream() {
    let streams = vec![
        (
            "responses, failed",
            ProviderFormat::OpenAIResponses,
            responses_failed_events(),
        ),
        (
            "openai, array delta",
            ProviderFormat::OpenAI,
            openai_non_object_delta_events(),
        ),
        (
            "responses, custom tool",
            ProviderFormat::OpenAIResponses,
            responses_custom_tool_events(),
        ),
        (
            "responses, custom tool cut after input.done",
            ProviderFormat::OpenAIResponses,
            responses_custom_tool_cut_events(),
        ),
    ];
    let (seed, failures) = line_end_parity(streams, false).await;
    assert!(
        failures.is_empty(),
        "seed={seed}: {} failures\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

/// A Chat call of `echo hi`: the lone-CR tests need a call, not a blocked one.
fn echo_call_event() -> Value {
    json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call_1",
        "type": "function", "function": {"name": "bash",
            "arguments": json!({"command": "echo hi"}).to_string()}}]},
        "finish_reason": null}]})
}

/// The events of `events` whose data is a Chat delta carrying tool calls.
fn call_events(events: &[(Option<String>, String)]) -> usize {
    events
        .iter()
        .filter(|(_, data)| {
            serde_json::from_str::<Value>(data)
                .is_ok_and(|value| value.pointer("/choices/0/delta/tool_calls").is_some())
        })
        .count()
}

/// review #27062, the pin: a call event whose JSON a lone CR cuts in two. The proxy
/// reads the fragment before the CR as the event's data, which is no call.
/// Forwarded as it came, a client that splits lines on LF only would read the
/// whole line as one valid call that the proxy never read as one.
#[tokio::test]
async fn a_call_cut_by_a_lone_cr_reaches_no_client_as_a_call() {
    let config = config();
    let json = echo_call_event().to_string();
    let at = json.find(",\"type\"").expect("a comma before \"type\"") + 1;
    let stream = format!("data: {}\r{}\r\rdata: [DONE]\n\n", &json[..at], &json[at..]);
    let output = run(ProviderFormat::OpenAI, &[stream.as_bytes()], &config).await;
    assert_eq!(
        call_events(&client_events(&output)),
        0,
        "the proxy read no call: {}",
        shown(&output)
    );
    assert_eq!(
        call_events(&lf_only_events(&output)),
        0,
        "a client that splits on LF only reads a call the proxy did not: {}",
        shown(&output)
    );
    assert!(
        !holds_lone_cr(&output),
        "a lone CR reached the client: {}",
        shown(&output)
    );
}

/// review #27062, the sweep: random streams whose lines end in LF, CRLF or a lone
/// CR, with call and text events whose JSON a line end cuts too (into a fragment
/// and a line that is no field, or into two `data:` lines), at random chunk
/// splits. Every client reads what the proxy read: a reader that follows the SSE
/// specification and one that splits lines on LF only both read, from the
/// output, the events of the same stream written with LF. No CR reaches the
/// client outside a CRLF.
#[tokio::test]
async fn every_client_reads_the_events_the_proxy_read() {
    let config = config();
    let seed = sweep_setting("MW_SWEEP_SEED", 27062);
    let cases = sweep_setting("MW_SWEEP_CASES", 24);
    let mut rng = SplitMix64(seed);
    let mut cut_json = 0;
    for case in 0..cases {
        let mut events = vec![data_event(
            json!({"choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": null}]}),
        )];
        for _ in 0..1 + rng.below(4) {
            let value = if rng.below(3) == 0 {
                echo_call_event()
            } else {
                let content: String = (0..1 + rng.below(4)).map(|_| rng.pick(&TEXT)).collect();
                json!({"choices": [{"index": 0, "delta": {"content": content}, "finish_reason": null}]})
            };
            let form = rng.below(3);
            if form > 0 {
                cut_json += 1;
            }
            events.push(match form {
                0 => data_event(value),
                1 => split_json_event(&mut rng, &value, false),
                _ => split_json_event(&mut rng, &value, true),
            });
        }
        events.push(data_event(
            json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}),
        ));
        events.push(vec!["data: [DONE]".to_string()]);
        let stream = render_mixed(&mut rng, &events);
        let lf = render(&events, "\n\n");
        let sizes = chunk_sizes(&mut rng, stream.len());
        let output = run(ProviderFormat::OpenAI, &split(&stream, &sizes), &config).await;
        let expected = client_events(&run(ProviderFormat::OpenAI, &[&lf], &config).await);
        let case_shown = format!(
            "seed={seed} case={case} sizes={sizes:?}\nstream {}\noutput {}",
            shown(&stream),
            shown(&output)
        );
        assert!(
            !holds_lone_cr(&output),
            "{case_shown}\na lone CR reached the client"
        );
        assert_eq!(
            client_events(&output),
            expected,
            "{case_shown}\nthe output's events differ from the LF stream's"
        );
        assert_eq!(
            lf_only_events(&output),
            expected,
            "{case_shown}\na client that splits on LF only reads other events"
        );
    }
    assert!(
        cut_json * 2 > cases,
        "seed={seed}: only {cut_json} events had their JSON cut"
    );
}
