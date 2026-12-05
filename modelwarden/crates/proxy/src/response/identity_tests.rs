//! Routed terminal identity: what `session_scope_from_headers`
//! builds for display, and that it never touches the judge root (M-3).

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use mw_core::audit::InMemoryAuditStore;
use mw_core::client_identity::{
    AdjustmentKind, ClientIdentity, CwdSource, IdentityField, IdentitySource,
};
use mw_core::config::{ModelWardenConfig, heuristics::UnjudgedFlagAction};
use mw_core::types::{EnforcedOutcome, FinalAction, ToolCall};
use serde_json::{Value, json};
use std::sync::Arc;

use super::{SessionScope, session_scope_from_headers};
use crate::judge_files::JudgeClientRoot;
use crate::pipeline::SafetyPipeline;

const DISPLAY: [(&str, &str); 3] = [
    ("x-modelwarden-client", "opencode"),
    ("x-modelwarden-client-cwd", "/var/tmp/mw-u04/alpha"),
    ("x-modelwarden-host", "build-box-a"),
];

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.insert(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    map
}

fn extended<'a>(
    base: &[(&'a str, &'a str)],
    extra: &[(&'a str, &'a str)],
) -> Vec<(&'a str, &'a str)> {
    let mut all = base.to_vec();
    all.extend_from_slice(extra);
    all
}

fn with_display<'a>(pairs: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    extended(pairs, &DISPLAY)
}

fn scope(pairs: &[(&str, &str)], body: &Value) -> SessionScope {
    session_scope_from_headers(&headers(pairs), "u04-model", body)
}

fn identity(pairs: &[(&str, &str)], body: &Value) -> Option<ClientIdentity> {
    scope(pairs, body)
        .client_identity
        .map(|identity| identity.as_ref().clone())
}

/// A stated working directory in the host's native absolute form. The
/// instruction parse accepts only native absolute paths (on Windows a disk or
/// UNC prefix), so the POSIX fixture becomes `C:\var\tmp\…` there.
fn native_dir(posix: &str) -> String {
    if cfg!(windows) {
        format!("C:{}", posix.replace('/', "\\"))
    } else {
        posix.to_string()
    }
}

fn env_block(path: &str) -> Value {
    json!({"messages": [
        {"role": "system", "content": format!("<env>\nWorking directory: {path}\n</env>")},
        {"role": "user", "content": "hi"}
    ]})
}

#[test]
fn explicit_session_with_display_headers_builds_the_identity() {
    let built = identity(
        &with_display(&[("x-modelwarden-session", "ses_u04aaaaaaaa")]),
        &json!({}),
    )
    .expect("an explicit session has an identity");
    assert_eq!(built.client, "opencode");
    assert_eq!(built.cwd.as_deref(), Some("/var/tmp/mw-u04/alpha"));
    assert_eq!(built.cwd_source, Some(CwdSource::Reported));
    assert_eq!(built.host.as_deref(), Some("build-box-a"));
    assert_eq!(built.source, IdentitySource::SessionHeader);
    assert!(built.agent_id.is_none() && built.agent_type.is_none());
    assert!(built.adjusted.is_empty());
}

/// user04 terminal names: the routed name header is percent-decoded UTF-8
/// with its source label; a malformed encoding drops only the name.
#[test]
fn a_percent_encoded_terminal_name_header_is_decoded_with_its_source() {
    use mw_core::client_identity::TerminalNameSource;
    let session = [("x-modelwarden-session", "ses_u04aaaaaaaa")];
    let named = identity(
        &with_display(&extended(
            &session,
            &[
                (
                    "x-modelwarden-terminal-name",
                    "%CE%94%CE%BF%CE%BA%CE%B9%CE%BC%CE%AE%20fix",
                ),
                (
                    "x-modelwarden-terminal-name-source",
                    "opencode_session_title",
                ),
            ],
        )),
        &json!({}),
    )
    .unwrap();
    assert_eq!(named.terminal_name.as_deref(), Some("Δοκιμή fix"));
    assert_eq!(
        named.terminal_name_source,
        Some(TerminalNameSource::OpencodeSessionTitle)
    );
    // No source header: the name is kept with an unknown source.
    let sourceless = identity(
        &with_display(&extended(
            &session,
            &[("x-modelwarden-terminal-name", "pi%20work")],
        )),
        &json!({}),
    )
    .unwrap();
    assert_eq!(sourceless.terminal_name.as_deref(), Some("pi work"));
    assert_eq!(
        sourceless.terminal_name_source,
        Some(TerminalNameSource::Unknown)
    );
    // Malformed encoding or invalid UTF-8: no name, the rest unchanged.
    for bad in ["%G1x", "%C3%28", "%"] {
        let built = identity(
            &with_display(&extended(&session, &[("x-modelwarden-terminal-name", bad)])),
            &json!({}),
        )
        .unwrap();
        assert_eq!(
            (built.terminal_name, built.terminal_name_source),
            (None, None),
            "{bad}"
        );
        assert_eq!(built.host.as_deref(), Some("build-box-a"));
    }
}

#[test]
fn session_header_and_client_metadata_name_their_source() {
    let header = identity(&[("x-session-id", "pi-session-0001")], &json!({}))
        .expect("x-session-id is an explicit session");
    assert_eq!(header.source, IdentitySource::SessionHeader);
    // No display headers: the client is unknown and nothing else is invented.
    assert_eq!(header.client, "unknown");
    assert!(header.cwd.is_none() && header.cwd_source.is_none() && header.host.is_none());

    let codex = identity(
        &[],
        &json!({"client_metadata": {"session_id": "019a-codex-thread"}, "input": "hi"}),
    )
    .expect("Codex client_metadata is an explicit session");
    assert_eq!(codex.source, IdentitySource::ClientMetadata);
    assert_eq!(codex.client, "unknown");
}

/// Mistral Vibe's `x-affinity` (its session family's root id) is an explicit
/// session after the session headers and before `client_metadata`; an
/// invalid one falls back exactly as a missing one does.
#[test]
fn vibe_affinity_header_is_an_explicit_session_after_the_session_headers() {
    let root = "0199a3c1-vibe-root-a";
    let vibe = scope(&[("x-affinity", root)], &json!({}));
    assert!(vibe.is_explicit);
    assert_eq!(vibe.session_id, root);
    assert_eq!(vibe.session_source, IdentitySource::AffinityHeader);
    assert!(
        identity(&[("x-affinity", root)], &json!({})).is_some(),
        "an explicit Vibe session gets a terminal identity"
    );

    // Two roots never share a key; one root keeps its key across requests.
    let other = scope(&[("x-affinity", "0199a3c1-vibe-root-b")], &json!({}));
    assert_ne!(other.session_id, vibe.session_id);
    assert_eq!(
        scope(&[("x-affinity", root)], &json!({"id": "req-2"})).session_id,
        root
    );

    // The session headers still win, in their own order.
    for (name, value) in [
        ("x-session-id", "pi-session-0002"),
        ("x-modelwarden-session", "ses_u04bbbbbbbb"),
    ] {
        assert_eq!(
            scope(&[("x-affinity", root), (name, value)], &json!({})).session_id,
            value,
            "{name} wins over x-affinity"
        );
    }
    // x-affinity wins over Codex's client_metadata.
    let both = scope(
        &[("x-affinity", root)],
        &json!({"client_metadata": {"session_id": "019a-codex-thread"}}),
    );
    assert_eq!(
        (both.session_id.as_str(), both.session_source),
        (root, IdentitySource::AffinityHeader)
    );

    // Invalid values are ignored: today's fallback, not an explicit session.
    let over_cap = "a".repeat(257);
    for invalid in ["", "has space", "tab\there", over_cap.as_str()] {
        let fallback = scope(&[("x-affinity", invalid)], &json!({}));
        assert!(!fallback.is_explicit, "{invalid:?}");
        assert_eq!(fallback.session_id, "model:u04-model", "{invalid:?}");
    }
    let at_cap = "a".repeat(256);
    assert_eq!(
        scope(&[("x-affinity", at_cap.as_str())], &json!({})).session_id,
        at_cap
    );
}

#[test]
fn headerless_or_oversized_session_rows_have_no_identity() {
    // Headerless: the session is synthetic, so the display headers alone
    // never make an identity.
    assert!(identity(&with_display(&[]), &json!({})).is_none());
    assert!(identity(&with_display(&[]), &json!({"id": "req-1"})).is_none());
    assert!(!scope(&with_display(&[]), &json!({})).is_explicit);

    // An explicit session header over the hook limit (256 bytes) is still
    // the session, but it gets no identity; exactly 256 bytes does.
    let oversized = "s".repeat(257);
    let oversized_scope = scope(
        &extended(&[("x-modelwarden-session", oversized.as_str())], &DISPLAY),
        &json!({}),
    );
    assert!(oversized_scope.is_explicit);
    assert!(oversized_scope.client_identity.is_none());
    let at_cap = "s".repeat(256);
    assert!(
        identity(
            &extended(&[("x-modelwarden-session", at_cap.as_str())], &DISPLAY),
            &json!({})
        )
        .is_some()
    );

    // An invalid client_metadata session falls back to a synthetic session.
    let long_thread = "t".repeat(257);
    assert!(
        identity(
            &with_display(&[]),
            &json!({"client_metadata": {"session_id": long_thread}})
        )
        .is_none()
    );
}

/// The root a loopback reader sees: the proxy's own resolution. A proxied
/// request also keeps the agent's spelling for a remote wrapper
/// (`JudgeClientRoot::Reported`), which loopback never reads.
fn loopback_root(scope: &SessionScope) -> Option<JudgeClientRoot> {
    scope
        .judge_client_root
        .as_ref()
        .and_then(JudgeClientRoot::local)
        .cloned()
}

#[test]
fn instruction_stated_cwd_is_marked_instructions() {
    // A stated directory that does not exist on the proxy host is still shown
    // (a remote client named a project); the judge root stays unset.
    let stated = native_dir("/var/tmp/mw-u04-absent/gamma");
    let body = env_block(&stated);
    let built = scope(&[("x-modelwarden-session", "ses_u04cccccccc")], &body);
    let identity_cwd = built.client_identity.as_deref().unwrap();
    assert_eq!(identity_cwd.cwd.as_deref(), Some(stated.as_str()));
    assert_eq!(identity_cwd.cwd_source, Some(CwdSource::Instructions));
    assert_eq!(loopback_root(&built), None);
    assert!(matches!(
        &built.judge_client_root,
        Some(JudgeClientRoot::Reported { raw, .. }) if raw == &stated
    ));

    // Codex states it in <environment_context>; pi in a bare <cwd> block.
    let codex = json!({"client_metadata": {"session_id": "019a-codex-thread"},
        "input": [{"role": "user", "content": [{"type": "input_text",
            "text": format!("<environment_context>\n  <cwd>{stated}</cwd>\n</environment_context>")}]}]});
    let codex_identity = identity(&[], &codex).unwrap();
    assert_eq!(codex_identity.cwd.as_deref(), Some(stated.as_str()));
    assert_eq!(codex_identity.cwd_source, Some(CwdSource::Instructions));
    let pi =
        json!({"messages": [{"role": "system", "content": format!("<cwd>\n{stated}\n</cwd>")}]});
    assert_eq!(
        identity(&[("x-modelwarden-session", "pi-1")], &pi)
            .unwrap()
            .cwd_source,
        Some(CwdSource::Instructions)
    );

    // The display header wins over the instructions.
    let reported = identity(
        &with_display(&[("x-modelwarden-session", "ses_u04cccccccc")]),
        &body,
    )
    .unwrap();
    assert_eq!(reported.cwd.as_deref(), Some("/var/tmp/mw-u04/alpha"));
    assert_eq!(reported.cwd_source, Some(CwdSource::Reported));

    // Conflicting statements, or a statement outside the instructions, show
    // no directory.
    let other = native_dir("/var/tmp/other");
    let conflicting =
        json!({"system": format!("Working directory: {stated}\nWorking directory: {other}")});
    let none = identity(&[("x-modelwarden-session", "s-1")], &conflicting).unwrap();
    assert!(none.cwd.is_none() && none.cwd_source.is_none());
    let user_text =
        json!({"messages": [{"role": "user", "content": format!("Working directory: {stated}")}]});
    assert!(
        identity(&[("x-modelwarden-session", "s-1")], &user_text)
            .unwrap()
            .cwd
            .is_none()
    );
}

#[test]
fn instruction_stated_cwd_passes_the_sanitizer() {
    // A zero-width space is not whitespace, so the instruction parse keeps
    // it; the display copy removes it and says so.
    let hidden = native_dir("/var/tmp/mw\u{200B}-u04/delta");
    let shown = identity(&[("x-modelwarden-session", "s-1")], &env_block(&hidden)).unwrap();
    assert_eq!(
        shown.cwd.as_deref(),
        Some(native_dir("/var/tmp/mw-u04/delta").as_str())
    );
    assert!(shown.was_adjusted(IdentityField::Cwd, AdjustmentKind::Cleaned));
}

#[test]
fn invalid_client_label_is_unknown_and_header_values_are_bounded() {
    for label in ["open code", "opencode!", "", &"c".repeat(65)] {
        let built = identity(
            &[
                ("x-modelwarden-session", "s-1"),
                ("x-modelwarden-client", label),
            ],
            &json!({}),
        )
        .unwrap();
        assert_eq!(built.client, "unknown", "label {label:?}");
    }
    assert_eq!(
        identity(
            &[
                ("x-modelwarden-session", "s-1"),
                ("x-modelwarden-client", "pi")
            ],
            &json!({})
        )
        .unwrap()
        .client,
        "pi"
    );

    // An over-cap host is shortened with a marker, never dropped.
    let long_host = "h".repeat(200);
    let truncated = identity(
        &[
            ("x-modelwarden-session", "s-1"),
            ("x-modelwarden-host", long_host.as_str()),
        ],
        &json!({}),
    )
    .unwrap();
    assert!(truncated.host.as_deref().unwrap().ends_with('…'));
    assert!(truncated.was_adjusted(IdentityField::Host, AdjustmentKind::Truncated));

    // A header value that is not visible ASCII is ignored (never a request
    // failure): the instruction-stated directory is shown instead.
    let mut map = headers(&[("x-modelwarden-session", "s-1")]);
    map.insert(
        "x-modelwarden-client-cwd",
        HeaderValue::from_bytes(b"/home/u04/\xd0\x9f").unwrap(),
    );
    map.insert(
        "x-modelwarden-host",
        HeaderValue::from_bytes(b"h\xc3\xb6st").unwrap(),
    );
    let epsilon = native_dir("/var/tmp/mw-u04/epsilon");
    let fallback = session_scope_from_headers(&map, "m", &env_block(&epsilon))
        .client_identity
        .unwrap();
    assert_eq!(fallback.cwd.as_deref(), Some(epsilon.as_str()));
    assert_eq!(fallback.cwd_source, Some(CwdSource::Instructions));
    assert!(fallback.host.is_none());
}

/// Guard (M-3): the display headers never change the judge's file root, and
/// `x-modelwarden-cwd` never feeds the display copy.
#[test]
fn routed_identity_headers_do_not_change_the_judge_root() {
    let a = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let b = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let a_root = a.path().canonicalize().unwrap();
    let a_path = a_root.to_str().unwrap().to_string();
    let b_path = b
        .path()
        .canonicalize()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let known_a = Some(JudgeClientRoot::Known(a_root.clone()));
    let session = ("x-modelwarden-session", "ses_u04root");
    let display_b = [
        ("x-modelwarden-client", "opencode"),
        ("x-modelwarden-client-cwd", b_path.as_str()),
        ("x-modelwarden-host", "laptop-b"),
    ];

    // Instruction-stated root: identical with and without display headers.
    let stated = env_block(&a_path);
    for pairs in [
        vec![session],
        extended(&[session], &display_b),
        display_b.to_vec(),
        vec![],
    ] {
        let built = scope(&pairs, &stated);
        assert_eq!(loopback_root(&built), known_a, "{pairs:?}");
    }
    assert_eq!(
        scope(&extended(&[session], &display_b), &stated)
            .client_identity
            .unwrap()
            .cwd
            .as_deref(),
        Some(b_path.as_str())
    );

    // `x-modelwarden-cwd` stays authoritative for the root; the display copy
    // shows the display header, never `x-modelwarden-cwd`.
    let root_header = ("x-modelwarden-cwd", a_path.as_str());
    let with_root = scope(&extended(&[session, root_header], &display_b), &json!({}));
    assert_eq!(loopback_root(&with_root), known_a);
    let shown = with_root.client_identity.unwrap();
    assert_eq!(shown.cwd.as_deref(), Some(b_path.as_str()));
    assert_eq!(shown.cwd_source, Some(CwdSource::Reported));
    let root_only = scope(&[session, root_header], &json!({}));
    assert_eq!(loopback_root(&root_only), known_a);
    assert!(root_only.client_identity.unwrap().cwd.is_none());

    // A display cwd alone never becomes a root, and an invalid
    // `x-modelwarden-cwd` stays an explicit unknown root.
    assert_eq!(
        loopback_root(&scope(&extended(&[session], &display_b), &json!({}))),
        None
    );
    assert!(matches!(
        loopback_root(&scope(
            &extended(
                &[session, ("x-modelwarden-cwd", "relative/dir")],
                &display_b
            ),
            &json!({})
        )),
        Some(JudgeClientRoot::Unknown(_))
    ));
    // And the root function itself is unchanged by the display headers.
    assert_eq!(
        crate::judge_files::client_root_from_request(None, &stated),
        known_a
    );
}

#[tokio::test]
async fn refused_ask_audit_records_only_the_admitted_client_identity() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let key_path = directory.path().join("audit-chain-key");
    mw_core::sensitive_file::write_sensitive_file_sync(&key_path, &[7_u8; 32]).unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.heuristics.unjudged_flag_action = UnjudgedFlagAction::Ask;
    config.loop_prevention.enabled = false;
    config.audit.enabled = true;
    config.audit.log_denied = true;
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.audit_chain.signing_key_path = key_path.display().to_string();
    config.heuristic_patterns.push(json!({
        "name": "identity-ask-fixture",
        "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": "mw-native-ask"}},
        "risk_level": "high",
        "enabled": "judge"
    }));

    let reported = scope(
        &with_display(&[("x-modelwarden-session", "ses_u04identity")]),
        &json!({}),
    )
    .client_identity
    .expect("an explicit session carries the reported identity");
    for (id, identity) in [
        ("call_identity", Some(reported.clone())),
        ("call_missing_identity", None),
    ] {
        let audit = Arc::new(InMemoryAuditStore::new(8));
        let mut pipeline = SafetyPipeline::with_config(4, &config).with_audit_store(audit.clone());
        pipeline.set_client_identity(identity.clone());
        let evaluation = pipeline
            .evaluate(
                "00000000-0000-0000-0000-0000000000a4",
                "ses_u04identity",
                &ToolCall {
                    provider: "openai".into(),
                    call_id: id.into(),
                    name: "bash".into(),
                    arguments: json!({"command": "echo mw-native-ask"}),
                    index: Some(0),
                },
                &config,
            )
            .await;
        assert_eq!(evaluation.final_action, FinalAction::Ask);
        assert_eq!(evaluation.judge_attempt_count, 0);
        let rows = audit.events();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].call_id.as_deref(), Some(id));
        assert_eq!(rows[0].final_action, "Ask");
        assert_eq!(
            rows[0].enforced_outcome,
            Some(EnforcedOutcome::BlockedApprovalsOff)
        );
        assert!(rows[0].was_blocked());
        assert_eq!(rows[0].client_identity.as_deref(), identity.as_deref());
    }
}
