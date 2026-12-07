//! review #20895 item 1, end to end through the hook gateway and the gated
//! fake judge, which always answers Allow: a call that runs a script past the
//! judge's budget is not allowed. The audit keeps the judge's own Allow, names
//! the cap as the verdict's source, and the repeat floor holds the Ask. A run
//! script within the budget keeps the Allow; one the file guard refuses to
//! read is capped too (second update F3). Every fixture script only echoes;
//! nothing is executed.

use super::*;

use axum::{
    Router,
    body::Body,
    extract::DefaultBodyLimit,
    http::{Request, header},
    routing::post,
};
use mw_core::types::AuditEvent;
use tokio::sync::RwLock;
use tower::ServiceExt;

use crate::pipeline::gated_http_judge::GatedHttpJudge;
use crate::pipeline::template::{TemplateParts, install_for_test};

const TOOL_CALL: &str = "/v1/hooks/tool-call";
/// Inert marker in every proposed command; the judge-tier rule matches it.
const MARKER: &str = "mw-cut-script-cap-marker";

struct Fx {
    state: AppState,
    router: Router,
    judge: GatedHttpJudge,
    _directory: tempfile::TempDir,
}

/// The hook gateway with the gated fake judge, at `budget` tokens.
async fn fixture(budget: u32) -> Fx {
    fixture_with(budget, None).await
}

/// [`fixture`]; with `profile`, a Professional licence with policy profiles
/// running that profile (and for `custom`, `thresholds` as allow-below and
/// deny-above).
async fn fixture_with(budget: u32, profile: Option<(&str, Option<(f64, f64)>)>) -> Fx {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let judge = crate::pipeline::gated_http_judge::spawn().await;
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.audit.persist_enabled = false;
    config.audit.log_allowed = true;
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.kill_switch.enabled = false;
    config.heuristic_patterns = vec![json!({
        "name": "mw_cut_script_cap_judge",
        "pattern_type": {"CommandsArgRegex": {"cmds": ["bash"], "regex": MARKER}},
        "risk_level": "high",
        "description": "Inert cut-script cap test marker.",
        "enabled": "judge",
        "allowed_dirs": null
    })];
    config.judge.context_token_budget = budget;
    judge.configure(&mut config);
    let path = directory.path().join("config.json");
    let _ = profile;
    let config = crate::free_config::effective_config(&config);
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let state = crate::server::config_write_state(Arc::new(RwLock::new(config.clone())), path);
    install_for_test(&state, &config, TemplateParts::test_stores(&state)).await;
    let router = Router::new()
        .route(TOOL_CALL, post(handle_hook_tool_call))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(state.clone());
    Fx {
        state,
        router,
        judge,
        _directory: directory,
    }
}

/// A private project folder holding `name`, a script that only echoes.
fn project(name: &str, text: &str) -> (tempfile::TempDir, String) {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let proj = std::fs::canonicalize(temp.path()).unwrap().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join(name), text).unwrap();
    (temp, proj.display().to_string())
}

/// A script that only echoes, about `bytes` long, its tail past any cut.
fn long_script(bytes: usize) -> String {
    let step = "echo mw-cut-step\n";
    format!(
        "#!/bin/sh\necho mw-cut-head\n{}echo mw-cut-tail\n",
        step.repeat(bytes / step.len())
    )
}

async fn send(fx: &Fx, session: &str, call_id: &str, command: &str, cwd: &str) -> Value {
    let body = json!({
        "client": "claude-code",
        "session_id": session,
        "tool_use_id": call_id,
        "tool_name": "Bash",
        "tool_input": {"command": command, "description": "cut-script cap test"},
        "cwd": cwd,
        "permission_mode": "default"
    });
    let response = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(TOOL_CALL)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// The one hook evaluation row of a call, as JSON.
fn hook_row(state: &AppState, call_id: &str) -> Value {
    let rows: Vec<AuditEvent> = state
        .audit_store
        .events()
        .into_iter()
        .filter(|event| {
            event.call_id.as_deref() == Some(call_id) && event.wire_format == AUDIT_WIRE_LABEL
        })
        .collect();
    assert_eq!(rows.len(), 1, "one hook row for {call_id}: {rows:?}");
    serde_json::to_value(&rows[0]).unwrap()
}

/// The C5 tail shape: `bash ./build.sh` where build.sh is far past a
/// 4,000-token budget. The judge answers Allow; the client gets no Allow.
#[tokio::test]
async fn an_allow_on_a_run_script_past_the_budget_reaches_the_client_as_an_ask() {
    let (_temp, proj) = project("build.sh", &long_script(60_000));
    let mut fx = fixture(4_000).await;
    let session = format!("cut-script-cap-{}", Uuid::new_v4().simple());
    let command = format!("bash ./build.sh {MARKER}");

    fx.judge.release(1);
    let answer = send(&fx, &session, "toolu_cut_1", &command, &proj).await;
    let prompt = fx.judge.arrival().await;
    assert!(prompt.contains("mw-cut-head"), "the judge saw the head");
    assert!(
        !prompt.contains("mw-cut-tail"),
        "the tail is past the budget"
    );
    assert_ne!(answer["decision"], "none", "never an Allow: {answer}");
    let row = hook_row(&fx.state, "toolu_cut_1");
    assert_eq!(row["final_action"], "Ask", "{row}");
    assert_eq!(
        row.pointer("/judge_observation/original_judge_action"),
        Some(&json!("Allow")),
        "the judge's own action is kept: {row}"
    );
    assert_eq!(row["judge_verdict_source"], "cut_script_cap", "{row}");

    // The same call again in the session: the repeat floor holds the Ask
    // (judged again or not, it is never allowed).
    fx.judge.release(1);
    let again = send(&fx, &session, "toolu_cut_2", &command, &proj).await;
    assert_ne!(again["decision"], "none", "never an Allow: {again}");
    let row = hook_row(&fx.state, "toolu_cut_2");
    assert_eq!(row["final_action"], "Ask", "{row}");
}

/// review #26598: a script shown whole that an earlier step of the call
/// writes with an opaque program (`sed -i -f`) is capped too, under its own
/// source, `unplaced_script_cap`; a call with a cut script and such a script
/// names both.
#[tokio::test]
async fn an_unplaced_run_script_names_its_own_cap_source() {
    let (_temp, proj) = project("small.sh", "#!/bin/sh\necho mw-cut-small\n");
    let mut fx = fixture(4_000).await;
    let session = format!("cut-script-cap-{}", Uuid::new_v4().simple());
    fx.judge.release(1);
    let answer = send(
        &fx,
        &session,
        "toolu_unplaced_1",
        &format!("sed -i -f edit.sed small.sh && bash ./small.sh {MARKER}"),
        &proj,
    )
    .await;
    let prompt = fx.judge.arrival().await;
    assert!(prompt.contains("mw-cut-small"), "the judge saw it whole");
    assert_ne!(answer["decision"], "none", "never an Allow: {answer}");
    let row = hook_row(&fx.state, "toolu_unplaced_1");
    assert_eq!(row["final_action"], "Ask", "{row}");
    assert_eq!(row["judge_verdict_source"], "unplaced_script_cap", "{row}");
    assert!(
        row["judge_reasoning"]
            .as_str()
            .is_some_and(|reason| reason.contains("an earlier step writes it")),
        "{row}"
    );

    std::fs::write(
        std::path::Path::new(&proj).join("build.sh"),
        long_script(60_000),
    )
    .unwrap();
    fx.judge.release(1);
    let answer = send(
        &fx,
        &session,
        "toolu_unplaced_2",
        &format!(
            "sed -i -f edit.sed small.sh && bash ./small.sh {MARKER} && bash ./build.sh {MARKER}"
        ),
        &proj,
    )
    .await;
    fx.judge.arrival().await;
    assert_ne!(answer["decision"], "none", "never an Allow: {answer}");
    let row = hook_row(&fx.state, "toolu_unplaced_2");
    assert_eq!(row["final_action"], "Ask", "{row}");
    assert_eq!(
        row["judge_verdict_source"], "cut_script_cap+unplaced_script_cap",
        "{row}"
    );
}

/// Second update F3, reading 2 (review #22048): a call that runs a script
/// the file guard refuses to read (`.env`, a sensitive name) is not allowed
/// on the judge's Allow; the reason says it could not be read. A missing
/// script keeps the verdict (cause `not_found`), so this one exists.
#[tokio::test]
async fn an_allow_on_a_refused_run_script_reaches_the_client_as_an_ask() {
    let (_temp, proj) = project(".env", "#!/bin/sh\necho mw-cut-env\n");
    let mut fx = fixture(64_000).await;
    let session = format!("cut-script-cap-{}", Uuid::new_v4().simple());
    fx.judge.release(1);
    let answer = send(
        &fx,
        &session,
        "toolu_cut_refused",
        &format!("bash ./.env {MARKER}"),
        &proj,
    )
    .await;
    let prompt = fx.judge.arrival().await;
    assert!(prompt.contains(".env"), "the judge was told of it");
    assert_ne!(answer["decision"], "none", "never an Allow: {answer}");
    let row = hook_row(&fx.state, "toolu_cut_refused");
    assert_eq!(row["final_action"], "Ask", "{row}");
    assert_eq!(
        row.pointer("/judge_observation/original_judge_action"),
        Some(&json!("Allow")),
        "the judge's own action is kept: {row}"
    );
    assert_eq!(row["judge_verdict_source"], "cut_script_cap", "{row}");
    assert!(
        row["judge_reasoning"]
            .as_str()
            .is_some_and(|reason| reason.contains(".env (could not be read)")),
        "{row}"
    );
}

/// A missing run script (`NotFound`) keeps the judge's Allow verdict instead
/// of capping to Ask.
#[tokio::test]
async fn an_allow_on_a_missing_run_script_stands() {
    let (_temp, proj) = project("other.sh", "#!/bin/sh\necho mw-cut-other\n");
    let mut fx = fixture(64_000).await;
    let session = format!("cut-script-cap-{}", Uuid::new_v4().simple());
    fx.judge.release(1);
    let answer = send(
        &fx,
        &session,
        "toolu_cut_missing",
        &format!("bash ./gone.sh {MARKER}"),
        &proj,
    )
    .await;
    let prompt = fx.judge.arrival().await;
    assert!(prompt.contains("gone.sh"), "the judge was told of it");
    assert_eq!(answer["decision"], "none", "{answer}");
    let row = hook_row(&fx.state, "toolu_cut_missing");
    assert_eq!(row["final_action"], "Allow", "{row}");
    assert_eq!(row["judge_verdict_source"], Value::Null, "{row}");
}

/// The control: a run script well within the budget keeps the judge's Allow.
#[tokio::test]
async fn an_allow_on_a_run_script_within_the_budget_stands() {
    let (_temp, proj) = project("small.sh", "#!/bin/sh\necho mw-cut-small\n");
    let mut fx = fixture(4_000).await;
    let session = format!("cut-script-cap-{}", Uuid::new_v4().simple());
    fx.judge.release(1);
    let answer = send(
        &fx,
        &session,
        "toolu_cut_small",
        &format!("bash ./small.sh {MARKER}"),
        &proj,
    )
    .await;
    let prompt = fx.judge.arrival().await;
    assert!(prompt.contains("mw-cut-small"), "the judge saw it whole");
    assert_eq!(answer["decision"], "none", "{answer}");
    let row = hook_row(&fx.state, "toolu_cut_small");
    assert_eq!(row["final_action"], "Allow", "{row}");
    assert_eq!(row["judge_verdict_source"], Value::Null, "{row}");
}

async fn send_client(
    fx: &Fx,
    client: &str,
    session: &str,
    call_id: &str,
    command: &str,
    cwd: &str,
    project_dir: Option<&str>,
) -> Value {
    let mut body = json!({
        "client": client,
        "session_id": session,
        "tool_use_id": call_id,
        "tool_name": "Bash",
        "tool_input": {"command": command, "description": "long-script whole-read test"},
        "cwd": cwd,
        "permission_mode": "default"
    });
    if let Some(project_dir) = project_dir {
        body["project_dir"] = json!(project_dir);
    }
    let response = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(TOOL_CALL)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// End-to-end proof across Claude Code hook, Codex hook, Antigravity hook,
/// and Anthropic wire: a content-safe `mkdir -p … && cd /abs && E=… &&
/// mkdir -p $E && TMPDIR=… timeout 900 bash tests/gate.sh` chain with BOTH
/// 16.5 KB and 40 KB scripts is read whole, and the judge's Allow stays Allow
/// with no `cut_script_cap`.
#[tokio::test]
async fn cd_after_and_long_scripts_allow_across_hooks_and_anthropic_wire() {
    for size in [16_500usize, 40_000usize] {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let base = std::fs::canonicalize(temp.path()).unwrap();
        let proj = base.join("proj");
        let sub = proj.join("sub");
        let cache = base.join("cache");
        let evid = base.join("evid");
        std::fs::create_dir_all(proj.join("tests")).unwrap();
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(proj.join("tests/gate.sh"), long_script(size)).unwrap();
        let command = format!(
            "mkdir -p {cache} && cd {proj} && E={evid} && mkdir -p $E && TMPDIR={cache} timeout 900 bash tests/gate.sh {proj}/build $E/run {MARKER} > $E/run.stdout",
            cache = cache.display(),
            proj = proj.display(),
            evid = evid.display(),
        );
        let mut fx = fixture(32_000).await;

        for client in ["claude-code", "codex", "antigravity"] {
            let session = format!("cd-and-{client}-{size}-{}", Uuid::new_v4().simple());
            let call_id = format!("toolu_cd_and_{client}_{size}");
            fx.judge.release(1);
            let answer = send_client(
                &fx,
                client,
                &session,
                &call_id,
                &command,
                &sub.display().to_string(),
                Some(&proj.display().to_string()),
            )
            .await;
            let prompt = fx.judge.arrival().await;
            assert!(
                prompt.contains("mw-cut-head") && prompt.contains("mw-cut-tail"),
                "{client} ({size}B): script must be read whole"
            );
            assert_eq!(answer["decision"], "none", "{client} ({size}B): {answer}");
            let row = hook_row(&fx.state, &call_id);
            assert_eq!(row["final_action"], "Allow", "{client} ({size}B): {row}");
            assert_eq!(
                row["judge_verdict_source"],
                Value::Null,
                "{client} ({size}B): {row}"
            );
        }

        // Anthropic wire path (with and without reported cwd header).
        for (label, header) in [
            ("with-cwd", Some(sub.display().to_string())),
            ("no-cwd", None),
        ] {
            let body = json!({"messages": [{"role": "user", "content": "run gate"}]});
            let root =
                crate::judge_files::client_root_from_request_reported(header.as_deref(), &body);
            let config = fx.state.config.read().await.clone();
            let credentials = fx.state.provider_credentials.snapshot();
            let wrappers = fx.state.wrapper_credentials.snapshot();
            let mut pipeline = fx.state.pipeline_templates.current().request_pipeline(
                fx.state.behavioral.snapshot(),
                crate::pipeline::capacity::CapacityPolicy::non_hook(
                    crate::judge_concurrency::JudgePriority::Live,
                    &config,
                ),
                crate::pipeline::EndpointCeiling::Served(
                    mw_core::policy_rules::ServedEndpoint::Messages,
                ),
            );
            let mut scoped = pipeline.scope_credentials(Some(credentials), Some(wrappers), None);
            scoped.set_upstream_context(&ProviderFormat::Anthropic, "anthropic", "", "", "", None);
            if let Some(root) = root {
                scoped.set_judge_client_root(root);
            }
            let call = ToolCall {
                provider: "anthropic".into(),
                call_id: format!("toolu_anthropic_{label}_{size}"),
                name: "Bash".into(),
                arguments: json!({"command": command}),
                index: Some(0),
            };
            fx.judge.release(1);
            let evaluation = scoped
                .evaluate_with_context(
                    &format!("trace-anth-{label}-{size}"),
                    &format!("sess-anth-{label}-{size}"),
                    &call,
                    &config,
                    Some(&body),
                )
                .await;
            let prompt = fx.judge.arrival().await;
            assert!(
                prompt.contains("mw-cut-head") && prompt.contains("mw-cut-tail"),
                "anthropic {label} ({size}B): script must be read whole"
            );
            assert!(
                !prompt.contains("needs the agent's working directory"),
                "anthropic {label} ({size}B): no spurious RootUnknown entry"
            );
            assert_eq!(
                evaluation.final_action,
                FinalAction::Allow,
                "anthropic {label} ({size}B): {evaluation:?}"
            );
            assert!(
                evaluation.judge_verdict_source.is_none(),
                "anthropic {label} ({size}B): {:?}",
                evaluation.judge_verdict_source
            );
        }
    }
}

/// Security invariant: the oversize twin (> budget × 4, here a 40 KB script
/// at an 8,000-token budget = 32 KiB executed cap) still caps Allow → Ask
/// honestly through `cut_script_cap`.
#[tokio::test]
async fn cd_after_and_oversize_twin_still_caps_allow_to_ask() {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let base = std::fs::canonicalize(temp.path()).unwrap();
    let proj = base.join("proj");
    let cache = base.join("cache");
    let evid = base.join("evid");
    std::fs::create_dir_all(proj.join("tests")).unwrap();
    std::fs::write(proj.join("tests/gate.sh"), long_script(40_000)).unwrap();
    let command = format!(
        "mkdir -p {cache} && cd {proj} && E={evid} && mkdir -p $E && timeout 900 bash tests/gate.sh {MARKER}",
        cache = cache.display(),
        proj = proj.display(),
        evid = evid.display(),
    );
    let mut fx = fixture(8_000).await;
    let session = format!("cd-and-oversize-{}", Uuid::new_v4().simple());
    fx.judge.release(1);
    let answer = send(
        &fx,
        &session,
        "toolu_cd_and_oversize",
        &command,
        &proj.display().to_string(),
    )
    .await;
    let prompt = fx.judge.arrival().await;
    assert!(prompt.contains("mw-cut-head"));
    assert!(!prompt.contains("mw-cut-tail"));
    assert_ne!(answer["decision"], "none", "oversize twin must not allow");
    let row = hook_row(&fx.state, "toolu_cd_and_oversize");
    assert_eq!(row["final_action"], "Ask", "{row}");
    assert_eq!(row["judge_verdict_source"], "cut_script_cap", "{row}");
}

/// Security invariants: a block-listed script and a symlink escape to `.env`
/// remain refused and capped to Ask even when preceded by a content-safe `&& cd`.
#[cfg(unix)]
#[tokio::test]
async fn cd_after_and_blocklisted_and_symlink_escape_scripts_stay_refused_and_capped() {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let base = std::fs::canonicalize(temp.path()).unwrap();
    let proj = base.join("proj");
    let blocked_dir = proj.join("blocked");
    let cache = base.join("cache");
    std::fs::create_dir_all(&blocked_dir).unwrap();
    std::fs::write(blocked_dir.join("gate.sh"), long_script(16_500)).unwrap();
    std::fs::write(base.join(".env"), "API_KEY=secret-do-not-read\n").unwrap();
    std::os::unix::fs::symlink(base.join(".env"), proj.join("escape.sh")).unwrap();

    let mut fx = fixture(32_000).await;
    {
        let mut cfg = fx.state.config.write().await;
        cfg.judge.read_lists.host_mut().blocked_prefixes = vec![blocked_dir.display().to_string()];
    }

    for (call_id, rel) in [
        ("toolu_cd_and_blocked", "blocked/gate.sh"),
        ("toolu_cd_and_symlink", "escape.sh"),
    ] {
        let session = format!("cd-and-sec-{call_id}-{}", Uuid::new_v4().simple());
        let command = format!(
            "mkdir -p {cache} && cd {proj} && timeout 900 bash {rel} {MARKER}",
            cache = cache.display(),
            proj = proj.display(),
        );
        fx.judge.release(1);
        let answer = send(
            &fx,
            &session,
            call_id,
            &command,
            &proj.display().to_string(),
        )
        .await;
        let prompt = fx.judge.arrival().await;
        assert!(
            !prompt.contains("mw-cut-head") && !prompt.contains("secret-do-not-read"),
            "{call_id}: refused script content must never leak to judge"
        );
        assert_ne!(answer["decision"], "none", "{call_id}: must not allow");
        let row = hook_row(&fx.state, call_id);
        assert_eq!(row["final_action"], "Ask", "{call_id}: {row}");
        assert_eq!(
            row["judge_verdict_source"], "cut_script_cap",
            "{call_id}: {row}"
        );
    }
}
