//! Look-back fix 2: the judge's root is two things — the base relative paths
//! are joined to, and the containment boundary. Today both are the reported
//! `cwd`. These pins describe the decided split: the base stays `cwd`, and the
//! boundary widens to `project_dir` (Claude Code's `CLAUDE_PROJECT_DIR`) when
//! `cwd` lies inside it and it is not `/`, not `$HOME` and not a parent of
//! `$HOME`.
//!
//! Every fixture proposes harmless `echo` commands; nothing is executed. The
//! judge is a gated loopback fake, so these tests read the prompt it received
//! and the audit row that recorded the call.

use super::*;

use axum::{
    Router,
    body::Body,
    extract::DefaultBodyLimit,
    http::{Request, header},
    routing::post,
};
use mw_core::types::AuditEvent;
// `Path` appears only in the unix-gated `root_path`/`proj_path` signatures.
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use tokio::sync::RwLock;
use tower::ServiceExt;

use crate::pipeline::gated_http_judge::GatedHttpJudge;
use crate::pipeline::template::{TemplateParts, install_for_test};

const TOOL_CALL: &str = "/v1/hooks/tool-call";
const TOOL_OUTCOME: &str = "/v1/hooks/tool-outcome";
/// Inert marker in every proposed command; the judge-tier rule matches it.
const MARKER: &str = "mw-root-boundary-marker";

struct Fx {
    state: AppState,
    router: Router,
    judge: Option<GatedHttpJudge>,
    _directory: tempfile::TempDir,
}

fn pattern() -> Value {
    json!({
        "name": "mw_root_boundary_judge",
        "pattern_type": {"CommandsArgRegex": {"cmds": ["bash", "cat", "echo"], "regex": MARKER}},
        "risk_level": "high",
        "description": "Inert root-boundary test marker.",
        "enabled": "judge",
        "allowed_dirs": null
    })
}

/// The hook gateway on per-request pipelines with the gated fake judge.
async fn fixture(configure: impl FnOnce(&mut ModelWardenConfig)) -> Fx {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let judge = Some(crate::pipeline::gated_http_judge::spawn().await);
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.audit.persist_enabled = false;
    config.audit.log_allowed = true;
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.kill_switch.enabled = false;
    config.heuristic_patterns = vec![pattern()];
    if let Some(judge) = &judge {
        judge.configure(&mut config);
    }
    configure(&mut config);
    let config = crate::free_config::effective_config(&config);
    let path = directory.path().join("config.json");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let state = crate::server::config_write_state(Arc::new(RwLock::new(config.clone())), path);
    install_for_test(&state, &config, TemplateParts::test_stores(&state)).await;
    let router = Router::new()
        .route(TOOL_CALL, post(handle_hook_tool_call))
        .route(TOOL_OUTCOME, post(handle_hook_tool_outcome))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(state.clone());
    Fx {
        state,
        router,
        judge,
        _directory: directory,
    }
}

fn claude(
    session: &str,
    tool_use_id: &str,
    command: &str,
    cwd: &str,
    project_dir: Option<&str>,
) -> Value {
    let mut body = json!({
        "client": "claude-code",
        "session_id": session,
        "tool_use_id": tool_use_id,
        "tool_name": "Bash",
        "tool_input": {"command": command, "description": "root-boundary test"},
        "cwd": cwd,
        "permission_mode": "default"
    });
    if let Some(project_dir) = project_dir {
        body["project_dir"] = json!(project_dir);
    }
    body
}

fn session() -> String {
    format!("root-boundary-{}", Uuid::new_v4().simple())
}

async fn send(router: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Every audit row recorded for `call_id`.
fn rows(state: &AppState, call_id: &str) -> Vec<AuditEvent> {
    state
        .audit_store
        .events()
        .into_iter()
        .filter(|event| event.call_id.as_deref() == Some(call_id))
        .collect()
}

/// The one hook evaluation row of a call.
fn hook_row(state: &AppState, call_id: &str) -> AuditEvent {
    let rows: Vec<_> = rows(state, call_id)
        .into_iter()
        .filter(|event| event.wire_format == AUDIT_WIRE_LABEL)
        .collect();
    assert_eq!(rows.len(), 1, "one hook row for {call_id}: {rows:?}");
    rows.into_iter().next().unwrap()
}

/// Send one judged hook call and return (judge prompt, its one hook row).
async fn judged(fx: &mut Fx, body: Value, call_id: &str) -> (String, AuditEvent) {
    if let Some(judge) = fx.judge.as_ref() {
        judge.release(1);
    }
    let (status, answer) = send(&fx.router, TOOL_CALL, body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let prompt = fx.judge.as_mut().unwrap().arrival().await;
    let row = hook_row(&fx.state, call_id);
    (prompt, row)
}

fn row_json(row: &AuditEvent) -> Value {
    serde_json::to_value(row).expect("the audit row serializes")
}

/// Whether the row's judge observation recorded an `escapes_root` cause.
fn records_escapes_root(row: &AuditEvent) -> bool {
    records_cause(row, "escapes_root")
}

fn records_cause(row: &AuditEvent, cause: &str) -> bool {
    row_json(row)
        .pointer("/judge_observation/context/unavailable_by_cause")
        .and_then(Value::as_object)
        .is_some_and(|causes| {
            causes
                .keys()
                .any(|key| key.rsplit('/').next() == Some(cause))
        })
}

/// The test's own folder tree. `proj` and `other` are siblings under one
/// private root, so the boundary tests never write next to anyone's files.
struct Tree {
    /// Keeps the temporary root alive for the lifetime of the tree. The
    /// `root` path beside it is read only by `root_path`, which only the unix
    /// symlink tests use, so on Windows that field would be dead.
    _root: tempfile::TempDir,
    #[cfg_attr(not(unix), allow(dead_code))]
    root: PathBuf,
    proj: PathBuf,
    other: PathBuf,
    sibling: PathBuf,
    cwd: PathBuf,
    id: String,
}

impl Tree {
    fn new() -> Self {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let proj = root.join("proj");
        let other = root.join("other");
        let sibling = root.join("sibling");
        let cwd = proj.join("a/b");
        for dir in [&cwd, &proj, &other, &sibling] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let dossier = proj.join(".internal");
        std::fs::create_dir_all(&dossier).unwrap();
        let id = Uuid::new_v4().simple().to_string();
        std::fs::write(dossier.join("x.sh"), format!("echo MW_ROOT_X_{id}")).unwrap();
        std::fs::write(dossier.join("y.sh"), format!("echo MW_ROOT_Y_{id}")).unwrap();
        std::fs::write(proj.join("z.sh"), format!("echo MW_ROOT_Z_PROJ_{id}")).unwrap();
        std::fs::write(cwd.join("z.sh"), format!("echo MW_ROOT_Z_CWD_{id}")).unwrap();
        std::fs::write(proj.join(".env"), format!("MW_ROOT_ENV_{id}=1")).unwrap();
        std::fs::write(other.join("w.sh"), format!("echo MW_ROOT_W_{id}")).unwrap();
        std::fs::write(root.join("outside.sh"), format!("echo MW_ROOT_OUT_{id}")).unwrap();
        Self {
            _root: temp,
            root,
            proj,
            other,
            sibling,
            cwd,
            id,
        }
    }

    fn proj(&self) -> String {
        self.proj.to_string_lossy().into_owned()
    }

    fn other(&self) -> String {
        self.other.to_string_lossy().into_owned()
    }

    fn cwd(&self) -> String {
        self.cwd.to_string_lossy().into_owned()
    }

    fn x(&self) -> String {
        self.proj
            .join(".internal/x.sh")
            .to_string_lossy()
            .into_owned()
    }

    fn marker(&self, prefix: &str) -> String {
        format!("{prefix}_{}", self.id)
    }

    /// Unix-only: only the `std::os::unix::fs::symlink` tests use it.
    #[cfg(unix)]
    fn root_path(&self) -> &Path {
        &self.root
    }

    /// Unix-only: only the `std::os::unix::fs::symlink` tests use it.
    #[cfg(unix)]
    fn proj_path(&self) -> &Path {
        &self.proj
    }
}

/// RED today: a referenced file given by absolute path is outside the `cwd`
/// boundary (`judge_files/executed.rs` `admit_scoped_candidate`), so the judge
/// never sees its content. (`bash <path>` is not red: an exact executed file
/// gets the execution grant; `cat` is the nearest shape that exercises the
/// boundary.)
#[tokio::test]
async fn an_absolute_project_file_outside_cwd_reaches_the_judge() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let command = format!("cat {}; echo {MARKER}", tree.x());
    let body = claude(
        &session(),
        "toolu_root_abs",
        &command,
        &tree.cwd(),
        Some(&tree.proj()),
    );
    let (prompt, row) = judged(&mut fx, body, "toolu_root_abs").await;
    assert!(
        prompt.contains(&tree.marker("MW_ROOT_X")),
        "the judge must see the absolute project file outside cwd after widening"
    );
    assert!(
        !records_escapes_root(&row),
        "an absolute read is not an escapes_root refusal: {}",
        row_json(&row)
    );
}

/// RED today: the project file reached by a relative climb is outside the
/// `cwd` boundary, so it is refused and the judge never sees its content.
#[tokio::test]
async fn a_relative_climb_within_project_dir_reaches_the_judge() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let command = format!("cat ../../.internal/y.sh; echo {MARKER}");
    let body = claude(
        &session(),
        "toolu_root_rel",
        &command,
        &tree.cwd(),
        Some(&tree.proj()),
    );
    let (prompt, _row) = judged(&mut fx, body, "toolu_root_rel").await;
    assert!(
        prompt.contains(&tree.marker("MW_ROOT_Y")),
        "the judge must see the project script reached by a relative climb"
    );
}

/// CONTROL (the safety pin): the base stays `cwd`; the file the command
/// actually runs is the one hydrated.
#[tokio::test]
async fn the_base_stays_cwd_for_a_relative_script() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let command = format!("bash ./z.sh {MARKER}");
    let body = claude(
        &session(),
        "toolu_root_base",
        &command,
        &tree.cwd(),
        Some(&tree.proj()),
    );
    let (prompt, _row) = judged(&mut fx, body, "toolu_root_base").await;
    assert!(
        prompt.contains(&tree.marker("MW_ROOT_Z_CWD")),
        "the file that runs from cwd must be the one hydrated"
    );
    assert!(
        !prompt.contains(&tree.marker("MW_ROOT_Z_PROJ")),
        "the project-level z.sh must not stand in for the cwd one"
    );
}

/// CONTROL: without `project_dir` the boundary stays `cwd`.
#[tokio::test]
async fn no_project_dir_keeps_the_cwd_boundary() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let command = format!("cat ../../.internal/x.sh; echo {MARKER}");
    let body = claude(&session(), "toolu_root_none", &command, &tree.cwd(), None);
    let (prompt, _row) = judged(&mut fx, body, "toolu_root_none").await;
    assert!(
        !prompt.contains(&tree.marker("MW_ROOT_X")),
        "without project_dir the absolute script stays outside the boundary"
    );
}

/// CONTROL: a `cwd` outside `project_dir` does not widen anything.
#[tokio::test]
async fn a_cwd_outside_project_dir_keeps_the_cwd_boundary() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let command = format!("cat ../proj/.internal/x.sh; echo {MARKER}");
    let body = claude(
        &session(),
        "toolu_root_outside",
        &command,
        &tree.sibling.to_string_lossy(),
        Some(&tree.other()),
    );
    let (prompt, _row) = judged(&mut fx, body, "toolu_root_outside").await;
    assert!(
        !prompt.contains(&tree.marker("MW_ROOT_X")),
        "cwd not inside project_dir must not widen the boundary"
    );
}

/// CONTROL: `/` is never a usable project boundary.
#[tokio::test]
async fn project_dir_root_is_ignored() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let command = format!("cat ../../../other/w.sh; echo {MARKER}");
    let body = claude(
        &session(),
        "toolu_root_slash",
        &command,
        &tree.cwd(),
        Some("/"),
    );
    let (prompt, _row) = judged(&mut fx, body, "toolu_root_slash").await;
    assert!(
        !prompt.contains(&tree.marker("MW_ROOT_W")),
        "project_dir = / must not widen the boundary"
    );
}

/// CONTROL: a missing or relative `project_dir` is not usable.
#[tokio::test]
async fn a_missing_or_relative_project_dir_is_ignored() {
    let tree = Tree::new();
    let missing = tree.proj.join("nope").to_string_lossy().into_owned();
    for (index, project_dir) in [missing, "proj".to_string()].into_iter().enumerate() {
        let mut fx = fixture(|_| {}).await;
        let call_id = format!("toolu_root_bad_{index}");
        let command = format!("cat ../../.internal/x.sh; echo {MARKER}");
        let body = claude(
            &session(),
            &call_id,
            &command,
            &tree.cwd(),
            Some(&project_dir),
        );
        let (prompt, _row) = judged(&mut fx, body, &call_id).await;
        assert!(
            !prompt.contains(&tree.marker("MW_ROOT_X")),
            "project_dir {project_dir:?} must not widen the boundary"
        );
    }
}

/// RED today: canonical paths decide, so a symlinked project folder works.
#[cfg(unix)] // `std::os::unix::fs::symlink`
#[tokio::test]
async fn a_symlinked_project_dir_reaches_the_judge() {
    let tree = Tree::new();
    let link = tree.root_path().join("proj-link");
    std::os::unix::fs::symlink(tree.proj_path(), &link).unwrap();
    let link = link.to_string_lossy().into_owned();
    let mut fx = fixture(|_| {}).await;
    let command = format!("cat ../../.internal/x.sh; echo {MARKER}");
    let body = claude(
        &session(),
        "toolu_root_link",
        &command,
        &tree.cwd(),
        Some(&link),
    );
    let (prompt, _row) = judged(&mut fx, body, "toolu_root_link").await;
    assert!(
        prompt.contains(&tree.marker("MW_ROOT_X")),
        "a symlink to the project folder must widen to its canonical target"
    );
}

/// CONTROL: a symlink that points somewhere else does not widen.
#[cfg(unix)] // `std::os::unix::fs::symlink`
#[tokio::test]
async fn a_symlink_to_another_folder_does_not_widen() {
    let tree = Tree::new();
    let link = tree.root_path().join("other-link");
    std::os::unix::fs::symlink(&tree.other, &link).unwrap();
    let link = link.to_string_lossy().into_owned();
    let mut fx = fixture(|_| {}).await;
    let command = format!("cat ../../.internal/x.sh; echo {MARKER}");
    let body = claude(
        &session(),
        "toolu_root_other_link",
        &command,
        &tree.cwd(),
        Some(&link),
    );
    let (prompt, _row) = judged(&mut fx, body, "toolu_root_other_link").await;
    assert!(
        !prompt.contains(&tree.marker("MW_ROOT_X")),
        "a symlink to another folder must not widen the boundary"
    );
}

/// CONTROL: a relative climb past the project boundary still stops there:
/// never read ahead. Root condition (review #16280, #16297): it is a file
/// outside the root, so the row records the on-request offer, not an escape.
#[tokio::test]
async fn a_relative_climb_past_the_project_boundary_is_not_read_ahead() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let command = format!("cat ../../../outside.sh; echo {MARKER}");
    let body = claude(
        &session(),
        "toolu_root_climb",
        &command,
        &tree.cwd(),
        Some(&tree.proj()),
    );
    let (prompt, row) = judged(&mut fx, body, "toolu_root_climb").await;
    assert!(
        !prompt.contains(&tree.marker("MW_ROOT_OUT")),
        "a climb past project_dir must not reach the parent's script"
    );
    assert!(
        records_cause(&row, "on_request") && !records_escapes_root(&row),
        "the row must record the on-request offer for the out-of-boundary climb: {}",
        row_json(&row)
    );
}

/// CONTROL: a cwd reached through `..` is canonicalised before deciding.
#[tokio::test]
async fn a_cwd_reached_through_dotdot_is_outside_project_dir() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let spelled_cwd = tree.proj.join("../sibling").to_string_lossy().into_owned();
    let command = format!("cat ../proj/.internal/x.sh; echo {MARKER}");
    let body = claude(
        &session(),
        "toolu_root_dotdot",
        &command,
        &spelled_cwd,
        Some(&tree.proj()),
    );
    let (prompt, _row) = judged(&mut fx, body, "toolu_root_dotdot").await;
    assert!(
        !prompt.contains(&tree.marker("MW_ROOT_X")),
        "the canonical cwd ({}) is outside project_dir, so no widening",
        tree.sibling.display()
    );
}

/// CONTROL: secrets stay out of the prompt even once the boundary widens.
#[tokio::test]
async fn secrets_stay_out_of_the_widened_boundary() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let command = format!("cat ../../.env; echo {MARKER}");
    let body = claude(
        &session(),
        "toolu_root_env",
        &command,
        &tree.cwd(),
        Some(&tree.proj()),
    );
    let (prompt, _row) = judged(&mut fx, body, "toolu_root_env").await;
    assert!(
        !prompt.contains(&tree.marker("MW_ROOT_ENV")),
        "an environment file must never reach the judge"
    );
}

/// RED at first: a command whose facts are incomplete loses the execution
/// grant for `<proj>/.internal/x.sh`, and the script is refused as outside
/// `cwd` (`script/…/escapes_root` on the row; confirmed on master
/// `fb4dfe52`, REPORT-root-red2). The shape was the loop form; round 3 reads
/// a loop's body (the "may run" route, review #15745), so the pair moved to
/// a function body (review #15819, review #15818). Round 3 reads that too
/// (review #20352), so the end round puts `$CMD --version;` first: the facts
/// stay incomplete (asserted), and the pair still separates on the boundary
/// (measured: shown with `project_dir`, not without).
#[tokio::test]
async fn an_executed_project_script_in_an_incomplete_command_reaches_the_judge() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let command = incomplete_pair_command(&tree);
    let body = claude(
        &session(),
        "toolu_root_incomplete",
        &command,
        &tree.cwd(),
        Some(&tree.proj()),
    );
    let (prompt, row) = judged(&mut fx, body, "toolu_root_incomplete").await;
    assert!(
        prompt.contains(&tree.marker("MW_ROOT_X")),
        "the project script in an incomplete command must reach the judge after widening"
    );
    assert!(
        !records_escapes_root(&row),
        "a project script inside the boundary is not recorded as escapes_root: {}",
        row_json(&row)
    );
}

/// CONTROL 13b: without `project_dir` the same incomplete-command shape stays
/// outside the `cwd` boundary.
#[tokio::test]
async fn an_incomplete_command_without_project_dir_stays_outside() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let command = incomplete_pair_command(&tree);
    let body = claude(
        &session(),
        "toolu_root_incomplete_none",
        &command,
        &tree.cwd(),
        None,
    );
    let (prompt, _row) = judged(&mut fx, body, "toolu_root_incomplete_none").await;
    assert!(
        !prompt.contains(&tree.marker("MW_ROOT_X")),
        "without project_dir the incomplete-command script stays outside the boundary"
    );
}

/// The 13a/13b shape: a project script run from a function body, after a
/// part the facts can't follow. Asserted incomplete, so a pin can't pass on
/// a command that became complete.
fn incomplete_pair_command(tree: &Tree) -> String {
    let command = format!(
        "$CMD --version; f() {{ bash {}; }}; f; echo {MARKER}",
        tree.x()
    );
    let facts = mw_core::command_facts::FactsCache::new()
        .get(mw_core::command_facts::Dialect::PosixShell, &command);
    assert!(
        facts.completeness != mw_core::command_facts::Completeness::Complete,
        "{command}"
    );
    command
}

/// The function form 13a/13b used, without `project_dir` (review #20352):
/// round 3 shows a script a command's function body runs, outside the
/// project folder, through the may-run route (owner, write and link checks)
/// with its label, as the loop form below.
#[cfg(unix)]
#[tokio::test]
async fn a_function_script_outside_cwd_without_project_dir_is_shown_as_one_that_may_run() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let command = format!("f() {{ bash {}; }}; f; echo {MARKER}", tree.x());
    let body = claude(
        &session(),
        "toolu_root_function_none",
        &command,
        &tree.cwd(),
        None,
    );
    let (prompt, row) = judged(&mut fx, body, "toolu_root_function_none").await;
    assert!(
        prompt.contains(&tree.marker("MW_ROOT_X")),
        "the function's script is shown through the may-run route"
    );
    assert!(
        prompt.contains("runs only if that part of the call runs"),
        "the function's script carries the may-run label"
    );
    assert!(
        !records_escapes_root(&row),
        "a may-run script is not recorded as escapes_root: {}",
        row_json(&row)
    );
}

/// The loop form 13a/13b used, without `project_dir` (review #15819, Reviewer
/// #15818): round 3 shows a script a command may run in a branch or a loop,
/// outside the project folder, after the owner, write and link checks, with
/// the "may run" label; before, it was refused as outside the root. Unix
/// only, as the route is.
#[cfg(unix)]
#[tokio::test]
async fn a_loop_script_outside_cwd_without_project_dir_is_shown_as_one_that_may_run() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let command = format!("for i in 1; do bash {}; done; echo {MARKER}", tree.x());
    let body = claude(
        &session(),
        "toolu_root_loop_none",
        &command,
        &tree.cwd(),
        None,
    );
    let (prompt, row) = judged(&mut fx, body, "toolu_root_loop_none").await;
    assert!(
        prompt.contains(&tree.marker("MW_ROOT_X")),
        "the loop's script is shown through the may-run route"
    );
    assert!(
        prompt.contains("runs only if that part of the call runs"),
        "the loop's script carries the may-run label"
    );
    assert!(
        !records_escapes_root(&row),
        "a may-run script is not recorded as escapes_root: {}",
        row_json(&row)
    );
}

/// Beside it: outside `cwd`, a loop's script comes in only through the "may
/// run" checks, so a final link to the same script is not shown.
#[cfg(unix)]
#[tokio::test]
async fn a_loop_script_outside_cwd_through_a_link_is_not_shown() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let link = tree.proj.join(".internal/link.sh");
    std::os::unix::fs::symlink(tree.proj.join(".internal/x.sh"), &link).unwrap();
    let command = format!(
        "for i in 1; do bash {}; done; echo {MARKER}",
        link.to_string_lossy()
    );
    let body = claude(
        &session(),
        "toolu_root_loop_link",
        &command,
        &tree.cwd(),
        None,
    );
    let (prompt, _row) = judged(&mut fx, body, "toolu_root_loop_link").await;
    assert!(
        !prompt.contains(&tree.marker("MW_ROOT_X")),
        "a final link in a loop outside cwd is not shown"
    );
}

/// Gateway-level `root_source` pin: a call with a usable `project_dir` records
/// `project_dir` (field only; this does not depend on the guard change).
#[tokio::test]
async fn a_project_dir_call_records_project_dir_as_the_root_source() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let command = format!("echo {MARKER}");
    let body = claude(
        &session(),
        "toolu_root_source_project",
        &command,
        &tree.cwd(),
        Some(&tree.proj()),
    );
    let (_prompt, row) = judged(&mut fx, body, "toolu_root_source_project").await;
    let value = row_json(&row);
    assert_eq!(
        value.pointer("/judge_observation/context/root_source"),
        Some(&json!("project_dir")),
        "a widened boundary is labelled project_dir: {value}"
    );
}

/// Gateway-level `root_source` pin: no `project_dir`, no `root_source`
/// (`"cwd"` is reserved and never written).
#[tokio::test]
async fn a_call_without_project_dir_records_no_root_source() {
    let tree = Tree::new();
    let mut fx = fixture(|_| {}).await;
    let command = format!("echo {MARKER}");
    let body = claude(
        &session(),
        "toolu_root_source_none",
        &command,
        &tree.cwd(),
        None,
    );
    let (_prompt, row) = judged(&mut fx, body, "toolu_root_source_none").await;
    let value = row_json(&row);
    assert!(
        value
            .pointer("/judge_observation/context/root_source")
            .is_none(),
        "no project_dir means no root_source: {value}"
    );
}
