//! Generic password re-entry token store, refusal policy, and config-diff guards.
//! State-bound endpoints and dashboard card/rendering code live in deferred callers.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use axum::{
    Json,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::Engine;
use hmac::digest::CtOutput;
use mw_core::{
    config::{ModelWardenConfig, PROVIDER_CONFIG_VERSION, ProviderConfig},
    credentials::fill_credential_random,
};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::operator_auth::{AuthVia, OperatorAuthGrant};

/// The request header that carries a step-up token.
pub const STEP_UP_HEADER: &str = "x-mw-step-up";
/// How long an issued token stays valid.
pub const STEP_UP_TTL: Duration = Duration::from_secs(60);
/// Issued tokens kept at once; the oldest goes first.
pub const MAX_OUTSTANDING: usize = 64;
/// Wrong passwords a session may enter within [`FAILURE_WINDOW`].
pub const FAILURE_LIMIT: usize = 5;
pub const FAILURE_WINDOW: Duration = Duration::from_secs(300);
/// The owner-only setting name of the list itself (`crate::owner_only`).
pub const STEP_UP_SETTING: &str = "dashboard.step_up_actions";
/// Guarded settings named in one refusal; the rest are counted.
pub const MAX_LISTED_SETTINGS: usize = 20;

const TOKEN_BYTES: usize = 16;
const TOKEN_CHARS: usize = 22;
const SHOWN_UNKNOWN_IDS: usize = 10;
const SHOWN_ID_CHARS: usize = 64;

/// The actions the owner can pick, in the plan's order. The ids are stable;
/// more can be added later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StepUpAction {
    KillSwitch,
    EnforcementPosture,
    DeleteProviderItems,
    Credentials,
    OwnerOnlySettings,
}

impl StepUpAction {
    pub const ALL: [Self; 5] = [
        Self::KillSwitch,
        Self::EnforcementPosture,
        Self::DeleteProviderItems,
        Self::Credentials,
        Self::OwnerOnlySettings,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::KillSwitch => "kill_switch",
            Self::EnforcementPosture => "enforcement_posture",
            Self::DeleteProviderItems => "delete_provider_items",
            Self::Credentials => "credentials",
            Self::OwnerOnlySettings => "owner_only_settings",
        }
    }

    /// What the card, the dialog and the refusals call the action.
    pub fn label(self) -> &'static str {
        match self {
            Self::KillSwitch => "Turn the kill switch on or off",
            Self::EnforcementPosture => "Change global enforcement (audit-only, tactical posture)",
            Self::DeleteProviderItems => "Delete an account, transport, model, route or alias",
            Self::Credentials => "Add, replace or remove a credential",
            Self::OwnerOnlySettings => "Change an owner-only setting",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|action| action.id() == id)
    }
}

/// The picked actions in `config`. An unknown id is ignored with a warning,
/// never treated as everything.
pub fn picked_actions(config: &ModelWardenConfig) -> BTreeSet<StepUpAction> {
    let mut picked = BTreeSet::new();
    for id in &config.dashboard.step_up_actions {
        match StepUpAction::from_id(id) {
            Some(action) => {
                picked.insert(action);
            }
            None => warn_unknown_id(id),
        }
    }
    picked
}

fn shown_id(id: &str) -> String {
    let shown: String = id
        .chars()
        .filter(|character| !character.is_control())
        .take(SHOWN_ID_CHARS)
        .collect();
    if shown.is_empty() {
        "(empty)".to_owned()
    } else {
        shown
    }
}

/// Warn once per id and process, so a stale id does not flood the log.
fn warn_unknown_id(id: &str) {
    static WARNED: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
    let shown = shown_id(id);
    let mut warned = WARNED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if warned.len() < SHOWN_UNKNOWN_IDS * 10 && warned.insert(shown.clone()) {
        tracing::warn!(
            id = %shown,
            "dashboard.step_up_actions names an unknown action; it is ignored"
        );
    }
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The SHA-256 digest of a presented step-up token. It never holds the token
/// and deliberately implements neither `Debug` nor `Display`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct StepUpProof([u8; 32]);

impl StepUpProof {
    /// A proof from a well-formed token (16 bytes, unpadded URL-safe
    /// base64); anything else is no proof.
    pub fn from_token(token: &str) -> Option<Self> {
        if token.len() != TOKEN_CHARS
            || !token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return None;
        }
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(token)
            .ok()?;
        (decoded.len() == TOKEN_BYTES).then(|| Self(digest(token.as_bytes())))
    }
}

/// What a request presented for step-up, read once by the auth layer
/// (`OperatorAuthState::authenticate`): the digest of a well-formed
/// `X-MW-Step-Up` token, if exactly one was sent, and whether any
/// Authorization header was present. No secret; no `Debug`.
#[derive(Clone, Default)]
pub struct PresentedStepUp {
    proof: Option<StepUpProof>,
    authorization: bool,
}

impl PresentedStepUp {
    pub(crate) fn from_headers(headers: &HeaderMap) -> Self {
        let mut values = headers.get_all(STEP_UP_HEADER).iter();
        let proof = match (values.next(), values.next()) {
            (Some(value), None) => value
                .to_str()
                .ok()
                .and_then(|token| StepUpProof::from_token(token.trim())),
            _ => None,
        };
        Self {
            proof,
            authorization: headers.contains_key(header::AUTHORIZATION),
        }
    }
}

struct Issued {
    session: [u8; 32],
    action: StepUpAction,
    generation: u64,
    expires_at: Instant,
}

#[derive(Default)]
struct StoreInner {
    issued: HashMap<[u8; 32], Issued>,
    failures: HashMap<[u8; 32], VecDeque<Instant>>,
}

impl StoreInner {
    fn prune(&mut self, now: Instant) {
        self.issued.retain(|_, issued| now < issued.expires_at);
        self.failures.retain(|_, failures| {
            failures.retain(|at| now.saturating_duration_since(*at) < FAILURE_WINDOW);
            !failures.is_empty()
        });
    }
}

/// Issued tokens and wrong-password counts, by digest, in memory only. It
/// lives in the dashboard authentication state, so every clone of a
/// request's grant consumes from this one store.
#[derive(Default)]
pub struct StepUpStore {
    inner: Mutex<StoreInner>,
}

impl StepUpStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, StoreInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Issue a token for `action` in `session_id`, valid until
    /// `now + STEP_UP_TTL`. Only its digest is kept.
    pub fn issue_at(
        &self,
        session_id: &str,
        action: StepUpAction,
        generation: u64,
        now: Instant,
    ) -> String {
        let mut bytes = [0_u8; TOKEN_BYTES];
        fill_credential_random(&mut bytes)
            .expect("secure randomness is unavailable for an operator step-up token");
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let mut inner = self.lock();
        inner.prune(now);
        while inner.issued.len() >= MAX_OUTSTANDING {
            let Some(oldest) = inner
                .issued
                .iter()
                .min_by_key(|(_, issued)| issued.expires_at)
                .map(|(key, _)| *key)
            else {
                break;
            };
            inner.issued.remove(&oldest);
        }
        inner.issued.insert(
            digest(token.as_bytes()),
            Issued {
                session: digest(session_id.as_bytes()),
                action,
                generation,
                expires_at: now + STEP_UP_TTL,
            },
        );
        token
    }

    /// Spend `proof`: true only if it was issued for this session, action
    /// and generation and has not expired. A presented token is removed
    /// either way, so it can never be presented twice.
    pub fn consume_at(
        &self,
        proof: &StepUpProof,
        session_id: &str,
        action: StepUpAction,
        generation: u64,
        now: Instant,
    ) -> bool {
        let mut inner = self.lock();
        let issued = inner.issued.remove(&proof.0);
        inner.prune(now);
        let Some(issued) = issued else {
            return false;
        };
        let session = digest(session_id.as_bytes());
        let same_session = CtOutput::<Sha256>::new(issued.session.into())
            == CtOutput::<Sha256>::new(session.into());
        same_session
            && issued.action == action
            && issued.generation == generation
            && now < issued.expires_at
    }

    /// Issued tokens still held (including expired ones not yet pruned).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn outstanding(&self) -> usize {
        self.lock().issued.len()
    }

    pub fn record_failure_at(&self, session_id: &str, now: Instant) {
        let mut inner = self.lock();
        inner.prune(now);
        inner
            .failures
            .entry(digest(session_id.as_bytes()))
            .or_default()
            .push_back(now);
    }

    /// How long `session_id` must wait before entering a password again, if
    /// it reached [`FAILURE_LIMIT`] within [`FAILURE_WINDOW`].
    pub fn retry_after_at(&self, session_id: &str, now: Instant) -> Option<Duration> {
        let mut inner = self.lock();
        inner.prune(now);
        let failures = inner.failures.get(&digest(session_id.as_bytes()))?;
        if failures.len() < FAILURE_LIMIT {
            return None;
        }
        let oldest = *failures.front()?;
        Some(
            (oldest + FAILURE_WINDOW)
                .saturating_duration_since(now)
                .max(Duration::from_secs(1)),
        )
    }
}

/// Why a picked action was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpRefusalKind {
    /// No valid token: 428 `step_up_required`.
    Required,
    /// An API token: 401 `bearer_refused`.
    BearerRefused,
}

/// A picked action refused. `settings` names every guarded setting the
/// request changes; one token for `action` covers them all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepUpRefusal {
    pub kind: StepUpRefusalKind,
    pub action: StepUpAction,
    pub settings: Vec<String>,
    /// `settings` in plain words, one each, for the dialog.
    pub labels: Vec<String>,
}

/// At most [`MAX_LISTED_SETTINGS`] names, then a count of the rest.
fn listed(settings: &[String]) -> Vec<String> {
    let shown = settings.iter().take(MAX_LISTED_SETTINGS);
    let mut listed: Vec<String> = shown.cloned().collect();
    if settings.len() > MAX_LISTED_SETTINGS {
        let rest = settings.len() - MAX_LISTED_SETTINGS;
        listed.push(format!("… and {rest} more"));
    }
    listed
}

impl IntoResponse for StepUpRefusal {
    fn into_response(self) -> Response {
        let action = self.action;
        let settings = listed(&self.settings);
        let labels = listed(&self.labels);
        let (status, body) = match self.kind {
            StepUpRefusalKind::Required => (
                StatusCode::PRECONDITION_REQUIRED,
                json!({
                    "status": "step_up_required",
                    "action": action.id(),
                    "settings": settings,
                    "labels": labels,
                    "error": format!(
                        "Enter the dashboard password again to confirm: {}.",
                        action.label()
                    ),
                }),
            ),
            StepUpRefusalKind::BearerRefused => (
                StatusCode::UNAUTHORIZED,
                json!({
                    "status": "bearer_refused",
                    "action": action.id(),
                    "settings": settings,
                    "labels": labels,
                    "error": format!(
                        "{} needs a signed-in dashboard session and the dashboard password; an API token cannot do it.",
                        action.label()
                    ),
                }),
            ),
        };
        no_store((status, Json(body)).into_response())
    }
}

/// The guard for owner-only changes outside the configuration (the kill
/// switch toggle, through `crate::owner_only::require_session`).
pub fn require_for_owner_only(
    grant: &OperatorAuthGrant,
    baseline: &ModelWardenConfig,
    settings: &[String],
) -> Result<(), StepUpRefusal> {
    require_for_changes(grant, baseline, settings, &[])
}

/// The guard for one configuration write, from `crate::owner_only::check`:
/// `settings` are its owner-only changes and `changes` what
/// [`config_diff_actions`] found. The picks in `baseline` decide; one token
/// for the first required action (plan order) covers every guarded change.
pub fn require_for_changes(
    grant: &OperatorAuthGrant,
    baseline: &ModelWardenConfig,
    settings: &[String],
    changes: &[GuardedChange],
) -> Result<(), StepUpRefusal> {
    let picked = picked_actions(baseline);
    let mut required = BTreeSet::new();
    let mut guarded = Vec::new();
    let mut labels = Vec::new();
    for setting in settings {
        if let Some(action) = required_for_setting(&picked, setting) {
            required.insert(action);
            guarded.push(setting.clone());
            labels.push(owner_only_label(setting));
        }
    }
    for change in changes {
        if picked.contains(&change.action) {
            required.insert(change.action);
            guarded.push(change.setting.clone());
            labels.push(change.label.clone());
        }
    }
    enforce(grant, required.into_iter().next(), guarded, labels)
}

/// The action an owner-only setting needs, if any:
/// - the list itself needs `owner_only_settings` whenever the saved list
///   picks anything, so adding the first pick needs only the session;
/// - global `audit_only` needs `enforcement_posture` and the kill switch
///   needs `kill_switch` when picked, otherwise `owner_only_settings`;
/// - every other owner-only setting needs `owner_only_settings`.
fn required_for_setting(picked: &BTreeSet<StepUpAction>, setting: &str) -> Option<StepUpAction> {
    if setting == STEP_UP_SETTING {
        return (!picked.is_empty()).then_some(StepUpAction::OwnerOnlySettings);
    }
    let specific = match setting {
        "audit_only" => Some(StepUpAction::EnforcementPosture),
        "kill_switch" => Some(StepUpAction::KillSwitch),
        _ => None,
    };
    specific
        .filter(|action| picked.contains(action))
        .or_else(|| {
            let owner_only = StepUpAction::OwnerOnlySettings;
            picked.contains(&owner_only).then_some(owner_only)
        })
}

/// The single decision. Disabled authentication and an unprotected
/// dashboard are never guarded; an API token never passes a picked action;
/// a signed-in session spends one valid token bound to it and the action.
fn enforce(
    grant: &OperatorAuthGrant,
    required: Option<StepUpAction>,
    settings: Vec<String>,
    labels: Vec<String>,
) -> Result<(), StepUpRefusal> {
    let Some(action) = required else {
        return Ok(());
    };
    if grant.via() == AuthVia::Disabled || !grant.authentication().is_protected() {
        return Ok(());
    }
    let refusal = |kind| StepUpRefusal {
        kind,
        action,
        settings,
        labels,
    };
    let presented = grant.step_up();
    if grant.via() == AuthVia::Bearer || presented.authorization {
        return Err(refusal(StepUpRefusalKind::BearerRefused));
    }
    if grant.via() != AuthVia::Session {
        return Err(refusal(StepUpRefusalKind::Required));
    }
    let (Some(session_id), Some(proof)) = (grant.session_id(), presented.proof.as_ref()) else {
        return Err(refusal(StepUpRefusalKind::Required));
    };
    let store = grant.authentication().step_up_store();
    let generation = grant.generation();
    let spent = store.consume_at(proof, session_id, action, generation, Instant::now());
    if spent {
        Ok(())
    } else {
        Err(refusal(StepUpRefusalKind::Required))
    }
}

/// One change a write makes that a picked action guards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedChange {
    pub action: StepUpAction,
    /// What it touches, by identity (`model_aliases.fast`,
    /// `route.primary[model-a]`).
    pub setting: String,
    /// The same in plain words for the dialog (`Alias fast`).
    pub label: String,
}

/// What `candidate` removes from `baseline` among the items the eight
/// provider-config DELETE routes remove, compared by identity, so a rename
/// is a removal plus an addition:
/// - `provider_accounts.{id}`, and `.transports.{id}` of a kept account;
/// - `provider_models.{id}`;
/// - `route.{name}`, and `route.{name}[{binding}]` when a kept route has
///   fewer bindings of that identity (`provider_ref`, else `name`);
/// - `model_limits.{route}` for a key that names a route in `baseline`
///   (other keys are model ids, which no DELETE route removes);
/// - `model_aliases.{alias}`;
/// - `provider_schedules.{account}.{model}`.
///
/// `crate::owner_only::check` calls this once for every write.
pub fn config_diff_actions(
    baseline: &ModelWardenConfig,
    candidate: &ModelWardenConfig,
) -> Vec<GuardedChange> {
    // (setting, label): the id by identity and its plain-English name.
    let mut removed: Vec<(String, String)> = Vec::new();
    for (id, account) in &baseline.provider_accounts {
        let Some(kept) = candidate.provider_accounts.get(id) else {
            removed.push((format!("provider_accounts.{id}"), format!("Account {id}")));
            continue;
        };
        for transport in account.transports.keys() {
            if !kept.transports.contains_key(transport) {
                removed.push((
                    format!("provider_accounts.{id}.transports.{transport}"),
                    format!("Transport {transport} of account {id}"),
                ));
            }
        }
    }
    for id in baseline.provider_models.keys() {
        if !candidate.provider_models.contains_key(id) {
            removed.push((format!("provider_models.{id}"), format!("Model {id}")));
        }
    }
    let mut routes: Vec<&String> = baseline.route.keys().collect();
    routes.sort();
    for name in &routes {
        if !candidate.route.contains_key(*name) {
            removed.push((format!("route.{name}"), format!("Route {name}")));
        }
    }
    removed.extend(removed_bindings(baseline, candidate));
    for name in &routes {
        let limit_removed = baseline.model_limits.contains_key(*name)
            && !candidate.model_limits.contains_key(*name);
        if limit_removed {
            removed.push((
                format!("model_limits.{name}"),
                format!("Limits of route {name}"),
            ));
        }
    }
    for alias in baseline.model_aliases.keys() {
        if !candidate.model_aliases.contains_key(alias) {
            removed.push((format!("model_aliases.{alias}"), format!("Alias {alias}")));
        }
    }
    for (account, models) in &baseline.provider_schedules {
        let kept = candidate.provider_schedules.get(account);
        for model in models.keys() {
            if !kept.is_some_and(|kept| kept.contains_key(model)) {
                removed.push((
                    format!("provider_schedules.{account}.{model}"),
                    format!("Schedule of model {model} on account {account}"),
                ));
            }
        }
    }
    removed
        .into_iter()
        .map(|(setting, label)| GuardedChange {
            action: StepUpAction::DeleteProviderItems,
            setting,
            label,
        })
        .collect()
}

/// An owner-only setting (`crate::owner_only::owner_only_changes`) in plain
/// words for the dialog; an unknown name is shown as it is.
fn owner_only_label(setting: &str) -> String {
    match setting {
        "audit_only" => return "Global audit-only mode".to_owned(),
        "kill_switch" => return "Kill switch".to_owned(),
        STEP_UP_SETTING => return "Password re-entry list".to_owned(),
        _ => {}
    }
    if let Some(rule) = setting
        .strip_prefix("heuristic_patterns[")
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return format!("Heuristic rule {rule}");
    }
    if let Some(rule) = setting.strip_prefix("heuristics.pattern_tiers.") {
        return format!("Tier of heuristic rule {rule}");
    }
    setting.to_owned()
}

fn binding_counts(bindings: &[ProviderConfig]) -> BTreeMap<&str, usize> {
    let mut counts = BTreeMap::new();
    for binding in bindings {
        let id = binding
            .provider_ref
            .as_deref()
            .unwrap_or(binding.name.as_str());
        *counts.entry(id).or_insert(0) += 1;
    }
    counts
}

/// `(route, setting, label)` for each binding identity a kept route lost.
fn binding_removals(
    baseline: &ModelWardenConfig,
    candidate: &ModelWardenConfig,
) -> Vec<(String, String, String)> {
    let mut routes: Vec<(&String, &Vec<ProviderConfig>)> = baseline.route.iter().collect();
    routes.sort_by(|left, right| left.0.cmp(right.0));
    let mut removed = Vec::new();
    for (name, bindings) in routes {
        let Some(kept) = candidate.route.get(name) else {
            continue;
        };
        let kept = binding_counts(kept);
        for (id, count) in binding_counts(bindings) {
            if kept.get(id).copied().unwrap_or(0) < count {
                removed.push((
                    name.clone(),
                    format!("route.{name}[{id}]"),
                    format!("Target {id} of route {name}"),
                ));
            }
        }
    }
    removed
}

/// Binding removals. A legacy baseline is also migrated, because a writer
/// that migrates (provider-config mutations) renames inline bindings to
/// their new `provider_ref`; a route counts only when it lost a binding
/// under both comparisons, and is named from the saved side.
fn removed_bindings(
    baseline: &ModelWardenConfig,
    candidate: &ModelWardenConfig,
) -> Vec<(String, String)> {
    let raw = binding_removals(baseline, candidate);
    let legacy = baseline.provider_config_version < PROVIDER_CONFIG_VERSION
        || baseline.has_legacy_provider_entries();
    if raw.is_empty() || !legacy {
        return raw
            .into_iter()
            .map(|(_, setting, label)| (setting, label))
            .collect();
    }
    let mut migrated = baseline.clone();
    let _report = migrated.migrate_legacy_provider_config();
    let confirmed: BTreeSet<String> = binding_removals(&migrated, candidate)
        .into_iter()
        .map(|(route, _, _)| route)
        .collect();
    raw.into_iter()
        .filter(|(route, _, _)| confirmed.contains(route))
        .map(|(_, setting, label)| (setting, label))
        .collect()
}

/// One row of the hash-chained audit per password check. The proxy
/// implements it (as it does for session modes); it is never given the
/// password or the token.
#[cfg_attr(not(test), allow(dead_code))]
pub trait OperatorAudit: Send + Sync {
    fn record<'a>(
        &'a self,
        record: OperatorAuditRecord<'a>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

/// What one password check did, for [`OperatorAudit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct OperatorAuditRecord<'a> {
    pub action: StepUpAction,
    pub verified: bool,
    /// Why it was refused (`wrong_password`); `None` when verified.
    pub reason: Option<&'static str>,
    /// The dashboard session that entered it.
    pub session_id: &'a str,
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod free_action_tests {
    use super::StepUpAction;

    #[test]
    fn free_actions_keep_all_password_reentry_guards() {
        let ids = StepUpAction::ALL.map(StepUpAction::id);
        assert_eq!(
            ids,
            [
                "kill_switch",
                "enforcement_posture",
                "delete_provider_items",
                "credentials",
                "owner_only_settings",
            ]
        );
        for action in StepUpAction::ALL {
            assert_eq!(StepUpAction::from_id(action.id()), Some(action));
        }
        assert_eq!(StepUpAction::from_id("approval_decisions"), None);
    }
}
