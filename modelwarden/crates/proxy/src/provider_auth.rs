use std::collections::HashMap;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::LazyLock;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tracing::{Instrument, instrument::WithSubscriber};

pub const CHATGPT_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const CHATGPT_AUTHORIZE_URL: &str = "https://auth.openai.com/oauth/authorize";
pub const CHATGPT_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
pub const CHATGPT_SCOPES: &str = "openid profile email offline_access";
const CHATGPT_CALLBACK_PORT: u16 = 1455;
const CHATGPT_CALLBACK_PATH: &str = "/auth/callback";
const CHATGPT_CALLBACK_HOST: &str = "localhost";
const CHATGPT_OAUTH_ORIGINATOR: &str = "opencode";
const DEFAULT_CALLBACK_PATH: &str = "/oauth/openai/callback";
const REFRESH_FAILURE_BACKOFF: Duration = Duration::from_secs(30);
const MAX_OAUTH_CREDENTIAL_BYTES: usize = 1024 * 1024;
const OAUTH_TOKEN_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(test)]
#[path = "provider_auth_lifecycle_tests.rs"]
mod lifecycle_tests;

#[cfg(test)]
#[path = "provider_auth_response_tests.rs"]
mod response_tests;

#[cfg(test)]
#[path = "provider_auth_store_tests.rs"]
mod store_tests;

#[cfg(test)]
#[path = "provider_auth_sign_in_tests.rs"]
mod sign_in_tests;

#[cfg(test)]
pub(crate) static OAUTH_ENV_LOCK: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Points the OAuth store at a disposable directory for one test and puts the
/// previous value back afterwards (unset only if it was unset), while holding
/// `OAUTH_ENV_LOCK` for the whole time.
#[cfg(test)]
pub(crate) struct OAuthStoreOverride {
    previous: Option<std::ffi::OsString>,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl OAuthStoreOverride {
    pub(crate) async fn set(path: &std::path::Path) -> Self {
        let guard = OAUTH_ENV_LOCK.lock().await;
        let previous = std::env::var_os("MODELWARDEN_OAUTH_STORE_DIR");
        // SAFETY: every test that mutates this variable holds OAUTH_ENV_LOCK.
        unsafe {
            std::env::set_var("MODELWARDEN_OAUTH_STORE_DIR", path);
        }
        Self {
            previous,
            _guard: guard,
        }
    }
}

#[cfg(test)]
impl Drop for OAuthStoreOverride {
    fn drop(&mut self) {
        // SAFETY: the lock guard is still held; it is dropped after this body.
        unsafe {
            match &self.previous {
                Some(value) => std::env::set_var("MODELWARDEN_OAUTH_STORE_DIR", value),
                None => std::env::remove_var("MODELWARDEN_OAUTH_STORE_DIR"),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenAiOAuthRefreshErrorKind {
    ReauthRequired,
    Transient,
    InvalidCredential,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenAiOAuthRefreshError {
    pub kind: OpenAiOAuthRefreshErrorKind,
    pub message: String,
    /// Only a new sign-in fixes these credential bytes: the token endpoint
    /// answered in full with HTTP 401 or a grant/client rejection code, or
    /// the stored credential lacks what a refresh needs. A 400/403 without
    /// such a code stays `ReauthRequired` but is retried after the backoff,
    /// since a gateway or firewall can send it for a login that still works.
    sign_in_required: bool,
}

impl OpenAiOAuthRefreshError {
    fn reauth(message: impl Into<String>) -> Self {
        Self {
            kind: OpenAiOAuthRefreshErrorKind::ReauthRequired,
            message: message.into(),
            sign_in_required: false,
        }
    }

    fn sign_in_required(message: impl Into<String>) -> Self {
        Self {
            sign_in_required: true,
            ..Self::reauth(message)
        }
    }

    fn transient(message: impl Into<String>) -> Self {
        Self {
            kind: OpenAiOAuthRefreshErrorKind::Transient,
            message: message.into(),
            sign_in_required: false,
        }
    }

    fn invalid_credential(message: impl Into<String>) -> Self {
        Self {
            kind: OpenAiOAuthRefreshErrorKind::InvalidCredential,
            message: message.into(),
            sign_in_required: false,
        }
    }
}

impl std::fmt::Display for OpenAiOAuthRefreshError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for OpenAiOAuthRefreshError {}

#[derive(Default)]
struct RefreshSlotState {
    last_failure: Option<(Instant, [u8; 32], OpenAiOAuthRefreshError)>,
    needs_sign_in: Option<NeedsSignIn>,
    // Identity retained by pending login sessions, so a later replacement can
    // never accidentally reuse the same generation after deletion/recreation.
    generation: Arc<()>,
}

impl RefreshSlotState {
    fn committed(&mut self) {
        self.last_failure = None;
        self.needs_sign_in = None;
        self.generation = Arc::new(());
    }
}

/// A refresh of these exact credential bytes failed in a way only a new
/// sign-in fixes. No token request is sent for them again, forced or not,
/// until the stored credential changes (another writer, a CLI login) or a
/// save commits through this slot. The state lives in memory, so a restart
/// allows one more attempt.
struct NeedsSignIn {
    credential_digest: [u8; 32],
    error: OpenAiOAuthRefreshError,
}

/// Controls whether an OAuth refresh call may force an exchange and how it
/// deduplicates concurrent `401` storms against a freshly rotated credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefreshMode {
    /// Normal pre-send read/refresh: returns stored credential if not expiring;
    /// enforces per-digest transient failure backoff.
    IfExpired,
    /// Unconditional forced refresh (explicit operator/test action).
    ForceUnconditional,
    /// Forced refresh triggered after an upstream 401 observed on credential
    /// `observed_digest`. Coalesces concurrent 401 storms: if disk credential
    /// digest already changed away from `observed_digest` and is not expired,
    /// return that newer credential without another IdP call.
    ForceIfDigestMatches([u8; 32]),
}

impl From<bool> for RefreshMode {
    fn from(force: bool) -> Self {
        if force {
            Self::ForceUnconditional
        } else {
            Self::IfExpired
        }
    }
}

/// What the refresh path does with a loaded credential.
#[derive(Debug, PartialEq, Eq)]
enum RefreshStep {
    /// Return the stored credential without a token request.
    UseStored,
    /// Return this error without a token request.
    Refused(OpenAiOAuthRefreshError),
    /// Send one token request.
    Request,
}

/// Digest-scoped failure backoff: a newer credential on disk (external CLI
/// login or concurrent refresh commit) invalidates stale failure backoff
/// immediately instead of starving requests for 30s.
fn backoff_refusal(
    state: &RefreshSlotState,
    credential_digest: &[u8; 32],
    now: Instant,
    mode: RefreshMode,
) -> Option<OpenAiOAuthRefreshError> {
    if matches!(mode, RefreshMode::ForceUnconditional) {
        return None;
    }
    let (failed_at, failed_digest, error) = state.last_failure.as_ref()?;
    (failed_digest == credential_digest
        && now.saturating_duration_since(*failed_at) < REFRESH_FAILURE_BACKOFF)
        .then(|| error.clone())
}

/// An unexpired credential is still served without a forced refresh, even
/// when its refresh token is known dead: the access token may work until it
/// expires. Every token request for the same bytes is refused instead.
fn refresh_step(
    state: &mut RefreshSlotState,
    credential_digest: &[u8; 32],
    now: Instant,
    mode: RefreshMode,
    expiring: bool,
    already_expired: bool,
) -> RefreshStep {
    if state
        .last_failure
        .as_ref()
        .is_some_and(|(_, digest, _)| digest != credential_digest)
    {
        state.last_failure = None;
    }
    if state
        .needs_sign_in
        .as_ref()
        .is_some_and(|stuck| stuck.credential_digest != *credential_digest)
    {
        state.needs_sign_in = None;
    }
    match mode {
        RefreshMode::IfExpired if !expiring => {
            state.last_failure = None;
            return RefreshStep::UseStored;
        }
        RefreshMode::ForceIfDigestMatches(observed)
            if *credential_digest != observed && !already_expired =>
        {
            state.last_failure = None;
            return RefreshStep::UseStored;
        }
        _ => {}
    }
    if let Some(error) = backoff_refusal(state, credential_digest, now, mode) {
        return RefreshStep::Refused(error);
    }
    match &state.needs_sign_in {
        Some(stuck) if stuck.credential_digest == *credential_digest => {
            RefreshStep::Refused(stuck.error.clone())
        }
        Some(_) => {
            state.needs_sign_in = None;
            RefreshStep::Request
        }
        None => RefreshStep::Request,
    }
}

fn record_refresh_failure(
    state: &mut RefreshSlotState,
    now: Instant,
    credential_digest: [u8; 32],
    error: &OpenAiOAuthRefreshError,
) {
    state.last_failure = Some((now, credential_digest, error.clone()));
    if error.sign_in_required {
        state.needs_sign_in = Some(NeedsSignIn {
            credential_digest,
            error: error.clone(),
        });
    }
}

fn oauth_credential_digest(credential: &OpenAiOAuthCredential) -> [u8; 32] {
    let encoded = zeroize::Zeroizing::new(serde_json::to_vec(credential).unwrap_or_default());
    Sha256::digest(encoded.as_slice()).into()
}

#[derive(Default)]
struct RefreshSlot {
    state: Arc<Mutex<RefreshSlotState>>,
}

/// Opaque admission identity, retained alongside a credential-derived result.
/// Holding the slot also prevents delete/recreate from allocating an unrelated
/// coordinator while a cached or in-flight result still owns the old one.
#[derive(Clone)]
pub(crate) struct OAuthCredentialGeneration {
    slot: Arc<RefreshSlot>,
    generation: Arc<()>,
}

impl std::fmt::Debug for OAuthCredentialGeneration {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OAuthCredentialGeneration(..)")
    }
}

impl OAuthCredentialGeneration {
    pub(crate) fn same_generation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.slot, &other.slot) && Arc::ptr_eq(&self.generation, &other.generation)
    }

    pub(crate) fn is_superseded(&self) -> bool {
        // A busy coordinator does not prove a mutation. Publication separately
        // refuses to publish while busy, without waiting under a config lock.
        self.slot
            .state
            .try_lock()
            .is_ok_and(|state| !Arc::ptr_eq(&self.generation, &state.generation))
    }
}

pub(crate) struct OAuthPublicationGuard {
    guards: Vec<(
        Arc<RefreshSlot>,
        tokio::sync::OwnedMutexGuard<RefreshSlotState>,
    )>,
}

/// Lock all distinct coordinators through the caller's synchronous publication.
/// Try-locking avoids remote refresh work or cross-source lock-order waits.
pub(crate) fn lock_oauth_generations(
    generations: &[OAuthCredentialGeneration],
) -> Option<OAuthPublicationGuard> {
    let mut held = OAuthPublicationGuard { guards: Vec::new() };
    for admitted in generations {
        if let Some((_, state)) = held
            .guards
            .iter()
            .find(|(slot, _)| Arc::ptr_eq(slot, &admitted.slot))
        {
            if !Arc::ptr_eq(&state.generation, &admitted.generation) {
                return None;
            }
            continue;
        }
        let state = admitted.slot.state.clone().try_lock_owned().ok()?;
        if !Arc::ptr_eq(&state.generation, &admitted.generation) {
            return None;
        }
        held.guards.push((admitted.slot.clone(), state));
    }
    Some(held)
}

pub(crate) struct OAuthCredentialObservation {
    pub(crate) credential: Result<OpenAiOAuthCredential, OpenAiOAuthRefreshError>,
    pub(crate) generation: OAuthCredentialGeneration,
}

fn refresh_slots() -> &'static StdMutex<HashMap<PathBuf, Arc<RefreshSlot>>> {
    static REFRESH_SLOTS: OnceLock<StdMutex<HashMap<PathBuf, Arc<RefreshSlot>>>> = OnceLock::new();
    REFRESH_SLOTS.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn refresh_slot(path: &Path) -> Arc<RefreshSlot> {
    let mut slots = refresh_slots()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    slots
        .entry(path.to_path_buf())
        .or_insert_with(|| Arc::new(RefreshSlot::default()))
        .clone()
}

fn remove_refresh_slot_if_unused(path: &Path, slot: &Arc<RefreshSlot>) {
    let mut slots = refresh_slots()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // A queued caller or pending login may still own this slot. Removing it
    // then would give a new caller an independent mutex for the same file.
    if slots
        .get(path)
        .is_some_and(|current| Arc::ptr_eq(current, slot))
        && Arc::strong_count(slot) == 2
    {
        slots.remove(path);
    }
}

fn invalidate_oauth_state_after_delete_error(
    refresh_state: &mut RefreshSlotState,
    state: mw_core::sensitive_file::ProtectedRemoveState,
) -> bool {
    if matches!(
        state,
        mw_core::sensitive_file::ProtectedRemoveState::Removed
            | mw_core::sensitive_file::ProtectedRemoveState::Unknown
    ) {
        refresh_state.committed();
        true
    } else {
        false
    }
}

fn spawn_oauth_transaction<F, T>(future: F) -> tokio::task::JoinHandle<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    // Keep diagnostic classification and correlation in the admitted caller's
    // tracing context even though cancellation no longer owns the transaction.
    tokio::spawn(future.in_current_span().with_current_subscriber())
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenAiOAuthCredential {
    pub access_token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub refresh_token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refreshed_at: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub account_label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub workspace_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plan_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub account_email: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub account_is_fedramp: bool,
}

impl std::fmt::Debug for OpenAiOAuthCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenAiOAuthCredential")
            .field("access_token", &redacted_secret(&self.access_token))
            .field("refresh_token", &redacted_secret(&self.refresh_token))
            .field("token_url", &redacted_secret(&self.token_url))
            .field("client_id", &redacted_secret(&self.client_id))
            .field("client_secret", &redacted_secret(&self.client_secret))
            .field("expires_at", &self.expires_at)
            .field("refreshed_at", &self.refreshed_at)
            .field("token_type", &redacted_secret(&self.token_type))
            .field("scopes", &"<redacted>")
            .field("account_label", &redacted_secret(&self.account_label))
            .field("workspace_id", &redacted_secret(&self.workspace_id))
            .field("plan_type", &redacted_secret(&self.plan_type))
            .field("account_email", &redacted_secret(&self.account_email))
            .field("account_is_fedramp", &self.account_is_fedramp)
            .finish()
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn redacted_secret(value: &str) -> &'static str {
    if value.is_empty() { "" } else { "<redacted>" }
}

fn trimmed_non_empty(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_string())
}

fn prefer_new_or_current(new_value: String, current_value: &str) -> String {
    trimmed_non_empty(&new_value).unwrap_or_else(|| current_value.to_string())
}

#[derive(Clone)]
pub struct OpenAiOAuthLoginConfig {
    pub credential_ref: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub authorize_url: String,
    pub token_url: String,
    pub scopes: Vec<String>,
    pub callback_port: Option<u16>,
    pub timeout_secs: u64,
    pub store_dir: Option<PathBuf>,
    pub use_chatgpt_defaults: bool,
    pub force_overwrite: bool,
}

pub struct OpenAiOAuthLoginSession {
    client_id: String,
    client_secret: Option<String>,
    token_url: String,
    scopes: Vec<String>,
    credential_path: PathBuf,
    credential_slot: Arc<RefreshSlot>,
    credential_generation: Arc<()>,
    timeout_secs: u64,
    redirect_uri: String,
    state: String,
    code_verifier: String,
    authorization_url: String,
    listener: TcpListener,
    ipv6_listener: Option<TcpListener>,
}

#[derive(Debug)]
pub struct OpenAiOAuthLoginResult {
    pub credential_path: PathBuf,
    pub credential: OpenAiOAuthCredential,
}

#[derive(Debug)]
pub enum OpenAiOAuthLoginError {
    AuthorizationRejected(String),
    /// The completion's owned error reporter has already recorded this fault.
    Failed(String),
}

impl std::fmt::Display for OpenAiOAuthLoginError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AuthorizationRejected(message) | Self::Failed(message) => {
                formatter.write_str(message)
            }
        }
    }
}

impl std::error::Error for OpenAiOAuthLoginError {}

impl std::fmt::Debug for OpenAiOAuthLoginConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OpenAiOAuthLoginConfig([REDACTED])")
    }
}

impl std::fmt::Debug for OpenAiOAuthLoginSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OpenAiOAuthLoginSession([REDACTED])")
    }
}

/// Minimum, maximum, and fallback TTLs applied to OAuth expiry metadata so
/// missing, zero, negative, or extreme values cannot cause stale-token reuse or
/// refresh-every-request loops (R13-C-4).
const MIN_OAUTH_EXPIRES_IN_SECS: i64 = 60;
const MAX_OAUTH_EXPIRES_IN_SECS: i64 = 365 * 24 * 60 * 60;
const DEFAULT_OAUTH_EXPIRES_IN_SECS: i64 = 3600;

fn resolved_oauth_expires_at(
    token_expires_at: Option<i64>,
    token_expires_in: Option<i64>,
    prior_expires_at: Option<i64>,
    now: i64,
) -> Option<i64> {
    if let Some(expires_at) = token_expires_at {
        return Some(expires_at.clamp(
            now.saturating_add(MIN_OAUTH_EXPIRES_IN_SECS),
            now.saturating_add(MAX_OAUTH_EXPIRES_IN_SECS),
        ));
    }
    if let Some(seconds) = token_expires_in {
        let clamped = seconds.clamp(MIN_OAUTH_EXPIRES_IN_SECS, MAX_OAUTH_EXPIRES_IN_SECS);
        return Some(now.saturating_add(clamped));
    }
    if let Some(prior) = prior_expires_at.filter(|expires_at| *expires_at > now) {
        return Some(prior);
    }
    Some(now.saturating_add(DEFAULT_OAUTH_EXPIRES_IN_SECS))
}

impl OpenAiOAuthCredential {
    /// Informational account fields for display, with exact known credential
    /// values removed even from older stored metadata. These are not claims of
    /// authenticated identity or subscription authority.
    pub fn account_info(&self) -> ChatGptAccountInfo {
        let mut info = ChatGptAccountInfo {
            workspace_id: self.workspace_id.clone(),
            account_label: self.account_label.clone(),
            plan_type: self.plan_type.clone(),
            account_email: self.account_email.clone(),
            account_is_fedramp: self.account_is_fedramp,
        };
        info.remove_secret_matches(&[&self.access_token, &self.refresh_token, &self.client_secret]);
        info
    }

    pub fn expires_within(&self, now_unix: i64, skew_secs: i64) -> bool {
        let threshold = now_unix.saturating_add(skew_secs.max(0));
        match self.expires_at {
            Some(expires_at) => expires_at <= threshold,
            None => self.refreshed_at.is_none_or(|refreshed_at| {
                refreshed_at.saturating_add(DEFAULT_OAUTH_EXPIRES_IN_SECS) <= threshold
            }),
        }
    }

    pub fn is_chatgpt_subscription(&self) -> bool {
        self.client_id.trim() == CHATGPT_CLIENT_ID
            && self.token_url.trim().trim_end_matches('/')
                == CHATGPT_TOKEN_URL.trim_end_matches('/')
    }
}

pub async fn load_openai_oauth_credential(
    credential_ref: &str,
) -> Result<OpenAiOAuthCredential, String> {
    let path = openai_oauth_credential_path(credential_ref)?;
    load_openai_oauth_credential_from_path(&path).await
}

pub async fn load_openai_oauth_credential_from_path(
    path: &Path,
) -> Result<OpenAiOAuthCredential, String> {
    // Callers classify optional inspection versus terminal provider failure.
    // Low-level reads must not emit duplicate errors or credential paths.
    let content =
        mw_core::sensitive_file::read_sensitive_file_async(path, MAX_OAUTH_CREDENTIAL_BYTES)
            .await
            .map_err(|_| {
                "failed to read OpenAI OAuth credential: unavailable or unsafe source".to_string()
            })?;
    let credential: OpenAiOAuthCredential =
        serde_json::from_slice(content.as_slice()).map_err(|_| {
            "failed to parse OpenAI OAuth credential: invalid credential document".to_string()
        })?;
    if credential.access_token.trim().is_empty() {
        return Err("OpenAI OAuth access_token must not be empty".into());
    }
    Ok(credential)
}

pub async fn save_openai_oauth_credential(
    credential_ref: &str,
    credential: &OpenAiOAuthCredential,
) -> Result<PathBuf, String> {
    let path = openai_oauth_credential_path(credential_ref)?;
    save_openai_oauth_credential_to_path(&path, credential).await?;
    Ok(path)
}

pub async fn refresh_openai_oauth_credential_if_needed(
    client: &reqwest::Client,
    credential_ref: &str,
    force: bool,
    skew_secs: i64,
) -> Result<OpenAiOAuthCredential, String> {
    refresh_openai_oauth_credential_if_needed_detailed(client, credential_ref, force, skew_secs)
        .await
        .map_err(|error| error.message)
}

pub async fn refresh_openai_oauth_credential_if_needed_detailed(
    client: &reqwest::Client,
    credential_ref: &str,
    force: bool,
    skew_secs: i64,
) -> Result<OpenAiOAuthCredential, OpenAiOAuthRefreshError> {
    let path = openai_oauth_credential_path(credential_ref)
        .map_err(OpenAiOAuthRefreshError::invalid_credential)?;
    refresh_openai_oauth_credential_at_path_detailed(
        client,
        &path,
        credential_ref,
        force,
        skew_secs,
    )
    .await
}

pub async fn refresh_openai_oauth_credential_at_path(
    client: &reqwest::Client,
    path: &Path,
    credential_ref: &str,
    force: bool,
    skew_secs: i64,
) -> Result<OpenAiOAuthCredential, String> {
    refresh_openai_oauth_credential_at_path_detailed(client, path, credential_ref, force, skew_secs)
        .await
        .map_err(|error| error.message)
}

pub async fn refresh_openai_oauth_credential_at_path_detailed(
    client: &reqwest::Client,
    path: &Path,
    credential_ref: &str,
    force: bool,
    skew_secs: i64,
) -> Result<OpenAiOAuthCredential, OpenAiOAuthRefreshError> {
    observe_openai_oauth_credential_at_path(client, path, credential_ref, force, skew_secs)
        .await?
        .credential
}

pub(crate) async fn refresh_openai_oauth_credential_with_mode(
    client: &reqwest::Client,
    credential_ref: &str,
    mode: RefreshMode,
    skew_secs: i64,
) -> Result<(OpenAiOAuthCredential, [u8; 32]), OpenAiOAuthRefreshError> {
    let path = openai_oauth_credential_path(credential_ref)
        .map_err(OpenAiOAuthRefreshError::invalid_credential)?;
    refresh_openai_oauth_credential_at_path_with_mode(
        client,
        &path,
        credential_ref,
        mode,
        skew_secs,
    )
    .await
}

pub(crate) async fn refresh_openai_oauth_credential_at_path_with_mode(
    client: &reqwest::Client,
    path: &Path,
    credential_ref: &str,
    mode: RefreshMode,
    skew_secs: i64,
) -> Result<(OpenAiOAuthCredential, [u8; 32]), OpenAiOAuthRefreshError> {
    let observation = observe_openai_oauth_credential_at_path_with_mode(
        client,
        path,
        credential_ref,
        mode,
        skew_secs,
    )
    .await?;
    let credential = observation.credential?;
    let digest = oauth_credential_digest(&credential);
    Ok((credential, digest))
}

#[cfg(test)]
pub(crate) async fn observe_openai_oauth_credential(
    _client: &reqwest::Client,
    credential_ref: &str,
    force: bool,
    skew_secs: i64,
) -> Result<OAuthCredentialObservation, OpenAiOAuthRefreshError> {
    let default_client = OAuthTokenClient::default_no_redirect();
    observe_openai_oauth_credential_with_oauth_client(
        &default_client,
        credential_ref,
        force,
        skew_secs,
    )
    .await
}

pub(crate) async fn observe_openai_oauth_credential_with_oauth_client(
    oauth_client: &OAuthTokenClient,
    credential_ref: &str,
    force: bool,
    skew_secs: i64,
) -> Result<OAuthCredentialObservation, OpenAiOAuthRefreshError> {
    let path = openai_oauth_credential_path(credential_ref)
        .map_err(OpenAiOAuthRefreshError::invalid_credential)?;
    observe_openai_oauth_credential_at_path_with_mode_oauth(
        oauth_client,
        &path,
        credential_ref,
        RefreshMode::from(force),
        skew_secs,
    )
    .await
}

async fn observe_openai_oauth_credential_at_path(
    _client: &reqwest::Client,
    path: &Path,
    credential_ref: &str,
    force: bool,
    skew_secs: i64,
) -> Result<OAuthCredentialObservation, OpenAiOAuthRefreshError> {
    observe_openai_oauth_credential_at_path_with_mode(
        _client,
        path,
        credential_ref,
        RefreshMode::from(force),
        skew_secs,
    )
    .await
}

async fn observe_openai_oauth_credential_at_path_with_mode(
    _client: &reqwest::Client,
    path: &Path,
    credential_ref: &str,
    mode: RefreshMode,
    skew_secs: i64,
) -> Result<OAuthCredentialObservation, OpenAiOAuthRefreshError> {
    let default_client = OAuthTokenClient::default_no_redirect();
    observe_openai_oauth_credential_at_path_with_mode_oauth(
        &default_client,
        path,
        credential_ref,
        mode,
        skew_secs,
    )
    .await
}

async fn observe_openai_oauth_credential_at_path_with_mode_oauth(
    oauth_client: &OAuthTokenClient,
    path: &Path,
    credential_ref: &str,
    mode: RefreshMode,
    skew_secs: i64,
) -> Result<OAuthCredentialObservation, OpenAiOAuthRefreshError> {
    let slot = refresh_slot(path);
    let state = slot.state.clone().lock_owned().await;
    let path = path.to_owned();
    let oauth_client = oauth_client.clone();
    let credential_ref = credential_ref.to_owned();
    // Once admitted, finish the token exchange and durable replacement even
    // if the forwarding request times out or drops its waiting future. Losing
    // a newly rotated refresh token would strand the old on-disk credential.
    spawn_oauth_transaction(async move {
        let mut state = state;
        let credential = refresh_openai_oauth_credential_locked(
            &oauth_client,
            &path,
            &credential_ref,
            mode,
            skew_secs,
            &mut state,
        )
        .await;
        // Capture after our own refresh commits, but before another writer
        // can replace the bytes. Reading a generation later would misattribute
        // an old credential/result to a newer store mutation.
        OAuthCredentialObservation {
            credential,
            generation: OAuthCredentialGeneration {
                slot,
                generation: state.generation.clone(),
            },
        }
    })
    .await
    .map_err(|_| {
        OpenAiOAuthRefreshError::transient("OpenAI OAuth refresh transaction could not complete")
    })
}

async fn refresh_openai_oauth_credential_locked(
    oauth_client: &OAuthTokenClient,
    path: &Path,
    credential_ref: &str,
    mode: RefreshMode,
    skew_secs: i64,
    state: &mut RefreshSlotState,
) -> Result<OpenAiOAuthCredential, OpenAiOAuthRefreshError> {
    // Load on-disk credentials BEFORE checking backoff so external re-login
    // recovers immediately instead of being starved for the old digest's TTL.
    let credential = load_openai_oauth_credential_from_path(path)
        .await
        .map_err(OpenAiOAuthRefreshError::invalid_credential)?;
    let credential_digest = oauth_credential_digest(&credential);
    let now_unix = current_unix_time();
    let expiring = credential.expires_within(now_unix, skew_secs);
    let already_expired = credential.expires_within(now_unix, 0);
    match refresh_step(
        state,
        &credential_digest,
        Instant::now(),
        mode,
        expiring,
        already_expired,
    ) {
        RefreshStep::UseStored => return Ok(credential),
        RefreshStep::Refused(error) => return Err(error),
        RefreshStep::Request => {}
    }

    match refresh_openai_oauth_credential(oauth_client, credential_ref, &credential).await {
        Ok(refreshed) => {
            save_openai_oauth_credential_unlocked(path, &refreshed)
                .await
                .map_err(OpenAiOAuthRefreshError::transient)?;
            state.committed();
            Ok(refreshed)
        }
        Err(error) => {
            record_refresh_failure(state, Instant::now(), credential_digest, &error);
            Err(error)
        }
    }
}

pub fn openai_oauth_credential_path_in_dir(
    store_dir: &Path,
    credential_ref: &str,
) -> Result<PathBuf, String> {
    validate_credential_ref(credential_ref)?;
    Ok(store_dir
        .join("openai")
        .join(format!("{credential_ref}.json")))
}

pub async fn save_openai_oauth_credential_to_path(
    path: &Path,
    credential: &OpenAiOAuthCredential,
) -> Result<(), String> {
    let slot = refresh_slot(path);
    let state = slot.state.clone().lock_owned().await;
    let path = path.to_owned();
    let credential = credential.clone();
    spawn_oauth_transaction(async move {
        let _slot = slot;
        let mut state = state;
        save_openai_oauth_credential_unlocked(&path, &credential).await?;
        state.committed();
        Ok(())
    })
    .await
    .map_err(|_| "OpenAI OAuth save transaction could not complete".to_string())?
}

// Call only while holding this path's coordinator guard. Public writers and
// login/refresh transactions share that boundary instead of recursively locking.
async fn save_openai_oauth_credential_unlocked(
    path: &Path,
    credential: &OpenAiOAuthCredential,
) -> Result<(), String> {
    save_openai_oauth_credential_with_reporting(path, credential, true).await
}

// Login owns an operation-level reporter. Public save/refresh use the tracing
// reporter here so their admitted writes remain observable after cancellation.
// Both entry points require the same per-path coordinator guard.
async fn save_openai_oauth_credential_with_reporting(
    path: &Path,
    credential: &OpenAiOAuthCredential,
    report_io_failure: bool,
) -> Result<(), String> {
    if credential.access_token.trim().is_empty() {
        return Err("OpenAI OAuth access_token must not be empty".into());
    }
    let json = serde_json::to_vec_pretty(credential)
        .map_err(|_| "failed to serialize OpenAI OAuth credential".to_string())?;
    if json.len() > MAX_OAUTH_CREDENTIAL_BYTES {
        return Err("OpenAI OAuth credential exceeds the size limit".into());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let create_parent = parent.to_path_buf();
        let dir_result = tokio::task::spawn_blocking(move || {
            mw_core::sensitive_file::create_private_directory_tree(&create_parent)
        })
        .await;
        if !matches!(dir_result, Ok(Ok(()))) {
            // The owned transaction may outlive its caller. Report the
            // actual persistence fault here even if no waiter remains.
            if report_io_failure {
                tracing::error!("OpenAI OAuth credential directory creation failed");
            }
            return Err("failed to create OpenAI OAuth credential directory".to_string());
        }
    }
    mw_core::sensitive_file::write_sensitive_file_async(path, &json)
        .await
        .map_err(|_| {
            if report_io_failure {
                tracing::error!("OpenAI OAuth credential persistence failed");
            }
            "failed to atomically replace OpenAI OAuth credential".to_string()
        })
}

pub fn openai_oauth_credential_path(credential_ref: &str) -> Result<PathBuf, String> {
    let dir = oauth_store_dir()?;
    openai_oauth_credential_path_in_dir(&dir, credential_ref)
}

pub async fn openai_oauth_credential_exists(credential_ref: &str) -> Result<bool, String> {
    let path = openai_oauth_credential_path(credential_ref)?;
    credential_exists_at_path(&path).await
}

async fn credential_exists_at_path(path: &Path) -> Result<bool, String> {
    let path = path.to_owned();
    let result = tokio::task::spawn_blocking(move || {
        mw_core::sensitive_file::open_protected_file(
            &path,
            mw_core::sensitive_file::ProtectedFileAccess::ReadOnly,
        )
        .map(|_| ())
    })
    .await
    .map_err(|_| "OpenAI OAuth credential existence check failed".to_string())?;
    match result {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("failed to check OpenAI OAuth credential source".into()),
    }
}

pub async fn delete_openai_oauth_credential(credential_ref: &str) -> Result<bool, String> {
    let path = openai_oauth_credential_path(credential_ref)?;
    delete_openai_oauth_credential_at_path(&path).await
}

pub async fn delete_openai_oauth_credential_at_path(path: &Path) -> Result<bool, String> {
    let slot = refresh_slot(path);
    let state = slot.state.clone().lock_owned().await;
    let path = path.to_owned();
    spawn_oauth_transaction(async move {
        let mut state = state;
        let deleted = match mw_core::sensitive_file::remove_protected_file_async(&path).await {
            Ok(deleted) => deleted,
            Err(error) => {
                // The namespace mutation completed even though the backend
                // could not confirm durability, or the worker did not report
                // whether it completed. In either case revoke prepared
                // logins while preserving the operation error below.
                if invalidate_oauth_state_after_delete_error(&mut state, error.state()) {
                    remove_refresh_slot_if_unused(&path, &slot);
                }
                tracing::error!("OpenAI OAuth credential deletion failed");
                return Err("failed to delete OpenAI OAuth credential".to_string());
            }
        };
        // An explicit delete also revokes a prepared login when the file was
        // already absent. Failed deletion does not invalidate usable state.
        state.committed();
        remove_refresh_slot_if_unused(&path, &slot);
        Ok(deleted)
    })
    .await
    .map_err(|_| "OpenAI OAuth delete transaction could not complete".to_string())?
}

pub async fn list_openai_oauth_credential_refs() -> Result<Vec<String>, String> {
    let dir = oauth_store_dir()?;
    list_openai_oauth_credential_refs_in_dir(&dir).await
}

pub async fn list_openai_oauth_credential_refs_in_dir(
    store_dir: &Path,
) -> Result<Vec<String>, String> {
    let dir = store_dir.join("openai");
    let mut entries = match tokio::fs::read_dir(&dir).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(format!(
                "failed to list OpenAI OAuth credentials in {}: {error}",
                dir.display()
            ));
        }
    };
    let mut refs = Vec::new();
    while let Some(entry) = entries.next_entry().await.map_err(|error| {
        format!(
            "failed to read OpenAI OAuth credential directory {}: {error}",
            dir.display()
        )
    })? {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        if validate_credential_ref(stem).is_ok() {
            refs.push(stem.to_string());
        }
    }
    refs.sort();
    refs.dedup();
    Ok(refs)
}

pub fn validate_credential_ref(credential_ref: &str) -> Result<(), String> {
    let value = credential_ref.trim();
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains("..")
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(
            "credential_ref must be non-empty and contain only ASCII letters, digits, '.', '_', or '-'"
                .into(),
        );
    }
    Ok(())
}

fn oauth_store_dir() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("MODELWARDEN_OAUTH_STORE_DIR") {
        return Ok(PathBuf::from(path));
    }
    // A unit test must never read or write the developer's real OAuth store
    // (or reach a real provider with it).
    if cfg!(test) {
        panic!(
            "OAuth tests must supply a disposable MODELWARDEN_OAUTH_STORE_DIR \
             (OAuthStoreOverride) or an explicit store path"
        );
    }
    mw_core::config_paths::config_dir()
        .map(|dir| dir.join("oauth"))
        .ok_or_else(|| "no platform config directory found for OpenAI OAuth credentials".into())
}

pub async fn prepare_openai_oauth_login(
    config: OpenAiOAuthLoginConfig,
) -> Result<OpenAiOAuthLoginSession, String> {
    let credential_ref = config.credential_ref.trim().to_string();
    validate_credential_ref(&credential_ref)?;

    let client_id = if config.use_chatgpt_defaults {
        let trimmed = config.client_id.trim();
        if !trimmed.is_empty() && trimmed != CHATGPT_CLIENT_ID {
            return Err("ChatGPT OAuth defaults require the official ChatGPT client_id".into());
        }
        CHATGPT_CLIENT_ID.to_string()
    } else {
        let client_id = config.client_id.trim().to_string();
        if client_id.is_empty() {
            return Err("OpenAI OAuth client_id must not be empty".into());
        }
        client_id
    };

    let client_secret = config.client_secret.and_then(|secret| {
        let secret = secret.trim().to_string();
        (!secret.is_empty()).then_some(secret)
    });
    let scopes = config
        .scopes
        .into_iter()
        .map(|scope| scope.trim().to_string())
        .filter(|scope| !scope.is_empty())
        .collect::<Vec<_>>();

    let raw_authorize_url = if config.use_chatgpt_defaults {
        let trimmed = config.authorize_url.trim();
        if !trimmed.is_empty() && trimmed != CHATGPT_AUTHORIZE_URL {
            return Err("ChatGPT OAuth defaults require the official ChatGPT authorize_url".into());
        }
        CHATGPT_AUTHORIZE_URL
    } else {
        config.authorize_url.trim()
    };
    let raw_token_url = if config.use_chatgpt_defaults {
        let trimmed = config.token_url.trim();
        if !trimmed.is_empty() && trimmed != CHATGPT_TOKEN_URL {
            return Err("ChatGPT OAuth defaults require the official ChatGPT token_url".into());
        }
        CHATGPT_TOKEN_URL
    } else {
        config.token_url.trim()
    };

    let authorize_url =
        validate_oauth_endpoint_url(raw_authorize_url, "OpenAI OAuth authorize URL")?;
    let token_url = validate_oauth_endpoint_url(raw_token_url, "OpenAI OAuth token URL")?;

    // Resolve once: an environment/store-path change during browser consent
    // must not redirect the eventual write to a different credential.
    let credential_path = if let Some(store_dir) = &config.store_dir {
        openai_oauth_credential_path_in_dir(store_dir, &credential_ref)?
    } else {
        openai_oauth_credential_path(&credential_ref)?
    };
    let credential_slot = refresh_slot(&credential_path);
    let credential_generation = {
        let state = credential_slot.state.lock().await;
        if config.use_chatgpt_defaults
            && !config.force_overwrite
            && credential_exists_at_path(&credential_path).await?
        {
            return Err(
                "OpenAI OAuth credential already exists; explicit overwrite is required".into(),
            );
        }
        state.generation.clone()
    };

    let requested_port = if config.use_chatgpt_defaults && config.callback_port.is_none() {
        CHATGPT_CALLBACK_PORT
    } else {
        config.callback_port.unwrap_or(0)
    };
    let listener = match TcpListener::bind(format!("127.0.0.1:{requested_port}")).await {
        Ok(listener) => listener,
        Err(error)
            if config.use_chatgpt_defaults && error.kind() == std::io::ErrorKind::AddrInUse =>
        {
            return Err(format!(
                "OpenAI ChatGPT OAuth needs http://{CHATGPT_CALLBACK_HOST}:{CHATGPT_CALLBACK_PORT}{CHATGPT_CALLBACK_PATH}; port {CHATGPT_CALLBACK_PORT} is already in use"
            ));
        }
        Err(error) => {
            return Err(format!(
                "failed to bind OpenAI OAuth callback listener: {error}"
            ));
        }
    };
    let callback_port = listener
        .local_addr()
        .map_err(|error| format!("failed to read OpenAI OAuth callback address: {error}"))?
        .port();
    // When using `localhost` (ChatGPT defaults), also listen on `[::1]` so
    // browsers that prefer IPv6 for `localhost` reach the callback cleanly.
    let ipv6_listener = if config.use_chatgpt_defaults {
        TcpListener::bind(format!("[::1]:{callback_port}"))
            .await
            .ok()
    } else {
        None
    };
    let redirect_uri = if config.use_chatgpt_defaults {
        format!("http://{CHATGPT_CALLBACK_HOST}:{callback_port}{CHATGPT_CALLBACK_PATH}")
    } else {
        format!("http://127.0.0.1:{callback_port}{DEFAULT_CALLBACK_PATH}")
    };
    let state = random_oauth_token();
    let code_verifier = random_pkce_verifier();
    let code_challenge = pkce_s256_challenge(&code_verifier);

    let mut authorization_url = authorize_url;
    {
        let mut pairs = authorization_url.query_pairs_mut();
        pairs
            .append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("state", &state)
            .append_pair("code_challenge", &code_challenge)
            .append_pair("code_challenge_method", "S256");
        if !scopes.is_empty() {
            pairs.append_pair("scope", &scopes.join(" "));
        }
        if config.use_chatgpt_defaults {
            pairs.append_pair("codex_cli_simplified_flow", "true");
            pairs.append_pair("id_token_add_organizations", "true");
            pairs.append_pair("originator", CHATGPT_OAUTH_ORIGINATOR);
        }
    }

    Ok(OpenAiOAuthLoginSession {
        client_id,
        client_secret,
        token_url: token_url.to_string(),
        scopes,
        credential_path,
        credential_slot,
        credential_generation,
        timeout_secs: config.timeout_secs.clamp(5, 3600),
        redirect_uri,
        state,
        code_verifier,
        authorization_url: authorization_url.to_string(),
        listener,
        ipv6_listener,
    })
}

impl OpenAiOAuthLoginSession {
    pub fn authorization_url(&self) -> &str {
        &self.authorization_url
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    pub async fn complete(self, client: reqwest::Client) -> Result<OpenAiOAuthLoginResult, String> {
        self.complete_with_commit_authorization(client, || async { Ok(()) })
            .await
            .map_err(|error| error.to_string())
    }

    /// Recheck a detached caller's authority after browser consent. The returned
    /// permit is held through token exchange and durable credential publication.
    /// Acquire any configuration writer in `authorize`, before the OAuth slot,
    /// matching the dashboard's writer-to-slot credential deletion order.
    pub async fn complete_with_commit_authorization<F, Fut, P>(
        self,
        client: reqwest::Client,
        authorize: F,
    ) -> Result<OpenAiOAuthLoginResult, OpenAiOAuthLoginError>
    where
        F: FnOnce() -> Fut + Send,
        Fut: std::future::Future<Output = Result<P, String>> + Send,
        P: Send + 'static,
    {
        self.complete_with_callbacks(client, authorize, |message| {
            tracing::error!(reason = message, "OpenAI OAuth login failed");
        })
        .await
    }

    /// Report each terminal fault through the caller's authoritative sink.
    /// The reporter moves into the admitted transaction, so cancellation of
    /// its waiter cannot lose a failure or require a second downstream report.
    pub async fn complete_with_callbacks<F, Fut, P, R>(
        self,
        client: reqwest::Client,
        authorize: F,
        report_failure: R,
    ) -> Result<OpenAiOAuthLoginResult, OpenAiOAuthLoginError>
    where
        F: FnOnce() -> Fut + Send,
        Fut: std::future::Future<Output = Result<P, String>> + Send,
        P: Send + 'static,
        R: Fn(&str) + Send + Sync + 'static,
    {
        let report_failure = Arc::new(report_failure);
        let code = self
            .receive_authorization_code()
            .await
            .inspect_err(|error| {
                if let OpenAiOAuthLoginError::Failed(message) = error {
                    report_failure(message);
                }
            })?;
        let authorization = authorize()
            .await
            .map_err(OpenAiOAuthLoginError::AuthorizationRejected)?;
        let state = self.credential_slot.state.clone().lock_owned().await;
        // No token request and no save for a stale browser authorization. The
        // guard stays held through exchange/save, so the check cannot race a
        // refresh, replacement, or deletion in this process.
        if !Arc::ptr_eq(&state.generation, &self.credential_generation) {
            return Err(OpenAiOAuthLoginError::AuthorizationRejected(
                "OpenAI OAuth credential changed while login was pending; start login again".into(),
            ));
        }
        let transaction_reporter = report_failure.clone();
        spawn_oauth_transaction(async move {
            let _authorization = authorization;
            let _slot = self.credential_slot;
            let mut state = state;
            let result: Result<OpenAiOAuthLoginResult, String> = async {
                let _raw_client = &client;
                let default_oauth_client = OAuthTokenClient::for_token_url(&self.token_url)
                    .map_err(|error| format!("OpenAI OAuth token URL refused: {error}"))?;
                let credential = exchange_openai_oauth_code(
                    &default_oauth_client,
                    OAuthCodeExchangeRequest {
                        token_url: &self.token_url,
                        client_id: &self.client_id,
                        client_secret: self.client_secret.as_deref(),
                        redirect_uri: &self.redirect_uri,
                        code_verifier: &self.code_verifier,
                        code: &code,
                        scopes: &self.scopes,
                    },
                )
                .await?;
                save_openai_oauth_credential_with_reporting(
                    &self.credential_path,
                    &credential,
                    false,
                )
                .await?;
                state.committed();
                Ok(OpenAiOAuthLoginResult {
                    credential_path: self.credential_path,
                    credential,
                })
            }
            .await;
            result.map_err(|message| {
                transaction_reporter(&message);
                OpenAiOAuthLoginError::Failed(message)
            })
        })
        .await
        .map_err(|_| {
            let message = "OpenAI OAuth login transaction could not complete";
            report_failure(message);
            OpenAiOAuthLoginError::Failed(message.to_string())
        })?
    }

    async fn accept_callback_stream(
        &self,
    ) -> std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)> {
        if let Some(ipv6) = &self.ipv6_listener {
            tokio::select! {
                res = self.listener.accept() => res,
                res = ipv6.accept() => res,
            }
        } else {
            self.listener.accept().await
        }
    }

    async fn receive_authorization_code(&self) -> Result<String, OpenAiOAuthLoginError> {
        use OpenAiOAuthLoginError::{AuthorizationRejected, Failed};

        let deadline = tokio::time::Instant::now() + Duration::from_secs(self.timeout_secs);
        const MAX_CALLBACK_BYTES: usize = 8192;

        loop {
            let (mut stream, _addr) =
                tokio::time::timeout_at(deadline, self.accept_callback_stream())
                    .await
                    .map_err(|_| {
                        AuthorizationRejected("timed out waiting for OpenAI OAuth callback".into())
                    })?
                    .map_err(|_| Failed("failed to accept OpenAI OAuth callback".into()))?;

            // Read until `\r\n\r\n`, EOF, or MAX_CALLBACK_BYTES within the remaining login deadline.
            let mut buffer = Vec::with_capacity(1024);
            let mut chunk = [0_u8; 2048];
            let mut timed_out_reading = false;
            loop {
                let remaining_cap = MAX_CALLBACK_BYTES.saturating_sub(buffer.len());
                if remaining_cap == 0 {
                    break;
                }
                let to_read = remaining_cap.min(chunk.len());
                match tokio::time::timeout_at(deadline, stream.read(&mut chunk[..to_read])).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        buffer.extend_from_slice(&chunk[..n]);
                        if buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Ok(Err(_)) => {
                        return Err(Failed("failed to read OpenAI OAuth callback".into()));
                    }
                    Err(_) => {
                        timed_out_reading = true;
                        break;
                    }
                }
            }
            if timed_out_reading {
                return Err(AuthorizationRejected(
                    "timed out reading OpenAI OAuth callback".into(),
                ));
            }
            // Browser speculative preconnect closed without sending bytes: keep waiting.
            if buffer.is_empty() {
                continue;
            }
            let request = String::from_utf8_lossy(&buffer);
            match parse_callback_request(&request) {
                Ok(ParsedCallback::BenignNoise) => {
                    let _ = write_callback_response(&mut stream, 404, "Not Found").await;
                    continue;
                }
                Err(err) => {
                    let _ = write_callback_response(&mut stream, 400, "Bad Request").await;
                    return Err(AuthorizationRejected(err));
                }
                Ok(ParsedCallback::Callback(callback)) => {
                    if !crate::auth::constant_time_eq(
                        callback.state.as_bytes(),
                        self.state.as_bytes(),
                    ) {
                        let body =
                            "ModelWarden OpenAI OAuth state mismatch. You can close this tab.";
                        write_callback_response(&mut stream, 400, body)
                            .await
                            .map_err(Failed)?;
                        return Err(AuthorizationRejected(
                            "OpenAI OAuth callback state mismatch".into(),
                        ));
                    } else if let Some(error) = callback.error {
                        let body = "ModelWarden OpenAI OAuth failed. You can close this tab.";
                        write_callback_response(&mut stream, 400, body)
                            .await
                            .map_err(Failed)?;
                        let code = safe_oauth_error_code(&error);
                        let message = format!("OpenAI OAuth authorization failed: {code}");
                        return Err(if code == "access_denied" {
                            AuthorizationRejected(message)
                        } else {
                            Failed(message)
                        });
                    } else if let Some(code) = callback.code.filter(|code| !code.trim().is_empty())
                    {
                        let body = "ModelWarden received the authorization code. Return to ModelWarden to check the connection status.";
                        write_callback_response(&mut stream, 200, body)
                            .await
                            .map_err(Failed)?;
                        return Ok(code);
                    } else {
                        let body = "ModelWarden OpenAI OAuth callback did not include a code.";
                        write_callback_response(&mut stream, 400, body)
                            .await
                            .map_err(Failed)?;
                        return Err(AuthorizationRejected(
                            "OpenAI OAuth callback did not include a code".into(),
                        ));
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct OAuthCodeExchangeRequest<'a> {
    token_url: &'a str,
    client_id: &'a str,
    client_secret: Option<&'a str>,
    redirect_uri: &'a str,
    code_verifier: &'a str,
    code: &'a str,
    scopes: &'a [String],
}

impl std::fmt::Debug for OAuthCodeExchangeRequest<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OAuthCodeExchangeRequest([REDACTED])")
    }
}

struct OAuthTokenHttpResponse {
    status: reqwest::StatusCode,
    body: zeroize::Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for OAuthTokenHttpResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OAuthTokenHttpResponse")
            .field("status", &self.status)
            .field("body", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug)]
struct OAuthTokenHttpError {
    status: Option<reqwest::StatusCode>,
    message: &'static str,
}

impl std::fmt::Display for OAuthTokenHttpError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message)?;
        if let Some(status) = self.status {
            write!(formatter, " (HTTP {})", status.as_u16())?;
        }
        Ok(())
    }
}

async fn oauth_token_http_response(
    request: reqwest::RequestBuilder,
    deadline: Duration,
) -> Result<OAuthTokenHttpResponse, OAuthTokenHttpError> {
    let mut status = None;
    // One deadline includes headers and every body chunk. This is an outer
    // bound; a shorter deadline configured on the supplied client still wins.
    let result = tokio::time::timeout(deadline, async {
        let mut response = request.send().await.map_err(|_| "request failed")?;
        let response_status = response.status();
        status = Some(response_status);
        if response_status.is_redirection() {
            return Err("OAuth token endpoint redirected; redirects are refused");
        }
        if response
            .content_length()
            .is_some_and(|size| size > MAX_OAUTH_CREDENTIAL_BYTES as u64)
        {
            return Err("response exceeds the size limit");
        }
        let mut body = zeroize::Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|_| "response read failed")? {
            if chunk.len() > MAX_OAUTH_CREDENTIAL_BYTES.saturating_sub(body.len()) {
                return Err("response exceeds the size limit");
            }
            body.extend_from_slice(&chunk);
        }
        Ok(OAuthTokenHttpResponse {
            status: response_status,
            body,
        })
    })
    .await;
    match result {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(message)) => Err(OAuthTokenHttpError { status, message }),
        Err(_) => Err(OAuthTokenHttpError {
            status,
            message: "request timed out",
        }),
    }
}

fn safe_oauth_error_code(value: &str) -> &'static str {
    // Never reflect arbitrary provider/callback text: it can contain a token
    // or other credential even when it is placed in the protocol's error key.
    match value.trim() {
        "invalid_request" => "invalid_request",
        "invalid_client" => "invalid_client",
        "invalid_grant" => "invalid_grant",
        "unauthorized_client" => "unauthorized_client",
        "unsupported_grant_type" => "unsupported_grant_type",
        "unsupported_response_type" => "unsupported_response_type",
        "invalid_scope" => "invalid_scope",
        "access_denied" => "access_denied",
        "server_error" => "server_error",
        "temporarily_unavailable" => "temporarily_unavailable",
        _ => "oauth_error",
    }
}

fn oauth_http_requires_reauth(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 400 | 401 | 403)
}

pub(crate) fn validate_oauth_endpoint_url(raw: &str, label: &str) -> Result<reqwest::Url, String> {
    mw_core::egress::validate_oauth_endpoint_url(raw, label)
}

/// HTTP client guaranteed to disable automatic redirect following
/// (`Policy::none()`) for OAuth token-endpoint POSTs.
#[derive(Clone)]
pub(crate) struct OAuthTokenClient {
    client: reqwest::Client,
    bind_to_url: bool,
}

impl OAuthTokenClient {
    /// Construct a no-redirect OAuth HTTP client from `builder`, unconditionally
    /// overriding `.redirect(Policy::none())` so authorization codes, refresh
    /// tokens, or client secrets cannot leak across HTTP redirects.
    #[cfg(test)]
    pub(crate) fn from_builder(builder: reqwest::ClientBuilder) -> Result<Self, reqwest::Error> {
        builder
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map(|client| Self {
                client,
                bind_to_url: false,
            })
    }

    /// Build a no-redirect OAuth HTTP client bound to `token_url` via
    /// `ClientFactory::client_for_url(...)` so loopback and LAN-bound
    /// `self_listener` DNS-rebinding guards apply.
    pub(crate) fn for_token_url(token_url: &str) -> Result<Self, String> {
        let spec = mw_core::egress::ClientSpec::new(mw_core::egress::TrustZone::OperatorEndpoint)
            .with_pool_max_idle_per_host(8);
        let (_url, client) = mw_core::egress::global_client_factory()
            .client_for_url(token_url, spec)
            .map_err(|error| error.to_string())?;
        Ok(Self {
            client,
            bind_to_url: false,
        })
    }

    /// Live no-redirect OAuth HTTP client backed by the global egress
    /// `ClientFactory` (`OperatorEndpoint` trust zone, `Policy::none()`,
    /// post-DNS IMDS/self-listener pinning, live PQC & `egress_proxy`).
    /// Token-endpoint POSTs via `post_for_url` automatically upgrade to
    /// `ClientFactory::client_for_url(token_url, spec)`.
    pub(crate) fn default_no_redirect() -> Self {
        let spec = mw_core::egress::ClientSpec::new(mw_core::egress::TrustZone::OperatorEndpoint)
            .with_pool_max_idle_per_host(8);
        let client = mw_core::egress::global_client_factory()
            .client(spec)
            .expect("no-redirect OAuth HTTP client should build");
        Self {
            client,
            bind_to_url: true,
        }
    }

    pub(crate) fn post_for_url(
        &self,
        validated_url: &reqwest::Url,
    ) -> Result<reqwest::RequestBuilder, String> {
        if self.bind_to_url {
            let bound = Self::for_token_url(validated_url.as_str())?;
            Ok(bound.client.post(validated_url.as_str()))
        } else {
            Ok(self.client.post(validated_url.as_str()))
        }
    }

    #[cfg(test)]
    pub(crate) fn inner(&self) -> &reqwest::Client {
        &self.client
    }
}

async fn exchange_openai_oauth_code(
    token_client: &OAuthTokenClient,
    exchange: OAuthCodeExchangeRequest<'_>,
) -> Result<OpenAiOAuthCredential, String> {
    let validated_token_url =
        validate_oauth_endpoint_url(exchange.token_url, "OpenAI OAuth token URL")
            .map_err(|error| format!("OpenAI OAuth token URL refused: {error}"))?;
    let mut form = vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), exchange.code.to_string()),
        (
            "redirect_uri".to_string(),
            exchange.redirect_uri.to_string(),
        ),
        ("client_id".to_string(), exchange.client_id.to_string()),
        (
            "code_verifier".to_string(),
            exchange.code_verifier.to_string(),
        ),
    ];
    if let Some(secret) = exchange.client_secret
        && !secret.trim().is_empty()
    {
        form.push(("client_secret".to_string(), secret.to_string()));
    }

    let request = token_client
        .post_for_url(&validated_token_url)
        .map_err(|error| format!("OpenAI OAuth token URL refused: {error}"))?
        .form(&form);
    let response = oauth_token_http_response(request, OAUTH_TOKEN_HTTP_TIMEOUT)
        .await
        .map_err(|error| format!("OpenAI OAuth token exchange failed: {error}"))?;
    let status = response.status;
    if status.is_redirection() {
        return Err(format!(
            "OpenAI OAuth token exchange refused HTTP redirect ({status})"
        ));
    }
    if !status.is_success() {
        return Err(format!("OpenAI OAuth token exchange returned {status}"));
    }
    let token: OAuthTokenResponse = serde_json::from_slice(&response.body)
        .map_err(|_| "failed to parse OpenAI OAuth token response: invalid document".to_string())?;
    if token.access_token.trim().is_empty() {
        return Err("OpenAI OAuth token response did not include access_token".into());
    }
    let now = current_unix_time();
    let expires_at = resolved_oauth_expires_at(token.expires_at, token.expires_in, None, now);
    let response_scopes = token
        .scope
        .as_deref()
        .map(split_scopes)
        .unwrap_or_else(|| exchange.scopes.to_vec());

    let mut info = extract_chatgpt_account_info(&token.access_token);
    info.remove_secret_matches(&[
        exchange.code,
        exchange.code_verifier,
        exchange.client_secret.unwrap_or_default(),
        &token.access_token,
        token.refresh_token.as_deref().unwrap_or_default(),
    ]);

    Ok(OpenAiOAuthCredential {
        access_token: token.access_token,
        refresh_token: token.refresh_token.unwrap_or_default(),
        token_url: exchange.token_url.to_string(),
        client_id: exchange.client_id.to_string(),
        client_secret: exchange.client_secret.unwrap_or_default().to_string(),
        expires_at,
        refreshed_at: Some(now),
        token_type: token.token_type.unwrap_or_else(|| "Bearer".into()),
        scopes: response_scopes,
        account_label: info.account_label,
        workspace_id: info.workspace_id,
        plan_type: info.plan_type,
        account_email: info.account_email,
        account_is_fedramp: info.account_is_fedramp,
    })
}

async fn refresh_openai_oauth_credential(
    token_client: &OAuthTokenClient,
    credential_ref: &str,
    current: &OpenAiOAuthCredential,
) -> Result<OpenAiOAuthCredential, OpenAiOAuthRefreshError> {
    if current.refresh_token.trim().is_empty() {
        let msg = format!(
            "OpenAI OAuth credential '{credential_ref}' is missing refresh_token; run auth openai login again"
        );
        tracing::error!(
            credential_ref,
            "OpenAI OAuth refresh failed: missing refresh_token"
        );
        return Err(OpenAiOAuthRefreshError::sign_in_required(msg));
    }
    if current.token_url.trim().is_empty() {
        let msg = format!(
            "OpenAI OAuth credential '{credential_ref}' is missing token_url; run auth openai login again"
        );
        tracing::error!(
            credential_ref,
            "OpenAI OAuth refresh failed: missing token_url"
        );
        return Err(OpenAiOAuthRefreshError::sign_in_required(msg));
    }
    let validated_token_url = match validate_oauth_endpoint_url(
        &current.token_url,
        "OpenAI OAuth token URL",
    ) {
        Ok(url) => url,
        Err(error) => {
            let msg = format!(
                "OpenAI OAuth credential '{credential_ref}' has disallowed token_url ({error}); run auth openai login again"
            );
            tracing::error!(
                credential_ref,
                reason = %error,
                "OpenAI OAuth refresh refused: disallowed token_url"
            );
            return Err(OpenAiOAuthRefreshError::invalid_credential(msg));
        }
    };
    if current.client_id.trim().is_empty() {
        let msg = format!(
            "OpenAI OAuth credential '{credential_ref}' is missing client_id; run auth openai login again"
        );
        tracing::error!(
            credential_ref,
            "OpenAI OAuth refresh failed: missing client_id"
        );
        return Err(OpenAiOAuthRefreshError::sign_in_required(msg));
    }

    let mut form = vec![
        ("grant_type".to_string(), "refresh_token".to_string()),
        ("refresh_token".to_string(), current.refresh_token.clone()),
        ("client_id".to_string(), current.client_id.clone()),
    ];
    if !current.client_secret.trim().is_empty() {
        form.push(("client_secret".to_string(), current.client_secret.clone()));
    }

    let request = token_client
        .post_for_url(&validated_token_url)
        .map_err(|error| {
            let msg = format!(
                "OpenAI OAuth credential '{credential_ref}' has disallowed token_url ({error}); run auth openai login again"
            );
            OpenAiOAuthRefreshError::invalid_credential(msg)
        })?
        .form(&form);
    let response = oauth_token_http_response(request, OAUTH_TOKEN_HTTP_TIMEOUT)
        .await
        .map_err(|error| {
        let msg = format!("OpenAI OAuth token refresh failed: {error}");
        if error.status.is_some_and(oauth_http_requires_reauth) {
            tracing::error!(credential_ref, reason = error.message, status = ?error.status, "OpenAI OAuth refresh requires re-authentication");
            OpenAiOAuthRefreshError::reauth(msg)
        } else {
            tracing::warn!(credential_ref, reason = error.message, "OpenAI OAuth refresh request failed");
            OpenAiOAuthRefreshError::transient(msg)
        }
    })?;
    let status = response.status;
    if status.is_redirection() {
        let msg = format!(
            "OpenAI OAuth refresh refused HTTP redirect ({})",
            status.as_u16()
        );
        tracing::error!(credential_ref, %status, "OpenAI OAuth refresh refused HTTP redirect");
        return Err(OpenAiOAuthRefreshError::reauth(msg));
    }
    if !status.is_success() {
        let error_code = serde_json::from_slice::<OAuthErrorResponse>(&response.body)
            .ok()
            .map(|response| safe_oauth_error_code(&response.error))
            .unwrap_or("oauth_error");
        let msg = format!(
            "OpenAI OAuth refresh was rejected ({error_code}, HTTP {})",
            status.as_u16()
        );
        let rejected_grant = matches!(
            error_code,
            "invalid_grant" | "invalid_client" | "unauthorized_client"
        );
        if oauth_http_requires_reauth(status) || rejected_grant {
            tracing::error!(credential_ref, %status, error_code, "OpenAI OAuth refresh requires re-authentication");
            return Err(
                if status == reqwest::StatusCode::UNAUTHORIZED || rejected_grant {
                    OpenAiOAuthRefreshError::sign_in_required(msg)
                } else {
                    OpenAiOAuthRefreshError::reauth(msg)
                },
            );
        }
        tracing::warn!(credential_ref, %status, error_code, "OpenAI OAuth refresh transient HTTP error");
        return Err(OpenAiOAuthRefreshError::transient(msg));
    }
    let token: OAuthTokenResponse = serde_json::from_slice(&response.body).map_err(|_| {
        tracing::warn!(credential_ref, "OpenAI OAuth refresh response was invalid");
        OpenAiOAuthRefreshError::transient(
            "failed to parse OpenAI OAuth refresh response: invalid document",
        )
    })?;
    if token.access_token.trim().is_empty() {
        let msg = "OpenAI OAuth refresh response did not include access_token";
        tracing::warn!(
            credential_ref,
            "OpenAI OAuth refresh response missing access_token"
        );
        return Err(OpenAiOAuthRefreshError::transient(msg));
    }

    let now = current_unix_time();
    let expires_at =
        resolved_oauth_expires_at(token.expires_at, token.expires_in, current.expires_at, now);
    let scopes = token
        .scope
        .as_deref()
        .map(split_scopes)
        .unwrap_or_else(|| current.scopes.clone());

    let mut info = extract_chatgpt_account_info(&token.access_token);
    info.account_label = prefer_new_or_current(info.account_label, &current.account_label);
    info.workspace_id = prefer_new_or_current(info.workspace_id, &current.workspace_id);
    info.plan_type = prefer_new_or_current(info.plan_type, &current.plan_type);
    info.account_email = prefer_new_or_current(info.account_email, &current.account_email);
    info.remove_secret_matches(&[
        &current.access_token,
        &current.refresh_token,
        &current.client_secret,
        &token.access_token,
        token.refresh_token.as_deref().unwrap_or_default(),
    ]);

    let credential = OpenAiOAuthCredential {
        access_token: token.access_token,
        refresh_token: token
            .refresh_token
            .unwrap_or_else(|| current.refresh_token.clone()),
        token_url: current.token_url.clone(),
        client_id: current.client_id.clone(),
        client_secret: current.client_secret.clone(),
        expires_at,
        refreshed_at: Some(now),
        token_type: token
            .token_type
            .unwrap_or_else(|| current.token_type.clone()),
        scopes,
        account_label: info.account_label,
        workspace_id: info.workspace_id,
        plan_type: info.plan_type,
        account_email: info.account_email,
        account_is_fedramp: info.account_is_fedramp || current.account_is_fedramp,
    };

    tracing::info!(
        credential_ref = credential_ref,
        expires_at = credential.expires_at,
        "OpenAI OAuth credential refreshed successfully",
    );

    Ok(credential)
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Default, Deserialize)]
struct OAuthErrorResponse {
    #[serde(default)]
    error: String,
}

#[derive(Default, Deserialize)]
struct ChatGPTJwtPayload {
    email: Option<String>,
    #[serde(rename = "https://api.openai.com/profile")]
    profile: Option<ChatGptProfile>,
    #[serde(rename = "https://api.openai.com/auth")]
    auth: Option<ChatGptAuthClaims>,
}

#[derive(Default, Deserialize)]
struct ChatGptProfile {
    email: Option<String>,
}

#[derive(Default, Deserialize)]
struct ChatGptAuthClaims {
    #[serde(default)]
    chatgpt_account_id: String,
    #[serde(default)]
    chatgpt_plan_type: String,
    #[serde(default)]
    chatgpt_user_id: String,
    #[serde(default)]
    chatgpt_account_is_fedramp: bool,
}

#[derive(Default)]
pub struct ChatGptAccountInfo {
    pub workspace_id: String,
    pub account_label: String,
    pub plan_type: String,
    pub account_email: String,
    pub account_is_fedramp: bool,
}

impl ChatGptAccountInfo {
    fn remove_secret_matches(&mut self, secrets: &[&str]) {
        for value in [
            &mut self.workspace_id,
            &mut self.account_label,
            &mut self.plan_type,
            &mut self.account_email,
        ] {
            if secrets
                .iter()
                .any(|secret| !secret.is_empty() && value.contains(*secret))
            {
                value.clear();
            }
        }
    }
}

impl std::fmt::Debug for ChatGptAccountInfo {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ChatGptAccountInfo([REDACTED])")
    }
}

pub fn extract_chatgpt_account_info(token: &str) -> ChatGptAccountInfo {
    let payload: ChatGPTJwtPayload = match parse_jwt_payload(token) {
        Ok(p) => p,
        Err(_) => {
            tracing::debug!("failed to parse ChatGPT OAuth access_token JWT payload");
            return ChatGptAccountInfo::default();
        }
    };

    let email = payload
        .email
        .or_else(|| payload.profile.as_ref().and_then(|p| p.email.clone()))
        .and_then(|email| trimmed_non_empty(&email));
    let auth = payload.auth.as_ref();
    let account_id = auth
        .and_then(|claims| trimmed_non_empty(&claims.chatgpt_account_id))
        .unwrap_or_default();
    let plan_type = auth
        .and_then(|claims| trimmed_non_empty(&claims.chatgpt_plan_type))
        .unwrap_or_default();
    let user_id = auth
        .and_then(|claims| trimmed_non_empty(&claims.chatgpt_user_id))
        .unwrap_or_default();

    ChatGptAccountInfo {
        account_label: email.clone().unwrap_or(user_id),
        workspace_id: account_id,
        plan_type,
        account_email: email.unwrap_or_default(),
        account_is_fedramp: auth
            .map(|claims| claims.chatgpt_account_is_fedramp)
            .unwrap_or(false),
    }
}

fn parse_jwt_payload<T: serde::de::DeserializeOwned>(jwt: &str) -> Result<T, String> {
    let segments: Vec<&str> = jwt.split('.').collect();
    if segments.len() < 3 {
        return Err("JWT must have at least 3 dot-separated segments".into());
    }
    let payload_b64 = segments[1];
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload_b64))
        .map_err(|e| format!("JWT payload base64 decode failed: {e}"))?;
    serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("JWT payload JSON parse failed: {e}"))
}

struct CallbackRequest {
    code: Option<String>,
    state: String,
    error: Option<String>,
}

impl std::fmt::Debug for CallbackRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CallbackRequest([REDACTED])")
    }
}

enum ParsedCallback {
    Callback(CallbackRequest),
    BenignNoise,
}

impl std::fmt::Debug for ParsedCallback {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Callback(cb) => std::fmt::Debug::fmt(cb, formatter),
            Self::BenignNoise => formatter.write_str("BenignNoise"),
        }
    }
}

fn parse_callback_request(request: &str) -> Result<ParsedCallback, String> {
    let first_line = request
        .lines()
        .next()
        .ok_or_else(|| "OpenAI OAuth callback request was empty".to_string())?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    if method != "GET" {
        return Err("OpenAI OAuth callback must use GET".into());
    }
    // Reject authority-confusion targets such as `@evil/auth/callback` or `//evil/auth/callback`.
    if !target.starts_with('/') || target.starts_with("//") {
        return Err("OpenAI OAuth callback target must be an origin-form path".into());
    }
    let url = reqwest::Url::parse(&format!("http://127.0.0.1{target}"))
        .map_err(|_| "failed to parse OpenAI OAuth callback URL".to_string())?;
    if url.host_str() != Some("127.0.0.1") || !url.username().is_empty() || url.password().is_some()
    {
        return Err("OpenAI OAuth callback authority mismatch".into());
    }
    if !matches!(url.path(), DEFAULT_CALLBACK_PATH | CHATGPT_CALLBACK_PATH) {
        return Ok(ParsedCallback::BenignNoise);
    }
    let mut code = None;
    let mut state = None;
    let mut error = None;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "code" => code = Some(value.into_owned()),
            "state" => state = Some(value.into_owned()),
            "error" => error = Some(value.into_owned()),
            _ => {}
        }
    }
    Ok(ParsedCallback::Callback(CallbackRequest {
        code,
        state: state.ok_or_else(|| "OpenAI OAuth callback did not include state".to_string())?,
        error,
    }))
}

async fn write_callback_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    body: &str,
) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "OK",
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(response.as_bytes())
        .await
        .map_err(|_| "failed to write OpenAI OAuth callback response".to_string())
}

fn split_scopes(scope: &str) -> Vec<String> {
    scope
        .split_whitespace()
        .filter(|part| !part.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn random_oauth_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn random_pkce_verifier() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64_url_no_pad(&digest)
}

fn base64_url_no_pad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0b0000_0011) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(((b1 & 0b0000_1111) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(b2 & 0b0011_1111) as usize] as char);
        }
    }
    out
}

fn current_unix_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{
        Form, Json, Router,
        extract::{Query, State},
        http::StatusCode,
        response::{IntoResponse, Redirect},
        routing::{get, post},
    };
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;

    fn fake_jwt(payload: serde_json::Value) -> String {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload_encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_string(&payload).unwrap().as_bytes());
        format!("{header}.{payload_encoded}.fakesignature")
    }

    fn fake_padded_jwt(payload: serde_json::Value) -> String {
        let header =
            base64::engine::general_purpose::URL_SAFE.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload_encoded = base64::engine::general_purpose::URL_SAFE
            .encode(serde_json::to_string(&payload).unwrap().as_bytes());
        format!("{header}.{payload_encoded}.fakesignature")
    }

    #[tokio::test]
    async fn uncertain_or_completed_oauth_delete_invalidates_cached_generation() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("credential.json");
        let slot = refresh_slot(&path);
        let previous_generation = slot.state.lock().await.generation.clone();
        let observed = OAuthCredentialGeneration {
            slot: slot.clone(),
            generation: previous_generation,
        };
        assert!(!observed.is_superseded());

        let mut state = slot.state.lock().await;
        assert!(!invalidate_oauth_state_after_delete_error(
            &mut state,
            mw_core::sensitive_file::ProtectedRemoveState::NotRemoved,
        ));
        drop(state);
        assert!(!observed.is_superseded());

        let mut state = slot.state.lock().await;
        assert!(invalidate_oauth_state_after_delete_error(
            &mut state,
            mw_core::sensitive_file::ProtectedRemoveState::Removed,
        ));
        let current_generation = state.generation.clone();
        drop(state);
        assert!(observed.is_superseded());

        let observed_after_removed = OAuthCredentialGeneration {
            slot: slot.clone(),
            generation: current_generation,
        };
        assert!(!observed_after_removed.is_superseded());

        let mut state = slot.state.lock().await;
        assert!(invalidate_oauth_state_after_delete_error(
            &mut state,
            mw_core::sensitive_file::ProtectedRemoveState::Unknown,
        ));
        drop(state);

        assert!(observed_after_removed.is_superseded());
    }

    #[test]
    fn extract_chatgpt_account_info_from_valid_jwt() {
        let jwt = fake_jwt(json!({
            "email": " user@example.com ",
            "https://api.openai.com/auth": {
                "chatgpt_account_id": " org_123 ",
                "chatgpt_plan_type": " pro ",
                "chatgpt_user_id": "user_456",
                "chatgpt_account_is_fedramp": true
            }
        }));
        let info = extract_chatgpt_account_info(&jwt);
        assert_eq!(info.workspace_id, "org_123");
        assert_eq!(info.account_label, "user@example.com");
        assert_eq!(info.plan_type, "pro");
        assert_eq!(info.account_email, "user@example.com");
        assert!(info.account_is_fedramp);
    }

    #[test]
    fn extract_chatgpt_account_info_accepts_padded_jwt_payload() {
        let jwt = fake_padded_jwt(json!({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "org_padded",
                "chatgpt_plan_type": "team"
            }
        }));

        let info = extract_chatgpt_account_info(&jwt);

        assert_eq!(info.workspace_id, "org_padded");
        assert_eq!(info.plan_type, "team");
    }

    #[test]
    fn extract_chatgpt_account_info_with_email_via_profile() {
        let jwt = fake_jwt(json!({
            "https://api.openai.com/profile": {
                "email": "profile@example.com"
            },
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct_789"
            }
        }));
        let info = extract_chatgpt_account_info(&jwt);
        assert_eq!(info.account_email, "profile@example.com");
        assert_eq!(info.account_label, "profile@example.com");
    }

    #[test]
    fn extract_chatgpt_account_info_without_auth_returns_defaults() {
        let jwt = fake_jwt(json!({
            "email": "user@example.com"
        }));
        let info = extract_chatgpt_account_info(&jwt);
        assert_eq!(info.workspace_id, "");
        assert_eq!(info.plan_type, "");
        assert!(!info.account_is_fedramp);
        assert_eq!(info.account_email, "user@example.com");
    }

    #[test]
    fn extract_chatgpt_account_info_without_email_falls_back_to_user_id() {
        let jwt = fake_jwt(json!({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "org_123",
                "chatgpt_user_id": "user_456"
            }
        }));
        let info = extract_chatgpt_account_info(&jwt);
        assert_eq!(info.account_label, "user_456");
    }

    #[test]
    fn extract_chatgpt_account_info_non_jwt_returns_defaults() {
        let info = extract_chatgpt_account_info("not-a-jwt");
        assert_eq!(info.workspace_id, "");
        assert_eq!(info.plan_type, "");
        assert!(!info.account_is_fedramp);
    }

    #[test]
    fn extract_chatgpt_account_info_one_segment_returns_defaults() {
        let info = extract_chatgpt_account_info("only-one");
        assert_eq!(info.workspace_id, "");
    }

    #[test]
    fn extract_chatgpt_account_info_invalid_base64_returns_defaults() {
        let jwt = "header.!!!not-valid-base64!!!.signature";
        let info = extract_chatgpt_account_info(jwt);
        assert_eq!(info.workspace_id, "");
    }

    #[test]
    fn credential_backward_compat_without_new_fields() {
        let old_json = json!({
            "access_token": "tok",
            "refresh_token": "ref",
            "token_url": "http://example.com/token",
            "client_id": "cid",
            "client_secret": "",
            "expires_at": 4102444800_i64,
            "token_type": "Bearer",
            "scopes": ["openid"],
            "account_label": "old-label",
            "workspace_id": "old-ws"
        });
        let credential: OpenAiOAuthCredential =
            serde_json::from_value(old_json).expect("old format should deserialize");
        assert_eq!(credential.plan_type, "");
        assert_eq!(credential.account_email, "");
        assert!(!credential.account_is_fedramp);
        assert_eq!(credential.account_label, "old-label");
        assert_eq!(credential.workspace_id, "old-ws");
    }

    #[test]
    fn credential_serialization_omits_false_fedramp_and_debug_redacts_email() {
        let credential = OpenAiOAuthCredential {
            access_token: "access-token".into(),
            refresh_token: "refresh-token".into(),
            token_url: "http://example.com/TOKEN_URL_CANARY".into(),
            client_id: "client-id".into(),
            client_secret: "client-secret".into(),
            expires_at: Some(4_102_444_800),
            refreshed_at: None,
            token_type: "Bearer".into(),
            scopes: vec!["openid".into()],
            account_label: "Jane Doe".into(),
            workspace_id: "org_123".into(),
            plan_type: "pro".into(),
            account_email: "jane@example.com".into(),
            account_is_fedramp: false,
        };

        let json = serde_json::to_value(&credential).unwrap();
        assert!(json.get("account_is_fedramp").is_none());

        let debug = format!("{credential:?}");
        assert!(debug.contains("account_email: \"<redacted>\""));
        assert!(!debug.contains("jane@example.com"));
        for secret in [
            "access-token",
            "refresh-token",
            "client-secret",
            "TOKEN_URL_CANARY",
        ] {
            assert!(!debug.contains(secret));
        }
    }

    #[tokio::test]
    async fn oauth_login_debug_never_contains_secret_nonce_or_pkce_material() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config = OpenAiOAuthLoginConfig {
            credential_ref: "synthetic-debug".into(),
            client_id: "synthetic-client".into(),
            client_secret: Some("CLIENT_SECRET_CANARY".into()),
            authorize_url: "http://127.0.0.1/URL_SECRET_CANARY".into(),
            token_url: "http://127.0.0.1/TOKEN_URL_CANARY".into(),
            scopes: vec!["openid".into()],
            callback_port: Some(0),
            timeout_secs: 1,
            store_dir: Some(dir.path().to_owned()),
            use_chatgpt_defaults: false,
            force_overwrite: false,
        };
        let configuration_debug = format!("{config:?}");
        let session = prepare_openai_oauth_login(config).await.unwrap();
        let session_debug = format!("{session:?}");
        for secret in [
            "CLIENT_SECRET_CANARY",
            "URL_SECRET_CANARY",
            "TOKEN_URL_CANARY",
            &session.state,
            &session.code_verifier,
        ] {
            assert!(!configuration_debug.contains(secret));
            assert!(!session_debug.contains(secret));
        }
        let exchange = OAuthCodeExchangeRequest {
            token_url: &session.token_url,
            client_id: &session.client_id,
            client_secret: session.client_secret.as_deref(),
            redirect_uri: &session.redirect_uri,
            code_verifier: &session.code_verifier,
            code: "AUTHORIZATION_CODE_CANARY",
            scopes: &session.scopes,
        };
        let debug = format!("{exchange:?}");
        for secret in [
            "AUTHORIZATION_CODE_CANARY",
            "CLIENT_SECRET_CANARY",
            &session.code_verifier,
        ] {
            assert!(!debug.contains(secret));
        }
    }

    async fn spawn_provider(app: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn oauth_test_credential(access_token: &str) -> OpenAiOAuthCredential {
        OpenAiOAuthCredential {
            access_token: access_token.into(),
            refresh_token: "refresh-token".into(),
            token_url: "http://127.0.0.1/token".into(),
            client_id: "client-id".into(),
            client_secret: String::new(),
            expires_at: Some(4_102_444_800),
            refreshed_at: None,
            token_type: "Bearer".into(),
            scopes: vec!["codex".into()],
            account_label: "Test Account".into(),
            workspace_id: "workspace".into(),
            plan_type: "pro".into(),
            account_email: "test@example.com".into(),
            account_is_fedramp: false,
        }
    }

    #[test]
    fn credential_ref_rejects_path_traversal() {
        for value in [
            "",
            ".",
            "..",
            "../openai",
            "openai/key",
            "openai\\key",
            "bad ref",
        ] {
            assert!(
                validate_credential_ref(value).is_err(),
                "{value:?} should be rejected"
            );
        }
    }

    #[test]
    fn credential_ref_accepts_safe_names() {
        for value in ["default", "chatgpt-work", "openai_1", "account.v1"] {
            validate_credential_ref(value).unwrap();
        }
    }

    #[tokio::test]
    async fn credential_ref_listing_reads_saved_json_files() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let openai_dir = dir.path().join("openai");
        mw_core::sensitive_file::create_private_directory(&openai_dir).unwrap();
        tokio::fs::write(openai_dir.join("chatgpt.json"), "{}")
            .await
            .unwrap();
        tokio::fs::write(openai_dir.join("work.json"), "{}")
            .await
            .unwrap();
        tokio::fs::write(openai_dir.join("notes.txt"), "")
            .await
            .unwrap();

        let refs = list_openai_oauth_credential_refs_in_dir(dir.path())
            .await
            .unwrap();

        assert_eq!(refs, ["chatgpt", "work"]);
    }

    #[tokio::test]
    async fn credential_delete_is_idempotent_and_removes_local_file() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("credential.json");
        mw_core::sensitive_file::write_sensitive_file_async(&path, b"{}")
            .await
            .unwrap();

        assert!(delete_openai_oauth_credential_at_path(&path).await.unwrap());
        assert!(!path.exists());
        assert!(!delete_openai_oauth_credential_at_path(&path).await.unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn credential_delete_rejects_unsafe_file_and_symlink_without_removing_targets() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let permissive = dir.path().join("permissive.json");
        tokio::fs::write(&permissive, b"credential").await.unwrap();
        tokio::fs::set_permissions(&permissive, std::fs::Permissions::from_mode(0o644))
            .await
            .unwrap();

        assert!(
            delete_openai_oauth_credential_at_path(&permissive)
                .await
                .is_err()
        );
        assert_eq!(tokio::fs::read(&permissive).await.unwrap(), b"credential");

        let target = dir.path().join("target.json");
        mw_core::sensitive_file::write_sensitive_file_async(&target, b"target")
            .await
            .unwrap();
        let alias = dir.path().join("alias.json");
        symlink(&target, &alias).unwrap();

        assert!(
            delete_openai_oauth_credential_at_path(&alias)
                .await
                .is_err()
        );
        assert!(alias.is_symlink());
        assert_eq!(tokio::fs::read(&target).await.unwrap(), b"target");
    }

    #[tokio::test]
    async fn credential_roundtrip_uses_json_without_exposing_permissions_error() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("credential.json");
        let credential = oauth_test_credential("access-token");

        save_openai_oauth_credential_to_path(&path, &credential)
            .await
            .unwrap();
        let loaded = load_openai_oauth_credential_from_path(&path).await.unwrap();

        assert_eq!(loaded, credential);
        let entries = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(entries, [std::ffi::OsString::from("credential.json")]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn credential_replace_changes_permissive_file_to_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("credential.json");
        tokio::fs::write(&path, b"old credential").await.unwrap();
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664))
            .await
            .unwrap();

        let credential = oauth_test_credential("replacement-access-token");
        save_openai_oauth_credential_to_path(&path, &credential)
            .await
            .unwrap();

        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            load_openai_oauth_credential_from_path(&path).await.unwrap(),
            credential
        );
        let entries = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(entries, [std::ffi::OsString::from("credential.json")]);
    }

    #[tokio::test]
    async fn credential_empty_access_token_does_not_touch_disk() {
        let dir = std::env::temp_dir().join(format!(
            "modelwarden-oauth-empty-test-{}",
            uuid::Uuid::new_v4()
        ));
        let path = dir.join("credential.json");
        let credential = oauth_test_credential("  ");

        let error = save_openai_oauth_credential_to_path(&path, &credential)
            .await
            .unwrap_err();

        assert_eq!(error, "OpenAI OAuth access_token must not be empty");
        assert!(!dir.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn credential_reads_fail_closed_without_disclosing_document_or_source() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("SOURCE_CANARY.json");
        let credential = oauth_test_credential("ACCESS_CANARY");
        save_openai_oauth_credential_to_path(&path, &credential)
            .await
            .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let error = load_openai_oauth_credential_from_path(&path)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            "failed to read OpenAI OAuth credential: unavailable or unsafe source"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            load_openai_oauth_credential_from_path(&path).await.unwrap(),
            credential
        );
        let linked = dir.path().join("linked.json");
        symlink(&path, &linked).unwrap();
        assert!(
            load_openai_oauth_credential_from_path(&linked)
                .await
                .is_err()
        );
        assert!(
            load_openai_oauth_credential_from_path(dir.path())
                .await
                .is_err()
        );
        assert!(
            load_openai_oauth_credential_from_path(&dir.path().join("missing"))
                .await
                .is_err()
        );
        let malformed = br#"{"access_token":{"MALFORMED_CANARY":true}}"#;
        mw_core::sensitive_file::write_sensitive_file_async(&path, malformed)
            .await
            .unwrap();
        assert_eq!(
            load_openai_oauth_credential_from_path(&path)
                .await
                .unwrap_err(),
            "failed to parse OpenAI OAuth credential: invalid credential document"
        );
        mw_core::sensitive_file::write_sensitive_file_async(&path, br#"{"access_token":" "}"#)
            .await
            .unwrap();
        assert_eq!(
            load_openai_oauth_credential_from_path(&path)
                .await
                .unwrap_err(),
            "OpenAI OAuth access_token must not be empty"
        );
    }

    #[tokio::test]
    async fn credential_document_cap_preserves_prior_bytes_and_prevents_new_files() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("private.json");
        let prior = oauth_test_credential("original-access");
        save_openai_oauth_credential_to_path(&path, &prior)
            .await
            .unwrap();
        let original = std::fs::read(&path).unwrap();
        let oversized = oauth_test_credential(&"x".repeat(MAX_OAUTH_CREDENTIAL_BYTES));
        let rejected = save_openai_oauth_credential_to_path(&path, &oversized)
            .await
            .unwrap_err();
        assert_eq!(rejected, "OpenAI OAuth credential exceeds the size limit");
        assert_eq!(std::fs::read(&path).unwrap(), original);
        let absent = dir.path().join("not-created").join("private.json");
        assert!(
            save_openai_oauth_credential_to_path(&absent, &oversized)
                .await
                .is_err()
        );
        assert!(!absent.parent().unwrap().exists());
        mw_core::sensitive_file::write_sensitive_file_async(
            &path,
            &vec![b' '; MAX_OAUTH_CREDENTIAL_BYTES + 1],
        )
        .await
        .unwrap();
        assert_eq!(
            load_openai_oauth_credential_from_path(&path)
                .await
                .unwrap_err(),
            "failed to read OpenAI OAuth credential: unavailable or unsafe source"
        );
    }

    #[tokio::test]
    async fn unsafe_oauth_source_does_not_contact_token_receiver() {
        use std::sync::Arc;
        let received = Arc::new(AtomicUsize::new(0));
        let observed = received.clone();
        let endpoint = spawn_provider(Router::new().route(
            "/token",
            post(move || {
                let observed = observed.clone();
                async move {
                    observed.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"access_token":"new"}))
                }
            }),
        ))
        .await;
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("credential.json");
        let mut credential = oauth_test_credential("old-access");
        credential.token_url = format!("{endpoint}/token");
        credential.expires_at = Some(0);
        save_openai_oauth_credential_to_path(&path, &credential)
            .await
            .unwrap();
        let original = std::fs::read(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        #[cfg(not(unix))]
        mw_core::sensitive_file::write_sensitive_file_async(&path, b"invalid")
            .await
            .unwrap();
        let result = refresh_openai_oauth_credential_at_path_detailed(
            &reqwest::Client::new(),
            &path,
            "synthetic",
            true,
            60,
        )
        .await
        .unwrap_err();
        assert_eq!(result.kind, OpenAiOAuthRefreshErrorKind::InvalidCredential);
        assert_eq!(received.load(Ordering::SeqCst), 0);
        #[cfg(unix)]
        assert_eq!(std::fs::read(&path).unwrap(), original);
        #[cfg(not(unix))]
        let _ = original;
    }

    #[tokio::test]
    async fn credential_rename_failure_cleans_temporary_file() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("credential.json");
        mw_core::sensitive_file::create_private_directory(&path).unwrap();
        let blocker = path.join("blocker");
        tokio::fs::write(&blocker, b"preserve").await.unwrap();

        let error =
            save_openai_oauth_credential_to_path(&path, &oauth_test_credential("access-token"))
                .await
                .unwrap_err();

        assert!(error.contains("failed to atomically replace OpenAI OAuth credential"));
        assert_eq!(tokio::fs::read(&blocker).await.unwrap(), b"preserve");
        let entries = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(entries, [std::ffi::OsString::from("credential.json")]);
    }

    #[test]
    fn pkce_challenge_matches_rfc7636_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        let challenge = pkce_s256_challenge(verifier);

        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn callback_request_parses_code_and_state() {
        let request = "GET /oauth/openai/callback?code=abc123&state=state123 HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n";

        let ParsedCallback::Callback(parsed) = parse_callback_request(request).unwrap() else {
            panic!("expected callback");
        };

        assert_eq!(parsed.code.as_deref(), Some("abc123"));
        assert_eq!(parsed.state, "state123");
        assert!(parsed.error.is_none());
    }

    #[test]
    fn callback_request_parses_chatgpt_default_path() {
        let request =
            "GET /auth/callback?code=abc123&state=state123 HTTP/1.1\r\nhost: localhost\r\n\r\n";

        let ParsedCallback::Callback(parsed) = parse_callback_request(request).unwrap() else {
            panic!("expected callback");
        };

        assert_eq!(parsed.code.as_deref(), Some("abc123"));
        assert_eq!(parsed.state, "state123");
        assert!(parsed.error.is_none());
    }

    #[test]
    fn callback_request_ignores_benign_non_callback_get_and_rejects_authority_confusion() {
        for noise in [
            "GET /favicon.ico HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n",
            "GET /wrong/path?code=abc123&state=state123 HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n",
        ] {
            assert!(
                matches!(
                    parse_callback_request(noise),
                    Ok(ParsedCallback::BenignNoise)
                ),
                "expected benign noise for {noise:?}"
            );
        }
        for bad in [
            "GET @evil/auth/callback?code=abc123&state=state123 HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n",
            "GET //evil/auth/callback?code=abc123&state=state123 HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n",
            "GET http://evil.example.test/auth/callback?code=abc123&state=state123 HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n",
        ] {
            assert!(
                parse_callback_request(bad).is_err(),
                "must reject authority-confusion target: {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn openai_oauth_login_flow_exchanges_code_and_saves_credential() {
        async fn authorize(Query(params): Query<HashMap<String, String>>) -> impl IntoResponse {
            assert_eq!(
                params.get("response_type").map(String::as_str),
                Some("code")
            );
            assert_eq!(
                params.get("code_challenge_method").map(String::as_str),
                Some("S256")
            );
            assert_eq!(
                params.get("client_id").map(String::as_str),
                Some("client-id")
            );
            assert_eq!(
                params.get("scope").map(String::as_str),
                Some("openid profile")
            );
            assert!(params.get("code_challenge").is_some_and(|v| !v.is_empty()));
            let redirect_uri = params.get("redirect_uri").unwrap();
            let state = params.get("state").unwrap();
            let location = format!("{redirect_uri}?code=fake-code&state={state}");
            Redirect::temporary(&location)
        }

        async fn token(Form(form): Form<HashMap<String, String>>) -> impl IntoResponse {
            assert_eq!(
                form.get("grant_type").map(String::as_str),
                Some("authorization_code")
            );
            assert_eq!(form.get("code").map(String::as_str), Some("fake-code"));
            assert_eq!(form.get("client_id").map(String::as_str), Some("client-id"));
            assert!(!form.contains_key("client_secret"));
            assert!(form.get("redirect_uri").is_some_and(|v| {
                v.starts_with("http://127.0.0.1:") && v.ends_with("/oauth/openai/callback")
            }));
            assert!(form.get("code_verifier").is_some_and(|v| v.len() >= 43));
            let jwt_token = fake_jwt(json!({
                "email": "user@example.com",
                "https://api.openai.com/auth": {
                    "chatgpt_account_id": "org_123",
                    "chatgpt_plan_type": "pro",
                    "chatgpt_account_is_fedramp": true
                }
            }));
            Json(json!({
                "access_token": jwt_token,
                "refresh_token": "fake-refresh-token",
                "expires_in": 3600,
                "token_type": "Bearer",
                "scope": "openid profile"
            }))
        }

        let oauth_server = spawn_provider(
            Router::new()
                .route("/authorize", get(authorize))
                .route("/token", post(token)),
        )
        .await;
        let store = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let store_dir = store.path().to_owned();
        mw_core::sensitive_file::create_private_directory(&store_dir.join("openai")).unwrap();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()
            .unwrap();
        let session = prepare_openai_oauth_login(OpenAiOAuthLoginConfig {
            credential_ref: " chatgpt-work ".into(),
            client_id: " client-id ".into(),
            client_secret: Some("  ".into()),
            authorize_url: format!(" {oauth_server}/authorize "),
            token_url: format!(" {oauth_server}/token "),
            scopes: vec![" openid ".into(), "".into(), "profile ".into()],
            callback_port: None,
            timeout_secs: 1,
            store_dir: Some(store_dir.clone()),
            use_chatgpt_defaults: false,
            force_overwrite: false,
        })
        .await
        .unwrap();
        let authorization_url = session.authorization_url().to_string();
        assert!(authorization_url.contains("code_challenge_method=S256"));
        assert!(session.redirect_uri().starts_with("http://127.0.0.1:"));

        let login = tokio::spawn(session.complete(client.clone()));
        let response = client.get(authorization_url).send().await.unwrap();
        assert!(response.status().is_success());
        let result = login.await.unwrap().unwrap();

        assert!(!result.credential.access_token.is_empty());
        assert_eq!(result.credential.refresh_token, "fake-refresh-token");
        assert_eq!(result.credential.token_url, format!("{oauth_server}/token"));
        assert_eq!(result.credential.client_id, "client-id");
        assert_eq!(result.credential.scopes, ["openid", "profile"]);
        assert_eq!(result.credential.workspace_id, "org_123");
        assert_eq!(result.credential.plan_type, "pro");
        assert_eq!(result.credential.account_email, "user@example.com");
        assert!(result.credential.account_is_fedramp);
        assert_eq!(
            result.credential_path,
            store_dir.join("openai").join("chatgpt-work.json")
        );
        let loaded = load_openai_oauth_credential_from_path(&result.credential_path)
            .await
            .unwrap();
        assert!(!loaded.access_token.is_empty());
        assert_eq!(loaded.workspace_id, "org_123");
        assert_eq!(loaded.plan_type, "pro");
        let _ = tokio::fs::remove_dir_all(&store_dir).await;
    }

    #[tokio::test]
    async fn openai_oauth_chatgpt_defaults_use_compatible_authorize_request() {
        let store = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let session = prepare_openai_oauth_login(OpenAiOAuthLoginConfig {
            credential_ref: "chatgpt-work".into(),
            client_id: CHATGPT_CLIENT_ID.into(),
            client_secret: None,
            authorize_url: CHATGPT_AUTHORIZE_URL.into(),
            token_url: CHATGPT_TOKEN_URL.into(),
            scopes: CHATGPT_SCOPES
                .split_whitespace()
                .map(str::to_string)
                .collect(),
            callback_port: Some(0),
            timeout_secs: 60,
            store_dir: Some(store.path().to_owned()),
            use_chatgpt_defaults: true,
            force_overwrite: false,
        })
        .await
        .unwrap();

        let authorization_url = reqwest::Url::parse(session.authorization_url()).unwrap();
        let params = authorization_url
            .query_pairs()
            .into_owned()
            .collect::<HashMap<_, _>>();
        let redirect_uri = params.get("redirect_uri").unwrap();

        assert_eq!(authorization_url.scheme(), "https");
        assert_eq!(authorization_url.host_str(), Some("auth.openai.com"));
        assert_eq!(authorization_url.path(), "/oauth/authorize");
        assert_eq!(
            params.get("response_type").map(String::as_str),
            Some("code")
        );
        assert_eq!(
            params.get("client_id").map(String::as_str),
            Some(CHATGPT_CLIENT_ID)
        );
        assert_eq!(
            params.get("scope").map(String::as_str),
            Some(CHATGPT_SCOPES)
        );
        assert_eq!(
            params.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        assert_eq!(
            params.get("id_token_add_organizations").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            params.get("codex_cli_simplified_flow").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            params.get("originator").map(String::as_str),
            Some("opencode")
        );
        assert!(redirect_uri.starts_with("http://localhost:"));
        assert!(redirect_uri.ends_with("/auth/callback"));
        assert_eq!(session.redirect_uri(), redirect_uri);
        assert!(
            !session
                .authorization_url()
                .contains("originator=modelwarden")
        );
        assert!(
            !session
                .authorization_url()
                .contains("/oauth/openai/callback")
        );
    }

    #[tokio::test]
    async fn refresh_oauth_credential_updates_access_token_and_preserves_refresh_token() {
        async fn token(Form(form): Form<HashMap<String, String>>) -> impl IntoResponse {
            assert_eq!(
                form.get("grant_type").map(String::as_str),
                Some("refresh_token")
            );
            assert_eq!(
                form.get("refresh_token").map(String::as_str),
                Some("old-refresh-token")
            );
            assert_eq!(form.get("client_id").map(String::as_str), Some("client-id"));
            let jwt_token = fake_jwt(json!({
                "email": "refreshed@example.com",
                "https://api.openai.com/auth": {
                    "chatgpt_account_id": "new_workspace",
                    "chatgpt_plan_type": "plus"
                }
            }));
            Json(json!({
                "access_token": jwt_token,
                "expires_in": 3600,
                "token_type": "Bearer"
            }))
        }

        let oauth_server = spawn_provider(Router::new().route("/token", post(token))).await;
        let store = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let store_dir = store.path().to_owned();
        mw_core::sensitive_file::create_private_directory(&store_dir.join("openai")).unwrap();
        let path = openai_oauth_credential_path_in_dir(&store_dir, "chatgpt-work").unwrap();
        let credential = OpenAiOAuthCredential {
            access_token: "old-access-token".into(),
            refresh_token: "old-refresh-token".into(),
            token_url: format!("{oauth_server}/token"),
            client_id: "client-id".into(),
            client_secret: String::new(),
            expires_at: Some(current_unix_time() - 10),
            refreshed_at: None,
            token_type: "Bearer".into(),
            scopes: vec!["openid".into()],
            account_label: "test".into(),
            workspace_id: "workspace".into(),
            plan_type: String::new(),
            account_email: String::new(),
            account_is_fedramp: false,
        };
        save_openai_oauth_credential_to_path(&path, &credential)
            .await
            .unwrap();

        let refreshed = refresh_openai_oauth_credential_at_path(
            &reqwest::Client::new(),
            &path,
            "chatgpt-work",
            false,
            60,
        )
        .await
        .unwrap();

        assert!(!refreshed.access_token.is_empty());
        assert_eq!(refreshed.refresh_token, "old-refresh-token");
        assert_eq!(refreshed.scopes, ["openid"]);
        assert_eq!(refreshed.workspace_id, "new_workspace");
        assert_eq!(refreshed.plan_type, "plus");
        let loaded = load_openai_oauth_credential_from_path(&path).await.unwrap();
        assert!(!loaded.access_token.is_empty());
        assert_eq!(loaded.workspace_id, "new_workspace");
        assert_eq!(loaded.plan_type, "plus");
        let _ = tokio::fs::remove_dir_all(&store_dir).await;
    }

    #[tokio::test]
    async fn concurrent_refreshes_share_one_token_request() {
        async fn token(
            State(request_count): State<Arc<AtomicUsize>>,
            Form(form): Form<HashMap<String, String>>,
        ) -> impl IntoResponse {
            request_count.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                form.get("refresh_token").map(String::as_str),
                Some("refresh-token")
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
            Json(json!({
                "access_token": "new-access-token",
                "expires_in": 3600,
                "token_type": "Bearer"
            }))
        }

        let request_count = Arc::new(AtomicUsize::new(0));
        let oauth_server = spawn_provider(
            Router::new()
                .route("/token", post(token))
                .with_state(request_count.clone()),
        )
        .await;
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("credential.json");
        save_openai_oauth_credential_to_path(
            &path,
            &OpenAiOAuthCredential {
                access_token: "old-access-token".into(),
                refresh_token: "refresh-token".into(),
                token_url: format!("{oauth_server}/token"),
                client_id: "client-id".into(),
                client_secret: String::new(),
                expires_at: Some(current_unix_time() - 1),
                refreshed_at: None,
                token_type: "Bearer".into(),
                scopes: vec!["openid".into()],
                account_label: String::new(),
                workspace_id: String::new(),
                plan_type: String::new(),
                account_email: String::new(),
                account_is_fedramp: false,
            },
        )
        .await
        .unwrap();

        let client = reqwest::Client::new();
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let client = client.clone();
            let path = path.clone();
            tasks.push(tokio::spawn(async move {
                refresh_openai_oauth_credential_at_path_detailed(
                    &client,
                    &path,
                    "chatgpt-work",
                    false,
                    60,
                )
                .await
            }));
        }
        for task in tasks {
            let credential = task.await.unwrap().unwrap();
            assert_eq!(credential.access_token, "new-access-token");
        }

        assert_eq!(request_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn invalid_grant_refresh_is_classified_as_reauth_required() {
        async fn rejected() -> impl IntoResponse {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid_grant", "error_description": "secret detail"})),
            )
        }

        let oauth_server = spawn_provider(Router::new().route("/token", post(rejected))).await;
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("credential.json");
        save_openai_oauth_credential_to_path(
            &path,
            &OpenAiOAuthCredential {
                access_token: "old-access-token".into(),
                refresh_token: "refresh-token".into(),
                token_url: format!("{oauth_server}/token"),
                client_id: "client-id".into(),
                client_secret: String::new(),
                expires_at: Some(current_unix_time() - 1),
                refreshed_at: None,
                token_type: "Bearer".into(),
                scopes: Vec::new(),
                account_label: String::new(),
                workspace_id: String::new(),
                plan_type: String::new(),
                account_email: String::new(),
                account_is_fedramp: false,
            },
        )
        .await
        .unwrap();

        let error = refresh_openai_oauth_credential_at_path_detailed(
            &reqwest::Client::new(),
            &path,
            "chatgpt-work",
            false,
            60,
        )
        .await
        .unwrap_err();

        assert_eq!(error.kind, OpenAiOAuthRefreshErrorKind::ReauthRequired);
        assert!(error.message.contains("invalid_grant"));
        assert!(!error.message.contains("secret detail"));
        assert!(!error.message.contains("refresh-token"));
    }

    #[tokio::test]
    async fn seeded_property_oauth_401_singleflight_relogin_recovery_and_url_safety() {
        let seed: u64 = std::env::var("MW_SWEEP_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x018_0002_0A07);
        let cases: usize = std::env::var("MW_SWEEP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(16);
        let mut s = seed;
        let mut next_u64 = || -> u64 {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        // 1) Plaintext non-loopback URLs must fail closed; loopback http and https allowed.
        for bad in [
            "http://auth.example.test/oauth/token",
            "http://8.8.8.8/token",
            "ftp://127.0.0.1/token",
            "javascript:alert(1)",
        ] {
            assert!(
                validate_oauth_endpoint_url(bad, "test").is_err(),
                "non-loopback plaintext/unsafe scheme must be rejected: {bad}"
            );
        }
        for good in [
            "https://auth.example.test/oauth/token",
            "http://127.0.0.1:8080/token",
            "http://[::1]:8080/token",
            "http://localhost:8080/token",
        ] {
            assert!(
                validate_oauth_endpoint_url(good, "test").is_ok(),
                "valid OAuth endpoint must be allowed: {good}"
            );
        }

        // 2) Redirects on token POST must fail closed (Policy::none).
        let redirect_target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_clone = redirect_target_hits.clone();
        let redirect_server = spawn_provider(
            Router::new()
                .route(
                    "/redirect",
                    post(|| async {
                        (
                            StatusCode::TEMPORARY_REDIRECT,
                            [(axum::http::header::LOCATION, "/secret-sink")],
                        )
                    }),
                )
                .route(
                    "/secret-sink",
                    post(move || {
                        let hits = target_hits_clone.clone();
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            Json(json!({"access_token": "leaked"}))
                        }
                    }),
                ),
        )
        .await;
        let dir_redir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let redir_path = dir_redir.path().join("redir.json");
        save_openai_oauth_credential_to_path(
            &redir_path,
            &OpenAiOAuthCredential {
                access_token: "old".into(),
                refresh_token: "secret-refresh-token".into(),
                token_url: format!("{redirect_server}/redirect"),
                client_id: "cid".into(),
                client_secret: String::new(),
                expires_at: Some(current_unix_time() - 5),
                refreshed_at: None,
                token_type: "Bearer".into(),
                scopes: Vec::new(),
                account_label: String::new(),
                workspace_id: String::new(),
                plan_type: String::new(),
                account_email: String::new(),
                account_is_fedramp: false,
            },
        )
        .await
        .unwrap();
        let redir_err = refresh_openai_oauth_credential_at_path_detailed(
            &reqwest::Client::new(),
            &redir_path,
            "redir-ref",
            false,
            60,
        )
        .await
        .unwrap_err();
        assert!(
            redir_err.message.contains("redirect"),
            "redirect refusal expected: {}",
            redir_err.message
        );
        assert_eq!(
            redirect_target_hits.load(Ordering::SeqCst),
            0,
            "redirect target must NEVER receive token POST body"
        );

        // 3) Seeded concurrent 401 singleflight + external CLI re-login recovery.
        for case in 0..cases {
            let concurrency = ((next_u64() % 6) + 2) as usize;
            let token_calls = Arc::new(AtomicUsize::new(0));
            let fail_first = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let tc = token_calls.clone();
            let ff = fail_first.clone();
            let auth_srv = spawn_provider(Router::new().route(
                "/token",
                post(move || {
                    let tc = tc.clone();
                    let ff = ff.clone();
                    async move {
                        if ff.load(Ordering::SeqCst) {
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(json!({"error": "temporarily_unavailable"})),
                            )
                                .into_response();
                        }
                        let n = tc.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                        if n == 0 {
                            Json(json!({
                                "access_token": format!("rotated-token-{n}"),
                                "refresh_token": format!("single-use-refresh-{}", n + 1),
                                "expires_in": 3600
                            }))
                            .into_response()
                        } else {
                            // Single-use refresh token rotated after n==0: a duplicate call MUST fail!
                            (
                                StatusCode::BAD_REQUEST,
                                Json(json!({"error": "invalid_grant"})),
                            )
                                .into_response()
                        }
                    }
                }),
            ))
            .await;

            let cred_ref = format!("prop-singleflight-{seed:x}-{case}");
            let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
            let path = dir.path().join("cred.json");
            let cred = OpenAiOAuthCredential {
                access_token: "stale-401-token".into(),
                refresh_token: "initial-single-use-refresh".into(),
                token_url: format!("{auth_srv}/token"),
                client_id: "cid".into(),
                client_secret: String::new(),
                expires_at: Some(current_unix_time() + 3600),
                refreshed_at: None,
                token_type: "Bearer".into(),
                scopes: Vec::new(),
                account_label: String::new(),
                workspace_id: String::new(),
                plan_type: String::new(),
                account_email: String::new(),
                account_is_fedramp: false,
            };
            save_openai_oauth_credential_to_path(&path, &cred)
                .await
                .unwrap();
            let observed_digest = oauth_credential_digest(&cred);

            // Simulate transient failure first on observed_digest (arms backoff on that digest).
            fail_first.store(true, Ordering::SeqCst);
            let _ = refresh_openai_oauth_credential_at_path_with_mode(
                &reqwest::Client::new(),
                &path,
                &cred_ref,
                RefreshMode::ForceIfDigestMatches(observed_digest),
                60,
            )
            .await
            .unwrap_err();

            // External CLI re-login writes fresh credentials with a NEW digest.
            fail_first.store(false, Ordering::SeqCst);
            let cli_cred = OpenAiOAuthCredential {
                access_token: "cli-relogin-token".into(),
                refresh_token: "cli-fresh-refresh".into(),
                ..cred
            };
            save_openai_oauth_credential_to_path(&path, &cli_cred)
                .await
                .unwrap();
            let (recovered_cred, cli_digest) = refresh_openai_oauth_credential_at_path_with_mode(
                &reqwest::Client::new(),
                &path,
                &cred_ref,
                RefreshMode::IfExpired,
                60,
            )
            .await
            .expect("disk re-login digest change must bypass stale backoff immediately");
            assert_eq!(recovered_cred.access_token, "cli-relogin-token");
            assert_ne!(cli_digest, observed_digest);
            assert_eq!(token_calls.load(Ordering::SeqCst), 0);

            // Fire `concurrency` simultaneous 401 forced refreshes referencing `cli_digest`.
            let client = reqwest::Client::new();
            let mut futs = Vec::with_capacity(concurrency);
            for _ in 0..concurrency {
                let c = client.clone();
                let p = path.clone();
                let r = cred_ref.clone();
                futs.push(tokio::spawn(async move {
                    refresh_openai_oauth_credential_at_path_with_mode(
                        &c,
                        &p,
                        &r,
                        RefreshMode::ForceIfDigestMatches(cli_digest),
                        60,
                    )
                    .await
                }));
            }
            for task in futs {
                let (res_cred, _) = task.await.unwrap().unwrap_or_else(|e| {
                    panic!("seed={seed:#x} case={case}: concurrent 401 refresh failed: {e}")
                });
                assert_eq!(res_cred.access_token, "rotated-token-0");
            }
            assert_eq!(
                token_calls.load(Ordering::SeqCst),
                1,
                "seed={seed:#x} case={case} n={concurrency}: concurrent 401s must deduplicate to 1 refresh"
            );
        }
    }

    #[test]
    fn oauth_token_client_default_no_redirect_validates_url_via_client_for_url() {
        let client = OAuthTokenClient::default_no_redirect();
        let imds = reqwest::Url::parse("http://169.254.169.254/latest/meta-data").unwrap();
        assert!(
            client.post_for_url(&imds).is_err(),
            "default_no_redirect must enforce client_for_url egress validation"
        );
        assert!(OAuthTokenClient::for_token_url("http://169.254.169.254/token").is_err());
    }

    #[test]
    fn resolved_oauth_expires_at_clamps_missing_nonpositive_and_extreme_values() {
        let now = 1_750_000_000;
        assert_eq!(
            resolved_oauth_expires_at(None, Some(-10), None, now),
            Some(now + MIN_OAUTH_EXPIRES_IN_SECS)
        );
        assert_eq!(
            resolved_oauth_expires_at(None, Some(0), None, now),
            Some(now + MIN_OAUTH_EXPIRES_IN_SECS)
        );
        assert_eq!(
            resolved_oauth_expires_at(None, Some(i64::MAX), None, now),
            Some(now + MAX_OAUTH_EXPIRES_IN_SECS)
        );
        assert_eq!(
            resolved_oauth_expires_at(None, None, Some(now + 1800), now),
            Some(now + 1800)
        );
        assert_eq!(
            resolved_oauth_expires_at(None, None, None, now),
            Some(now + DEFAULT_OAUTH_EXPIRES_IN_SECS)
        );
        assert_eq!(
            resolved_oauth_expires_at(Some(now - 5), None, None, now),
            Some(now + MIN_OAUTH_EXPIRES_IN_SECS)
        );
    }

    #[test]
    fn expires_within_treats_unknown_expiry_with_bounded_due_policy() {
        let now = 1_750_000_000;
        let cred = OpenAiOAuthCredential {
            access_token: "tok".into(),
            refresh_token: "ref".into(),
            token_url: "https://auth.example.test/token".into(),
            client_id: "cid".into(),
            client_secret: String::new(),
            expires_at: None,
            refreshed_at: None,
            token_type: "Bearer".into(),
            scopes: Vec::new(),
            account_label: String::new(),
            workspace_id: String::new(),
            plan_type: String::new(),
            account_email: String::new(),
            account_is_fedramp: false,
        };
        assert!(cred.expires_within(now, 60));
        let fresh = OpenAiOAuthCredential {
            refreshed_at: Some(now),
            ..cred.clone()
        };
        assert!(!fresh.expires_within(now, 60));
        let stale = OpenAiOAuthCredential {
            refreshed_at: Some(now - DEFAULT_OAUTH_EXPIRES_IN_SECS),
            ..cred
        };
        assert!(stale.expires_within(now, 60));
    }

    #[tokio::test]
    async fn r32_b1_receive_authorization_code_rejects_mismatched_state_and_accepts_match() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn make_session(expected_state: &str) -> (u16, OpenAiOAuthLoginSession) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let session = OpenAiOAuthLoginSession {
                client_id: "cid".into(),
                client_secret: None,
                token_url: "https://auth.example.test/token".into(),
                scopes: vec![],
                credential_path: PathBuf::from("unused.json"),
                credential_slot: Arc::new(RefreshSlot {
                    state: Arc::new(Mutex::new(RefreshSlotState {
                        last_failure: None,
                        needs_sign_in: None,
                        generation: Arc::new(()),
                    })),
                }),
                credential_generation: Arc::new(()),
                timeout_secs: 5,
                redirect_uri: format!("http://127.0.0.1:{port}/auth/callback"),
                state: expected_state.into(),
                code_verifier: "v".repeat(64),
                authorization_url: "https://auth.example.test/authorize".into(),
                listener,
                ipv6_listener: None,
            };
            (port, session)
        }

        let (port_bad, session_bad) = make_session("expected-state-123").await;
        let client_bad = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port_bad))
                .await
                .unwrap();
            stream
                .write_all(b"GET /auth/callback?code=abc&state=wrong-state-456 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp).await;
            resp
        });
        let err = session_bad.receive_authorization_code().await.unwrap_err();
        assert!(matches!(
            err,
            OpenAiOAuthLoginError::AuthorizationRejected(_)
        ));
        let bad_resp = client_bad.await.unwrap();
        assert!(bad_resp.starts_with("HTTP/1.1 400"), "{bad_resp}");

        let (port_ok, session_ok) = make_session("expected-state-123").await;
        let client_ok = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port_ok))
                .await
                .unwrap();
            stream
                .write_all(b"GET /auth/callback?code=good-code&state=expected-state-123 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp).await;
            resp
        });
        let code = session_ok.receive_authorization_code().await.unwrap();
        assert_eq!(code, "good-code");
        let _ = client_ok.await.unwrap();
    }
}
