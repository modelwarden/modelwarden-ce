//! Runtime operator authentication state.
//!
//! Protected sessions use `v2.<generation>.<session_id>.<mac>` as the
//! `mw_session` cookie value. The session ID is 32 random bytes encoded with
//! URL-safe base64 and remains available for audit correlation. Neither the
//! password verifier nor the administrator bearer is placed in the cookie.

use std::sync::{Arc, RwLock};

use axum::http::{HeaderMap, HeaderValue, header};
use base64::Engine;
use hmac::{Hmac, Mac, digest::CtOutput};
use mw_core::config::ModelWardenConfig;
use mw_core::credentials::{
    CredentialError, DashboardAuthenticationConfig, MAX_PASSWORD_BYTES, SecretValue,
    fill_credential_random, resolve_secret_reference, resolve_secret_reference_sync,
    validate_dashboard_auth, verify_password,
};
use mw_core::dashboard_auth_store::{StorePaths, StoredAuth};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

type HmacSha256 = Hmac<Sha256>;

const PASSWORD_VERIFICATION_CAPACITY: usize = 4;
const SESSION_ID_BYTES: usize = 32;
const COOKIE_NAME: &str = "mw_session=";
const COOKIE_ATTRIBUTES: &str = "; HttpOnly; SameSite=Strict; Path=/admin";
/// Environment variable carrying an optional, non-agent-readable headless
/// operator automation token (CI/Docker/local CLI). Never shares the
/// agent-readable `admin_bearer` file.
pub const OPERATOR_AUTOMATION_TOKEN_ENV: &str = "MW_OPERATOR_AUTOMATION_TOKEN";
pub const MIN_OPERATOR_AUTOMATION_TOKEN_BYTES: usize = 32;

#[derive(Clone)]
pub struct OperatorAuthState {
    inner: Arc<OperatorAuthInner>,
}

struct AttachedStore {
    #[allow(dead_code)]
    paths: Option<StorePaths>,
    stored: RwLock<StoredAuth>,
}

/// Effective dashboard credential, independent of whether it lives in a
/// dedicated store or inline in an in-memory test configuration.
#[derive(Debug, Clone)]
pub enum OperatorCredential {
    Unprotected,
    Protected(DashboardAuthenticationConfig),
    Locked,
}

impl OperatorCredential {
    pub fn protected(&self) -> Option<&DashboardAuthenticationConfig> {
        match self {
            Self::Protected(authentication) => Some(authentication),
            Self::Unprotected | Self::Locked => None,
        }
    }
}

struct OperatorAuthInner {
    current: RwLock<AuthSnapshot>,
    password_slots: Arc<Semaphore>,
    /// Optional non-agent-readable headless operator automation token
    /// (`MW_OPERATOR_AUTOMATION_TOKEN`), strictly distinct from `admin_bearer`.
    operator_token: RwLock<Option<SecretValue>>,
    /// Protected dashboard-auth store attached at startup (when a config path exists).
    store: std::sync::OnceLock<AttachedStore>,
    /// Password re-entry tokens and wrong-password counts, digests only
    /// (`crate::step_up`).
    step_up: crate::step_up::StepUpStore,
    #[cfg(test)]
    before_verify: Option<Arc<dyn Fn() + Send + Sync>>,
}

#[derive(Clone)]
struct AuthSnapshot {
    mode: AuthMode,
    hmac_key: [u8; 32],
    generation: u64,
}

#[derive(Clone)]
enum AuthMode {
    /// No authentication at all, everything writable. Only an explicit
    /// `prepare_legacy(None)` / `new_legacy(None)` (fixtures) selects it; no
    /// configuration does.
    Disabled,
    /// Neither a dashboard password nor a proxy client key is configured
    /// (paid finding 3, ported). There is nothing to sign in with, so every
    /// caller is admitted read-only, whatever cookie or bearer it presents,
    /// and every mutation, the kill switch and a first password included, is
    /// refused (`operator_password_required`). The way out is
    /// `dashboard.password` in the configuration file.
    Uninitialized,
    Locked,
    Legacy {
        digest: String,
    },
    ClientKeyFallback {
        digest: String,
    },
    Protected {
        password_verifier: String,
        admin_bearer: SecretValue,
    },
}

impl PartialEq for AuthMode {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Disabled, Self::Disabled)
            | (Self::Uninitialized, Self::Uninitialized)
            | (Self::Locked, Self::Locked) => true,
            (Self::Legacy { digest: left }, Self::Legacy { digest: right })
            | (
                Self::ClientKeyFallback { digest: left },
                Self::ClientKeyFallback { digest: right },
            ) => left == right,
            (
                Self::Protected {
                    password_verifier: left_verifier,
                    admin_bearer: left_bearer,
                },
                Self::Protected {
                    password_verifier: right_verifier,
                    admin_bearer: right_bearer,
                },
            ) => left_verifier == right_verifier && left_bearer.expose() == right_bearer.expose(),
            _ => false,
        }
    }
}

impl Eq for AuthMode {}

impl AuthMode {
    /// Modes whose every grant reads only (F1; finding 3).
    fn is_read_only(&self) -> bool {
        matches!(self, Self::ClientKeyFallback { .. } | Self::Uninitialized)
    }
}

/// A validated, fully resolved authentication update.
///
/// Fields are intentionally private and this type does not implement
/// `Debug`, preventing resolved credentials from being formatted by callers.
pub struct PreparedOperatorAuth {
    mode: AuthMode,
}

/// An authenticated request tied to the credential generation that admitted it.
/// It contains no password, verifier, bearer, or cookie, and keeps a presented
/// step-up proof only as a digest. Consumers which wait for a mutation lock
/// must check it again while holding that lock.
#[derive(Clone)]
pub struct OperatorAuthGrant {
    state: OperatorAuthState,
    generation: u64,
    session_id: Option<String>,
    via: AuthVia,
    #[cfg_attr(not(test), allow(dead_code))]
    client_key_fallback: bool,
    /// Admitted by the client-key fallback or with no credential configured
    /// at all (finding 3): this grant can read only.
    read_only: bool,
    /// `X-MW-Step-Up`, read once at admission (`crate::step_up`). Clones share
    /// it, but a proof is spent in the store, so no clone can reuse it.
    step_up: crate::step_up::PresentedStepUp,
}

/// The outcome of checking the current dashboard password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordCheck {
    Verified,
    Wrong,
    /// Not checked: every bounded verification slot was busy (or the check
    /// could not finish). It says nothing about the password.
    Busy,
}

/// How a request was admitted. Owner-only settings (`crate::owner_only`)
/// change only from a signed-in session; a missing session id alone cannot
/// tell the administrator bearer from deliberately disabled authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthVia {
    /// A dashboard session cookie.
    Session,
    /// The administrator bearer.
    Bearer,
    /// Dedicated non-agent-readable headless operator automation token
    /// (`MW_OPERATOR_AUTOMATION_TOKEN`).
    OperatorToken,
    /// Authentication is deliberately disabled.
    Disabled,
    /// No dashboard password and no client key are configured, so nothing
    /// identifies the caller (finding 3). Read-only; never an owner.
    Uninitialized,
}

impl OperatorAuthGrant {
    pub(crate) fn belongs_to(&self, state: &OperatorAuthState) -> bool {
        Arc::ptr_eq(&self.state.inner, &state.inner)
    }

    pub fn is_current(&self) -> bool {
        self.state
            .inner
            .current
            .read()
            .is_ok_and(|current| current.generation == self.generation)
    }

    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    pub fn via(&self) -> AuthVia {
        self.via
    }

    /// Bearers and cookies from this fallback generation can read only.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn is_client_key_fallback(&self) -> bool {
        self.client_key_fallback
    }

    /// Whether this grant may only read: the client-key fallback admitted
    /// it, or no credential is configured at all (finding 3). Session,
    /// bearer or neither, such a grant never mutates.
    pub(crate) fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn authentication(&self) -> &OperatorAuthState {
        &self.state
    }

    pub(crate) fn step_up(&self) -> &crate::step_up::PresentedStepUp {
        &self.step_up
    }
}

/// Reproduce the legacy dashboard credential selection exactly: a non-empty
/// trimmed dashboard password wins, otherwise the trimmed root proxy API key
/// is used. Protected authentication never exposes a legacy fallback.
#[cfg_attr(not(test), allow(dead_code))]
pub fn legacy_password_hash(config: &ModelWardenConfig) -> Option<String> {
    if config.dashboard.authentication.is_some() {
        return None;
    }
    let credential = if !config.dashboard.password.trim().is_empty() {
        config.dashboard.password.trim()
    } else {
        config.api_key.trim()
    };
    (!credential.is_empty()).then(|| format!("{:x}", Sha256::digest(credential.as_bytes())))
}

/// Resolve the legacy fallback from the same prepared client key snapshot as
/// proxy admission. Never reread a file while publishing authentication.
pub fn legacy_password_hash_with_client_key(
    config: &ModelWardenConfig,
    client_key: &mw_core::client_credentials::PreparedClientKey,
) -> Result<Option<String>, CredentialError> {
    if config.dashboard.authentication.is_some() {
        return Ok(None);
    }
    let credential = if !config.dashboard.password.trim().is_empty() {
        config.dashboard.password.trim()
    } else {
        client_key
            .key_for_config(config)?
            .unwrap_or_default()
            .trim()
    };
    Ok((!credential.is_empty()).then(|| format!("{:x}", Sha256::digest(credential.as_bytes()))))
}

impl OperatorAuthState {
    /// Validate the original admission against this state. Mutation callers
    /// must hold their shared configuration writer throughout check and commit.
    pub fn is_current_grant(&self, grant: &OperatorAuthGrant) -> bool {
        grant.belongs_to(self) && grant.is_current()
    }

    /// Construct the compatibility authentication mode used by existing
    /// dashboard installations. `None` leaves the dashboard unauthenticated.
    pub fn new_legacy(digest: Option<String>, hmac_key: [u8; 32]) -> Self {
        Self::with_snapshot(AuthSnapshot {
            mode: legacy_mode(digest),
            hmac_key,
            generation: 1,
        })
    }

    /// Construct an enabled authentication state which rejects every login,
    /// bearer, and session until valid credentials are applied.
    pub fn locked(hmac_key: [u8; 32]) -> Self {
        Self::with_snapshot(AuthSnapshot {
            mode: AuthMode::Locked,
            hmac_key,
            generation: 1,
        })
    }

    /// Construct the initial authoritative state from configuration. Legacy
    /// mode retains the supplied signing key so existing helper-created
    /// cookies remain valid. Protected mode resolves its bearer or fails
    /// closed before the state can be served.
    pub fn from_config(
        config: &ModelWardenConfig,
        hmac_key: [u8; 32],
    ) -> Result<Self, CredentialError> {
        let client_key = mw_core::client_credentials::PreparedClientKey::prepare_sync(config)?;
        Self::from_config_with_client_key(config, hmac_key, &client_key)
    }

    pub fn from_config_with_client_key(
        config: &ModelWardenConfig,
        hmac_key: [u8; 32],
        client_key: &mw_core::client_credentials::PreparedClientKey,
    ) -> Result<Self, CredentialError> {
        if config.dashboard.authentication.is_none() {
            return Ok(Self::with_snapshot(AuthSnapshot {
                mode: legacy_mode_from_config(config, client_key)?,
                hmac_key,
                generation: 1,
            }));
        }
        let state = Self::locked(hmac_key);
        state.apply(state.prepare_config_sync_with_client_key(config, client_key)?);
        Ok(state)
    }

    fn with_snapshot(snapshot: AuthSnapshot) -> Self {
        Self {
            inner: Arc::new(OperatorAuthInner {
                current: RwLock::new(snapshot),
                password_slots: Arc::new(Semaphore::new(PASSWORD_VERIFICATION_CAPACITY)),
                operator_token: RwLock::new(None),
                store: std::sync::OnceLock::new(),
                step_up: crate::step_up::StepUpStore::new(),
                #[cfg(test)]
                before_verify: None,
            }),
        }
    }

    pub fn from_store(
        paths: StorePaths,
        stored: StoredAuth,
        config: &ModelWardenConfig,
        hmac_key: [u8; 32],
        client_key: &mw_core::client_credentials::PreparedClientKey,
    ) -> (Self, Result<(), CredentialError>) {
        let unprotected = matches!(stored, StoredAuth::Absent);
        let state = Self::locked(hmac_key);
        state.attach_store(paths, stored);
        let result = state
            .prepare_config_sync_with_client_key(config, client_key)
            .map(|prepared| {
                if unprotected {
                    let mut current = state
                        .inner
                        .current
                        .write()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    current.mode = prepared.mode;
                } else {
                    state.apply(prepared);
                }
            });
        (state, result)
    }

    pub fn attach_store(&self, paths: StorePaths, stored: StoredAuth) {
        let _ = self.inner.store.set(AttachedStore {
            paths: Some(paths),
            stored: RwLock::new(stored),
        });
    }

    pub fn has_attached_credential(&self) -> bool {
        self.inner.store.get().is_some_and(|store| {
            !matches!(
                *store
                    .stored
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()),
                StoredAuth::Absent
            )
        })
    }

    pub fn credential(&self, config: &ModelWardenConfig) -> OperatorCredential {
        if let Some(store) = self.inner.store.get() {
            match &*store
                .stored
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
            {
                StoredAuth::Protected(authentication) => {
                    return OperatorCredential::Protected(authentication.clone());
                }
                StoredAuth::Locked(_) => return OperatorCredential::Locked,
                StoredAuth::Absent => {}
            }
        }
        match &config.dashboard.authentication {
            Some(authentication) => OperatorCredential::Protected(authentication.clone()),
            None => OperatorCredential::Unprotected,
        }
    }

    /// Mirror the attached store's credential into `config.dashboard.authentication`
    /// (`None` when unprotected or locked), so running-config readers see the
    /// store's state even though `config.json` does not carry it. No-op without
    /// an attached store.
    pub fn mirror_credential(&self, config: &mut ModelWardenConfig) {
        if self.has_attached_credential() {
            config.dashboard.authentication = self.credential(config).protected().cloned();
        }
    }

    /// Configure an explicit non-agent-readable headless operator automation
    /// token (e.g. from `MW_OPERATOR_AUTOMATION_TOKEN`). Rejects tokens
    /// shorter than 32 bytes, containing control characters, or matching the
    /// agent-readable `admin_bearer`.
    pub fn set_operator_token(&self, token: Option<SecretValue>) -> Result<(), CredentialError> {
        let validated = match token {
            None => None,
            Some(secret) => {
                let raw = secret.expose();
                if raw.len() < MIN_OPERATOR_AUTOMATION_TOKEN_BYTES
                    || raw.chars().any(char::is_control)
                    || !HeaderValue::from_bytes(raw.as_bytes())
                        .is_ok_and(|value| value.to_str().is_ok())
                {
                    return Err(CredentialError::InvalidSecret);
                }
                if let Some(snapshot) = self.snapshot()
                    && let Some(bearer) = snapshot_bearer_secret(&snapshot)
                    && constant_time_equal(raw.as_bytes(), bearer.as_bytes())
                {
                    return Err(CredentialError::InvalidSecret);
                }
                Some(secret)
            }
        };
        let mut slot = self
            .inner
            .operator_token
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = validated;
        Ok(())
    }

    /// Load an optional headless operator automation token from
    /// [`OPERATOR_AUTOMATION_TOKEN_ENV`]. Invalid or bearer-colliding values
    /// are ignored with a warning and fail closed.
    pub fn load_operator_token_from_env(&self) {
        let Ok(raw) = std::env::var(OPERATOR_AUTOMATION_TOKEN_ENV) else {
            return;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        match SecretValue::new(trimmed.to_owned())
            .and_then(|secret| self.set_operator_token(Some(secret)))
        {
            Ok(()) => {
                tracing::info!(
                    "Headless operator automation token configured from {OPERATOR_AUTOMATION_TOKEN_ENV}"
                );
            }
            Err(_) => {
                tracing::warn!(
                    "{OPERATOR_AUTOMATION_TOKEN_ENV} is invalid (must be >= {MIN_OPERATOR_AUTOMATION_TOKEN_BYTES} bytes, printable, and distinct from admin bearer); ignoring"
                );
            }
        }
    }

    /// Prepare a legacy authentication update without changing live state.
    pub fn prepare_legacy(digest: Option<String>) -> PreparedOperatorAuth {
        PreparedOperatorAuth {
            mode: legacy_mode(digest),
        }
    }

    /// Prepare authentication from a full configuration without publishing
    /// it. Protected reference failures never fall back to legacy credentials.
    /// With an attached store, the protected credential comes from the store
    /// while `config` contributes only the legacy password and client key of
    /// an unprotected install.
    pub async fn prepare_config(
        &self,
        config: &ModelWardenConfig,
    ) -> Result<PreparedOperatorAuth, CredentialError> {
        let client_key = mw_core::client_credentials::PreparedClientKey::prepare(config).await?;
        self.prepare_config_with_client_key(config, &client_key)
            .await
    }

    pub async fn prepare_config_with_client_key(
        &self,
        config: &ModelWardenConfig,
        client_key: &mw_core::client_credentials::PreparedClientKey,
    ) -> Result<PreparedOperatorAuth, CredentialError> {
        let authentication = match self.prepare_start(config, client_key)? {
            Ok(prepared) => return Ok(prepared),
            Err(authentication) => authentication,
        };
        let resolved = resolve_secret_reference(&authentication.admin_bearer_ref).await?;
        Self::prepare_resolved_protected(&authentication, resolved)
    }

    /// Synchronous startup counterpart to [`Self::prepare_config`]. Callers
    /// use this before serving requests, never on an async request executor.
    pub fn prepare_config_sync(
        &self,
        config: &ModelWardenConfig,
    ) -> Result<PreparedOperatorAuth, CredentialError> {
        let client_key = mw_core::client_credentials::PreparedClientKey::prepare_sync(config)?;
        self.prepare_config_sync_with_client_key(config, &client_key)
    }

    fn prepare_config_sync_with_client_key(
        &self,
        config: &ModelWardenConfig,
        client_key: &mw_core::client_credentials::PreparedClientKey,
    ) -> Result<PreparedOperatorAuth, CredentialError> {
        let authentication = match self.prepare_start(config, client_key)? {
            Ok(prepared) => return Ok(prepared),
            Err(authentication) => authentication,
        };
        let resolved = resolve_secret_reference_sync(&authentication.admin_bearer_ref)?;
        Self::prepare_resolved_protected(&authentication, resolved)
    }

    #[allow(clippy::type_complexity)]
    fn prepare_start(
        &self,
        config: &ModelWardenConfig,
        client_key: &mw_core::client_credentials::PreparedClientKey,
    ) -> Result<Result<PreparedOperatorAuth, DashboardAuthenticationConfig>, CredentialError> {
        match self.credential(config) {
            OperatorCredential::Unprotected => Ok(Ok(PreparedOperatorAuth {
                mode: legacy_mode_from_config(config, client_key)?,
            })),
            OperatorCredential::Locked => Ok(Ok(PreparedOperatorAuth {
                mode: AuthMode::Locked,
            })),
            OperatorCredential::Protected(authentication) => {
                if !self.has_attached_credential() {
                    reject_protected_hybrid(config)?;
                }
                validate_dashboard_auth(&authentication)?;
                Ok(Err(authentication))
            }
        }
    }

    /// Validate and resolve a protected authentication configuration without
    /// changing live state.
    pub async fn prepare_protected(
        config: &DashboardAuthenticationConfig,
    ) -> Result<PreparedOperatorAuth, CredentialError> {
        validate_dashboard_auth(config)?;
        let resolved = resolve_secret_reference(&config.admin_bearer_ref).await?;
        Self::prepare_resolved_protected(config, resolved)
    }

    fn prepare_resolved_protected(
        config: &DashboardAuthenticationConfig,
        resolved: SecretValue,
    ) -> Result<PreparedOperatorAuth, CredentialError> {
        let admin_bearer = resolved.expose();
        if admin_bearer.is_empty()
            || admin_bearer.chars().any(char::is_control)
            || !HeaderValue::from_bytes(admin_bearer.as_bytes())
                .is_ok_and(|value| value.to_str().is_ok())
        {
            return Err(CredentialError::InvalidSecret);
        }

        Ok(PreparedOperatorAuth {
            mode: AuthMode::Protected {
                password_verifier: config.password_verifier.clone(),
                admin_bearer: resolved,
            },
        })
    }

    /// Apply a prepared snapshot. Sessions survive an equivalent update and
    /// are invalidated immediately when authentication material changes.
    pub fn apply(&self, prepared: PreparedOperatorAuth) {
        let mut current = match self.inner.current.write() {
            Ok(current) => current,
            Err(poisoned) => poisoned.into_inner(),
        };
        if current.mode != prepared.mode {
            current.mode = prepared.mode;
            current.generation = current.generation.wrapping_add(1);
            // Legacy cookies do not carry a generation. Rotating their signing
            // key on every material change prevents A -> B -> A from reviving
            // an old cookie while preserving the constructor's supplied key.
            // The persisted transaction must not need fresh OS entropy during
            // apply. HMAC accepts every key length; this fixed 32-byte key is
            // therefore an infallible input to the derivation.
            let mut mac = HmacSha256::new_from_slice(&current.hmac_key)
                .expect("HMAC accepts a 32-byte signing key");
            mac.update(b"ModelWarden dashboard authentication rotation v1\0");
            mac.update(&current.generation.to_be_bytes());
            current
                .hmac_key
                .copy_from_slice(&mac.finalize().into_bytes());
        }
    }

    /// Whether authentication is configured. A locked state remains enabled
    /// so lock failure cannot turn into unauthenticated access. With no
    /// credential configured (finding 3) there is no sign-in either, but
    /// every grant is read-only.
    pub fn is_enabled(&self) -> bool {
        self.snapshot()
            .map(|snapshot| !matches!(snapshot.mode, AuthMode::Disabled | AuthMode::Uninitialized))
            .unwrap_or(true)
    }

    /// Whether every grant is read-only because no operator password is
    /// configured: no credential at all or only the client key fallback.
    pub fn is_read_only_mode(&self) -> bool {
        self.snapshot()
            .map(|snapshot| snapshot.mode.is_read_only())
            .unwrap_or(false)
    }

    /// Whether the dashboard login is a password checked against a stored
    /// verifier (protected mode). Legacy logins are a digest of a password or
    /// of the proxy client key, both kept in files an agent running as the
    /// same user can read, so they do not prove a person signed in.
    pub fn is_protected(&self) -> bool {
        self.snapshot()
            .map(|snapshot| matches!(snapshot.mode, AuthMode::Protected { .. }))
            .unwrap_or(false)
    }

    /// Password re-entry tokens and wrong-password counts (`crate::step_up`).
    pub(crate) fn step_up_store(&self) -> &crate::step_up::StepUpStore {
        &self.inner.step_up
    }

    /// Check only the administrator bearer credential.
    pub fn accepts_bearer(&self, headers: &HeaderMap) -> bool {
        let Some(snapshot) = self.snapshot() else {
            return false;
        };
        snapshot_accepts_bearer(&snapshot, headers)
    }

    fn accepts_operator_token(&self, snapshot: &AuthSnapshot, headers: &HeaderMap) -> bool {
        if matches!(snapshot.mode, AuthMode::Disabled | AuthMode::Locked) {
            return false;
        }
        let Ok(guard) = self.inner.operator_token.read() else {
            return false;
        };
        let Some(expected) = guard.as_ref() else {
            return false;
        };
        let expected_bytes = expected.expose().as_bytes();
        // Defense-in-depth: never accept if operator token equals admin bearer.
        if let Some(bearer) = snapshot_bearer_secret(snapshot)
            && constant_time_equal(expected_bytes, bearer.as_bytes())
        {
            return false;
        }
        bearer_from_headers(headers)
            .is_some_and(|candidate| constant_time_equal(candidate.as_bytes(), expected_bytes))
    }

    /// Authorize the bearer-only admin API, including deliberately disabled
    /// authentication, using one snapshot. Cookies never authorize this API.
    /// `AuthMode::Uninitialized` never authorizes bearer-only APIs without a
    /// valid host-configured `MW_OPERATOR_AUTOMATION_TOKEN` (>= 32 bytes), and
    /// `AuthMode::Locked` always fails closed.
    pub fn authenticated_bearer(&self, headers: &HeaderMap) -> bool {
        self.authenticate_bearer(headers).is_some()
    }

    pub fn authenticate_bearer(&self, headers: &HeaderMap) -> Option<OperatorAuthGrant> {
        let snapshot = self.snapshot()?;
        let via = match snapshot.mode {
            AuthMode::Disabled => AuthVia::Disabled,
            AuthMode::Locked => return None,
            _ if self.accepts_operator_token(&snapshot, headers) => AuthVia::OperatorToken,
            AuthMode::Uninitialized => return None,
            _ if snapshot_accepts_bearer(&snapshot, headers) => AuthVia::Bearer,
            _ => return None,
        };
        Some(OperatorAuthGrant {
            state: self.clone(),
            generation: snapshot.generation,
            session_id: None,
            via,
            client_key_fallback: matches!(snapshot.mode, AuthMode::ClientKeyFallback { .. }),
            read_only: via != AuthVia::OperatorToken && snapshot.mode.is_read_only(),
            step_up: crate::step_up::PresentedStepUp::from_headers(headers),
        })
    }

    /// Check bearer or session authentication. Disabled authentication permits
    /// access; a poisoned or locked state fails closed.
    pub fn authenticated(&self, headers: &HeaderMap) -> bool {
        self.authenticate(headers).is_some()
    }

    /// Authorize and extract validated session correlation from the same
    /// snapshot, so a concurrent rotation cannot mix two generations.
    pub fn authenticate(&self, headers: &HeaderMap) -> Option<OperatorAuthGrant> {
        let snapshot = self.snapshot()?;
        let session_id = match &snapshot.mode {
            AuthMode::Legacy { digest } | AuthMode::ClientKeyFallback { digest } => {
                legacy_cookie(headers, digest, &snapshot.hmac_key)
            }
            AuthMode::Protected { .. } => protected_cookie(headers, &snapshot),
            // No session exists to correlate: a presented cookie is forged.
            AuthMode::Disabled | AuthMode::Uninitialized | AuthMode::Locked => None,
        };
        let operator = self.accepts_operator_token(&snapshot, headers);
        let bearer = !operator && snapshot_accepts_bearer(&snapshot, headers);
        // A valid bearer or operator token counts as such even beside a session
        // cookie and clears session correlation.
        let via = match snapshot.mode {
            AuthMode::Disabled => AuthVia::Disabled,
            AuthMode::Locked => return None,
            _ if operator => AuthVia::OperatorToken,
            // Whatever cookie or other bearer is presented: read-only (finding 3).
            AuthMode::Uninitialized => AuthVia::Uninitialized,
            _ if bearer => AuthVia::Bearer,
            _ if session_id.is_some() => AuthVia::Session,
            _ => return None,
        };
        let session_id = if via == AuthVia::Session {
            session_id
        } else {
            None
        };
        Some(OperatorAuthGrant {
            state: self.clone(),
            generation: snapshot.generation,
            session_id,
            via,
            client_key_fallback: matches!(snapshot.mode, AuthMode::ClientKeyFallback { .. }),
            read_only: via != AuthVia::OperatorToken && snapshot.mode.is_read_only(),
            step_up: crate::step_up::PresentedStepUp::from_headers(headers),
        })
    }

    /// Whether `password` is the current dashboard password, checked with
    /// the same bounded blocking work as a login; no session is issued.
    /// Credential changes ask for it, so a holder of the admin bearer (or of
    /// a session left open) cannot replace the password on its own.
    pub async fn verify_current_password(&self, password: String) -> bool {
        self.verified_snapshot(password)
            .await
            .is_some_and(|snapshot| {
                self.inner.current.read().is_ok_and(|current| {
                    current.generation == snapshot.generation && current.mode == snapshot.mode
                })
            })
    }

    /// Like [`Self::verify_current_password`], but tells a wrong password
    /// apart from a full verification budget, so a caller that counts wrong
    /// passwords (`crate::step_up`) never counts a check that did not run.
    pub async fn check_current_password(&self, password: String) -> PasswordCheck {
        match self.verify_snapshot(password).await {
            Ok(snapshot) => {
                let current = self.inner.current.read().is_ok_and(|current| {
                    current.generation == snapshot.generation && current.mode == snapshot.mode
                });
                // A credential replaced during the check is not a wrong
                // password: report it like a check that could not run, so
                // the caller retries against the new credential.
                if current {
                    PasswordCheck::Verified
                } else {
                    PasswordCheck::Busy
                }
            }
            Err(check) => check,
        }
    }

    /// Verify a password with bounded blocking work and return a complete
    /// `mw_session=...; HttpOnly; SameSite=Strict; Path=/admin` Set-Cookie
    /// value only if the credential generation remains current.
    pub async fn login(&self, password: String) -> Option<String> {
        let snapshot = self.verified_snapshot(password).await?;
        self.session_cookie_for(&snapshot)
    }

    /// The snapshot `password` was verified against, if it verifies.
    async fn verified_snapshot(&self, password: String) -> Option<AuthSnapshot> {
        self.verify_snapshot(password).await.ok()
    }

    /// The snapshot `password` was verified against, or why not: `Wrong`, or
    /// `Busy` when no verification ran.
    async fn verify_snapshot(&self, password: String) -> Result<AuthSnapshot, PasswordCheck> {
        if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
            return Err(PasswordCheck::Wrong);
        }
        let snapshot = self.snapshot().ok_or(PasswordCheck::Busy)?;
        if matches!(
            &snapshot.mode,
            AuthMode::Disabled | AuthMode::Uninitialized | AuthMode::Locked
        ) {
            return Err(PasswordCheck::Wrong);
        }
        let permit = self
            .inner
            .password_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| PasswordCheck::Busy)?;
        #[cfg(test)]
        let before_verify = self.inner.before_verify.clone();
        let mode = snapshot.mode.clone();
        let verified = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            #[cfg(test)]
            if let Some(before_verify) = before_verify {
                before_verify();
            }
            match mode {
                AuthMode::Legacy { digest } | AuthMode::ClientKeyFallback { digest } => {
                    let candidate = format!("{:x}", Sha256::digest(password.as_bytes()));
                    constant_time_equal(candidate.as_bytes(), digest.as_bytes())
                }
                AuthMode::Protected {
                    password_verifier, ..
                } => verify_password(&password, &password_verifier),
                AuthMode::Disabled | AuthMode::Uninitialized | AuthMode::Locked => false,
            }
        })
        .await
        .map_err(|_| PasswordCheck::Busy)?;
        if verified {
            Ok(snapshot)
        } else {
            Err(PasswordCheck::Wrong)
        }
    }

    fn session_cookie_for(&self, snapshot: &AuthSnapshot) -> Option<String> {
        // Keep the read guard until the cookie is fully constructed. An apply
        // therefore cannot rotate the generation between the final check and
        // cookie issuance.
        let current = self.inner.current.read().ok()?;
        if current.generation != snapshot.generation || current.mode != snapshot.mode {
            return None;
        }
        match &current.mode {
            AuthMode::Legacy { digest } | AuthMode::ClientKeyFallback { digest } => {
                legacy_session_cookie(digest, &current.hmac_key).map(with_cookie_attributes)
            }
            AuthMode::Protected { .. } => {
                protected_session_cookie(current.generation, &current.hmac_key)
                    .map(with_cookie_attributes)
            }
            AuthMode::Disabled | AuthMode::Uninitialized | AuthMode::Locked => None,
        }
    }

    /// Return the random session identifier from a valid cookie. Protected
    /// cookies return their v2 random component; legacy cookies retain the
    /// existing second-component correlation contract.
    pub fn session_id(&self, headers: &HeaderMap) -> Option<String> {
        let snapshot = self.snapshot()?;
        match &snapshot.mode {
            AuthMode::Legacy { digest } | AuthMode::ClientKeyFallback { digest } => {
                legacy_cookie(headers, digest, &snapshot.hmac_key)
            }
            AuthMode::Protected { .. } => protected_cookie(headers, &snapshot),
            AuthMode::Disabled | AuthMode::Uninitialized | AuthMode::Locked => None,
        }
    }

    pub fn generation(&self) -> u64 {
        self.snapshot()
            .map(|snapshot| snapshot.generation)
            .unwrap_or(u64::MAX)
    }

    fn snapshot(&self) -> Option<AuthSnapshot> {
        self.inner
            .current
            .read()
            .ok()
            .map(|current| current.clone())
    }

    #[cfg(test)]
    fn with_test_verification_hook(
        snapshot: AuthSnapshot,
        capacity: usize,
        before_verify: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self {
            inner: Arc::new(OperatorAuthInner {
                current: RwLock::new(snapshot),
                password_slots: Arc::new(Semaphore::new(capacity)),
                operator_token: RwLock::new(None),
                store: std::sync::OnceLock::new(),
                step_up: crate::step_up::StepUpStore::new(),
                before_verify: Some(before_verify),
            }),
        }
    }
}

fn reject_protected_hybrid(config: &ModelWardenConfig) -> Result<(), CredentialError> {
    if config.dashboard.authentication.is_some() && !config.dashboard.password.is_empty() {
        return Err(CredentialError::InvalidVerifier);
    }
    Ok(())
}

fn legacy_mode_from_config(
    config: &ModelWardenConfig,
    client_key: &mw_core::client_credentials::PreparedClientKey,
) -> Result<AuthMode, CredentialError> {
    let mode = legacy_mode(legacy_password_hash_with_client_key(config, client_key)?);
    Ok(match mode {
        AuthMode::Legacy { digest } if config.dashboard.password.trim().is_empty() => {
            AuthMode::ClientKeyFallback { digest }
        }
        // Neither a password nor a client key (both blank once trimmed):
        // nothing can sign in, so the API is read-only for everyone
        // (finding 3), never the writable `Disabled`.
        AuthMode::Disabled => AuthMode::Uninitialized,
        mode => mode,
    })
}

fn legacy_mode(digest: Option<String>) -> AuthMode {
    match digest {
        Some(digest) if !digest.is_empty() && !digest.chars().any(char::is_control) => {
            AuthMode::Legacy { digest }
        }
        Some(_) => AuthMode::Locked,
        None => AuthMode::Disabled,
    }
}

fn bearer_from_headers(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn snapshot_bearer_secret(snapshot: &AuthSnapshot) -> Option<&str> {
    match &snapshot.mode {
        AuthMode::Legacy { digest } | AuthMode::ClientKeyFallback { digest } => Some(digest),
        AuthMode::Protected { admin_bearer, .. } => Some(admin_bearer.expose()),
        AuthMode::Disabled | AuthMode::Uninitialized | AuthMode::Locked => None,
    }
}

fn snapshot_accepts_bearer(snapshot: &AuthSnapshot, headers: &HeaderMap) -> bool {
    let Some(expected) = snapshot_bearer_secret(snapshot) else {
        return false;
    };
    bearer_from_headers(headers)
        .map(|candidate| constant_time_equal(candidate.as_bytes(), expected.as_bytes()))
        .unwrap_or(false)
}

fn constant_time_equal(candidate: &[u8], expected: &[u8]) -> bool {
    candidate.len() == expected.len()
        && CtOutput::<Sha256>::new(Sha256::digest(candidate))
            == CtOutput::<Sha256>::new(Sha256::digest(expected))
}

fn cookie_values(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|cookie| cookie.trim().strip_prefix(COOKIE_NAME))
}

fn legacy_cookie(headers: &HeaderMap, digest: &str, hmac_key: &[u8; 32]) -> Option<String> {
    let digest_b64 = base64::engine::general_purpose::URL_SAFE.encode(digest);
    cookie_values(headers).find_map(|cookie| {
        if !crate::operator_session::validate_session(cookie, &digest_b64, hmac_key) {
            return None;
        }
        cookie.split('.').nth(1).map(str::to_owned)
    })
}

fn protected_cookie(headers: &HeaderMap, snapshot: &AuthSnapshot) -> Option<String> {
    cookie_values(headers).find_map(|cookie| validate_protected_cookie(cookie, snapshot))
}

fn validate_protected_cookie(cookie: &str, snapshot: &AuthSnapshot) -> Option<String> {
    let mut parts = cookie.split('.');
    let version = parts.next()?;
    let generation_text = parts.next()?;
    let session_id = parts.next()?;
    let supplied_mac = parts.next()?;
    if parts.next().is_some() || version != "v2" {
        return None;
    }
    let generation = generation_text.parse::<u64>().ok()?;
    if generation != snapshot.generation {
        return None;
    }
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let decoded_session = engine.decode(session_id).ok()?;
    if decoded_session.len() != SESSION_ID_BYTES {
        return None;
    }
    let decoded_mac = engine.decode(supplied_mac).ok()?;
    let payload = format!("v2.{generation_text}.{session_id}");
    let mut mac = HmacSha256::new_from_slice(&snapshot.hmac_key).ok()?;
    mac.update(payload.as_bytes());
    mac.verify_slice(&decoded_mac).ok()?;
    Some(session_id.to_owned())
}

fn legacy_session_cookie(digest: &str, hmac_key: &[u8; 32]) -> Option<String> {
    crate::operator_session::create_session(digest, hmac_key)
}

fn protected_session_cookie(generation: u64, hmac_key: &[u8; 32]) -> Option<String> {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut session_id = [0_u8; SESSION_ID_BYTES];
    fill_credential_random(&mut session_id).ok()?;
    let session_id = engine.encode(session_id);
    let payload = format!("v2.{generation}.{session_id}");
    let mut mac = HmacSha256::new_from_slice(hmac_key).ok()?;
    mac.update(payload.as_bytes());
    let signature = engine.encode(mac.finalize().into_bytes());
    Some(format!("{COOKIE_NAME}{payload}.{signature}"))
}

/// Apply only at a listener that actually terminates TLS. Request headers,
/// including forwarded transport hints, must never select this layer.
pub async fn secure_session_cookie(
    mut response: axum::response::Response,
) -> axum::response::Response {
    for (name, value) in response.headers_mut().iter_mut() {
        if name != header::SET_COOKIE {
            continue;
        }
        let Ok(cookie) = value.to_str() else {
            continue;
        };
        if !cookie.starts_with(COOKIE_NAME)
            || cookie
                .split(';')
                .skip(1)
                .any(|part| part.trim().eq_ignore_ascii_case("Secure"))
        {
            continue;
        }
        let mut secure = HeaderValue::from_str(&format!("{cookie}; Secure"))
            .expect("a valid cookie plus a static attribute is a valid header");
        secure.set_sensitive(value.is_sensitive());
        *value = secure;
    }
    response
}

fn with_cookie_attributes(cookie: String) -> String {
    format!("{cookie}{COOKIE_ATTRIBUTES}")
}

#[cfg(test)]
mod tests {
    use std::sync::{Barrier, mpsc};
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn cancelled_login_keeps_its_capacity_until_blocking_work_finishes() {
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let hook = {
            let entered = entered.clone();
            let release = release.clone();
            Arc::new(move || {
                entered.wait();
                release.wait();
            }) as Arc<dyn Fn() + Send + Sync>
        };
        let digest = format!("{:x}", Sha256::digest(b"password"));
        let snapshot = AuthSnapshot {
            mode: AuthMode::Legacy { digest },
            hmac_key: [7; 32],
            generation: 1,
        };
        let state = OperatorAuthState::with_test_verification_hook(snapshot, 1, hook);
        let pending = tokio::spawn({
            let state = state.clone();
            async move { state.login("password".into()).await }
        });
        tokio::task::spawn_blocking({
            let entered = entered.clone();
            move || entered.wait()
        })
        .await
        .unwrap();
        pending.abort();
        assert!(state.login("password".into()).await.is_none());
        tokio::task::spawn_blocking(move || release.wait())
            .await
            .unwrap();

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for _ in 0..100 {
                if state.inner.password_slots.available_permits() == 1 {
                    let _ = tx.send(());
                    return;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        assert!(rx.recv_timeout(Duration::from_secs(1)).is_ok());
    }

    #[tokio::test]
    async fn a_full_verification_budget_is_busy_not_a_wrong_password() {
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let hook = {
            let entered = entered.clone();
            let release = release.clone();
            Arc::new(move || {
                entered.wait();
                release.wait();
            }) as Arc<dyn Fn() + Send + Sync>
        };
        let digest = format!("{:x}", Sha256::digest(b"password"));
        let snapshot = AuthSnapshot {
            mode: AuthMode::Legacy {
                digest: digest.clone(),
            },
            hmac_key: [9; 32],
            generation: 1,
        };
        let state = OperatorAuthState::with_test_verification_hook(snapshot, 1, hook);
        let pending = tokio::spawn({
            let state = state.clone();
            async move { state.check_current_password("password".into()).await }
        });
        tokio::task::spawn_blocking({
            let entered = entered.clone();
            move || entered.wait()
        })
        .await
        .unwrap();
        // The only slot is taken: the second check runs no verification.
        let busy = state.check_current_password("password".into()).await;
        assert_eq!(busy, PasswordCheck::Busy);
        tokio::task::spawn_blocking(move || release.wait())
            .await
            .unwrap();
        assert_eq!(pending.await.unwrap(), PasswordCheck::Verified);

        let free = OperatorAuthState::new_legacy(Some(digest), [9; 32]);
        let wrong = free.check_current_password("not-the-password".into()).await;
        assert_eq!(wrong, PasswordCheck::Wrong);
        let right = free.check_current_password("password".into()).await;
        assert_eq!(right, PasswordCheck::Verified);
        let empty = free.check_current_password(String::new()).await;
        assert_eq!(empty, PasswordCheck::Wrong);
    }

    #[tokio::test]
    async fn completed_old_verification_cannot_issue_new_generation_cookie() {
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let hook = {
            let entered = entered.clone();
            let release = release.clone();
            Arc::new(move || {
                entered.wait();
                release.wait();
            }) as Arc<dyn Fn() + Send + Sync>
        };
        let old_digest = format!("{:x}", Sha256::digest(b"old-password"));
        let snapshot = AuthSnapshot {
            mode: AuthMode::Legacy { digest: old_digest },
            hmac_key: [8; 32],
            generation: 4,
        };
        let state = OperatorAuthState::with_test_verification_hook(snapshot, 1, hook);
        let pending = tokio::spawn({
            let state = state.clone();
            async move { state.login("old-password".into()).await }
        });
        tokio::task::spawn_blocking({
            let entered = entered.clone();
            move || entered.wait()
        })
        .await
        .unwrap();
        let new_digest = format!("{:x}", Sha256::digest(b"new-password"));
        state.apply(OperatorAuthState::prepare_legacy(Some(new_digest)));
        tokio::task::spawn_blocking(move || release.wait())
            .await
            .unwrap();
        assert!(pending.await.unwrap().is_none());
        assert_eq!(state.generation(), 5);
    }

    /// A password that verified against a credential replaced during the
    /// check was not wrong: the caller retries against the new credential,
    /// and the wrong-password limiter (`crate::step_up`) must not count it.
    #[tokio::test]
    async fn a_credential_changed_during_the_check_is_busy_not_a_wrong_password() {
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let hook = {
            let entered = entered.clone();
            let release = release.clone();
            Arc::new(move || {
                entered.wait();
                release.wait();
            }) as Arc<dyn Fn() + Send + Sync>
        };
        let old_digest = format!("{:x}", Sha256::digest(b"old-password"));
        let snapshot = AuthSnapshot {
            mode: AuthMode::Legacy { digest: old_digest },
            hmac_key: [7; 32],
            generation: 2,
        };
        let state = OperatorAuthState::with_test_verification_hook(snapshot, 1, hook);
        let pending = tokio::spawn({
            let state = state.clone();
            async move { state.check_current_password("old-password".into()).await }
        });
        tokio::task::spawn_blocking({
            let entered = entered.clone();
            move || entered.wait()
        })
        .await
        .unwrap();
        let new_digest = format!("{:x}", Sha256::digest(b"new-password"));
        state.apply(OperatorAuthState::prepare_legacy(Some(new_digest)));
        tokio::task::spawn_blocking(move || release.wait())
            .await
            .unwrap();
        assert_eq!(pending.await.unwrap(), PasswordCheck::Busy);
    }

    // Paid finding 3, ported: neither a dashboard password nor a client key.
    // Nothing can sign in, so every caller reads only.

    const F3_PASSWORD: &str = "fixture-finding-3-password";

    fn f3_config(password: &str, client_key: &str) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.api_key = client_key.into();
        config.dashboard.password = password.into();
        config
    }

    fn f3_digest(secret: &str) -> String {
        format!("{:x}", Sha256::digest(secret.as_bytes()))
    }

    fn f3_cookie(set_cookie: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let pair = set_cookie.split(';').next().unwrap();
        headers.insert(header::COOKIE, HeaderValue::from_str(pair).unwrap());
        headers
    }

    fn f3_bearer(secret: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {secret}")).unwrap(),
        );
        headers
    }

    fn f3_prepared(config: &ModelWardenConfig) -> PreparedOperatorAuth {
        let client_key =
            mw_core::client_credentials::PreparedClientKey::prepare_sync(config).unwrap();
        OperatorAuthState::new_legacy(None, [0; 32])
            .prepare_config_sync_with_client_key(config, &client_key)
            .unwrap()
    }

    /// Nothing, a well-formed legacy cookie signed with a key this state
    /// never had, an arbitrary bearer, and the digest a password would have.
    fn f3_presented() -> Vec<HeaderMap> {
        let forged = legacy_session_cookie(&f3_digest(F3_PASSWORD), &[99; 32]).unwrap();
        vec![
            HeaderMap::new(),
            f3_cookie(&forged),
            f3_bearer("fixture-arbitrary-bearer"),
            f3_bearer(&f3_digest(F3_PASSWORD)),
        ]
    }

    #[tokio::test]
    async fn with_no_credential_every_caller_gets_a_read_only_grant() {
        // Whitespace is blank, as in the digest selection.
        for (password, client_key) in [("", ""), ("   ", "  ")] {
            let state =
                OperatorAuthState::from_config(&f3_config(password, client_key), [15; 32]).unwrap();
            assert!(!state.is_enabled());
            assert!(!state.is_protected());
            for headers in f3_presented() {
                let grant = state.authenticate(&headers).unwrap();
                assert_eq!(grant.via(), AuthVia::Uninitialized);
                assert!(grant.is_read_only());
                assert!(grant.session_id().is_none());
                // Uninitialized NEVER authorizes bearer-only APIs.
                assert!(state.authenticate_bearer(&headers).is_none());
                assert!(state.session_id(&headers).is_none());
                assert!(!state.accepts_bearer(&headers));
            }
            assert!(state.login(F3_PASSWORD.into()).await.is_none());
            assert!(state.login(" ".into()).await.is_none());
        }
    }

    #[tokio::test]
    async fn both_config_preparations_select_read_only_with_no_credential() {
        let config = f3_config("", "");
        assert!(matches!(f3_prepared(&config).mode, AuthMode::Uninitialized));
        let client_key =
            mw_core::client_credentials::PreparedClientKey::prepare_sync(&config).unwrap();
        let asynchronous = OperatorAuthState::new_legacy(None, [0; 32])
            .prepare_config_with_client_key(&config, &client_key)
            .await
            .unwrap();
        assert!(matches!(asynchronous.mode, AuthMode::Uninitialized));
    }

    #[test]
    fn explicitly_disabled_authentication_still_writes() {
        // The control: only a configuration with no credential is read-only.
        let state = OperatorAuthState::new_legacy(None, [16; 32]);
        for headers in f3_presented() {
            let grant = state.authenticate(&headers).unwrap();
            assert_eq!(grant.via(), AuthVia::Disabled);
            assert!(!grant.is_read_only());
        }
    }

    #[tokio::test]
    async fn a_reload_from_blank_to_a_password_and_back_moves_every_grant() {
        let blank = f3_config("", "");
        let state = OperatorAuthState::from_config(&blank, [17; 32]).unwrap();
        let anonymous = state.authenticate(&HeaderMap::new()).unwrap();
        assert!(anonymous.is_read_only());

        state.apply(f3_prepared(&f3_config(F3_PASSWORD, "")));
        assert!(!anonymous.is_current());
        assert!(state.is_enabled());
        assert!(state.authenticate(&HeaderMap::new()).is_none());
        let cookie = state.login(F3_PASSWORD.into()).await.unwrap();
        let session = state.authenticate(&f3_cookie(&cookie)).unwrap();
        assert_eq!(session.via(), AuthVia::Session);
        assert!(!session.is_read_only());

        state.apply(f3_prepared(&blank));
        assert!(!session.is_current());
        let after = state.authenticate(&f3_cookie(&cookie)).unwrap();
        assert_eq!(after.via(), AuthVia::Uninitialized);
        assert!(after.is_read_only());
        assert!(after.session_id().is_none());
        assert!(state.login(F3_PASSWORD.into()).await.is_none());
    }

    #[test]
    fn seeded_operator_token_auth_mode_invariants() {
        const SEED: u64 = 0x4D57_4345_4F50_5401;
        fn next_u64(state: &mut u64) -> u64 {
            let mut x = *state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *state = x;
            x
        }
        fn gen_token(state: &mut u64, len: usize) -> String {
            const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_";
            (0..len)
                .map(|_| {
                    let idx = (next_u64(state) as usize) % ALPHABET.len();
                    ALPHABET[idx] as char
                })
                .collect()
        }

        let mut rng = SEED;
        for case in 0..256usize {
            let mode_idx = case % 6;
            let op_len = 32 + ((next_u64(&mut rng) as usize) % 24);
            let op_token = gen_token(&mut rng, op_len);
            let short_len = 8 + ((next_u64(&mut rng) as usize) % 23);
            let short_token = gen_token(&mut rng, short_len);
            let wrong_bearer = gen_token(&mut rng, 36);
            let admin_bearer = gen_token(&mut rng, 40);
            let hmac_key = [((case as u8).wrapping_mul(37)).wrapping_add(1); 32];

            let (mode_name, mode) = match mode_idx {
                0 => ("Disabled", AuthMode::Disabled),
                1 => ("Uninitialized", AuthMode::Uninitialized),
                2 => ("Locked", AuthMode::Locked),
                3 => (
                    "ClientKeyFallback",
                    AuthMode::ClientKeyFallback {
                        digest: f3_digest(&admin_bearer),
                    },
                ),
                4 => (
                    "Legacy",
                    AuthMode::Legacy {
                        digest: f3_digest(&admin_bearer),
                    },
                ),
                _ => (
                    "Protected",
                    AuthMode::Protected {
                        password_verifier: "unused-verifier".to_string(),
                        admin_bearer: SecretValue::new(admin_bearer.clone()).unwrap(),
                    },
                ),
            };

            let state = OperatorAuthState::locked(hmac_key);
            state.apply(PreparedOperatorAuth { mode });
            state
                .set_operator_token(Some(SecretValue::new(op_token.clone()).unwrap()))
                .unwrap();

            assert!(
                state
                    .set_operator_token(Some(SecretValue::new(short_token.clone()).unwrap()))
                    .is_err(),
                "seed={SEED:#x} case={case} mode={mode_name}: short token accepted"
            );

            let none_hdr = HeaderMap::new();
            let wrong_hdr = f3_bearer(&wrong_bearer);
            let short_hdr = f3_bearer(&short_token);
            let admin_hdr = f3_bearer(&admin_bearer);
            let op_hdr = f3_bearer(&op_token);

            match mode_idx {
                0 => {
                    for h in [&none_hdr, &wrong_hdr, &short_hdr, &admin_hdr, &op_hdr] {
                        let b = state.authenticate_bearer(h).unwrap();
                        assert_eq!(b.via(), AuthVia::Disabled, "seed={SEED:#x} case={case}");
                    }
                }
                1 => {
                    let bg = state
                        .authenticate_bearer(&op_hdr)
                        .expect("Uninitialized must accept valid operator token");
                    assert_eq!(
                        bg.via(),
                        AuthVia::OperatorToken,
                        "seed={SEED:#x} case={case}"
                    );
                    assert!(!bg.is_read_only(), "seed={SEED:#x} case={case}");
                    assert!(bg.session_id().is_none(), "seed={SEED:#x} case={case}");

                    let ag = state
                        .authenticate(&op_hdr)
                        .expect("Uninitialized authenticate must accept valid operator token");
                    assert_eq!(
                        ag.via(),
                        AuthVia::OperatorToken,
                        "seed={SEED:#x} case={case}"
                    );
                    assert!(!ag.is_read_only(), "seed={SEED:#x} case={case}");
                    assert!(ag.session_id().is_none(), "seed={SEED:#x} case={case}");

                    for h in [&none_hdr, &wrong_hdr, &short_hdr, &admin_hdr] {
                        assert!(
                            state.authenticate_bearer(h).is_none(),
                            "seed={SEED:#x} case={case}: Uninitialized leaked bearer grant"
                        );
                        let g = state.authenticate(h).unwrap();
                        assert_eq!(
                            g.via(),
                            AuthVia::Uninitialized,
                            "seed={SEED:#x} case={case}"
                        );
                        assert!(g.is_read_only(), "seed={SEED:#x} case={case}");
                    }
                }
                2 => {
                    for h in [&none_hdr, &wrong_hdr, &short_hdr, &admin_hdr, &op_hdr] {
                        assert!(
                            state.authenticate_bearer(h).is_none(),
                            "seed={SEED:#x} case={case}: Locked leaked bearer grant"
                        );
                        assert!(
                            state.authenticate(h).is_none(),
                            "seed={SEED:#x} case={case}: Locked leaked authenticate grant"
                        );
                    }
                }
                _ => {
                    let bg = state.authenticate_bearer(&op_hdr).unwrap();
                    assert_eq!(
                        bg.via(),
                        AuthVia::OperatorToken,
                        "seed={SEED:#x} case={case} mode={mode_name}"
                    );
                    assert!(
                        !bg.is_read_only(),
                        "seed={SEED:#x} case={case} mode={mode_name}"
                    );

                    let ag = state.authenticate(&op_hdr).unwrap();
                    assert_eq!(
                        ag.via(),
                        AuthVia::OperatorToken,
                        "seed={SEED:#x} case={case} mode={mode_name}"
                    );
                    assert!(
                        !ag.is_read_only(),
                        "seed={SEED:#x} case={case} mode={mode_name}"
                    );

                    for h in [&none_hdr, &wrong_hdr, &short_hdr] {
                        assert!(
                            state.authenticate_bearer(h).is_none(),
                            "seed={SEED:#x} case={case} mode={mode_name}: accepted invalid bearer"
                        );
                    }

                    if mode_idx == 5 {
                        let collision = OperatorAuthState::locked(hmac_key);
                        collision.apply(PreparedOperatorAuth {
                            mode: AuthMode::Uninitialized,
                        });
                        collision
                            .set_operator_token(Some(
                                SecretValue::new(admin_bearer.clone()).unwrap(),
                            ))
                            .unwrap();
                        collision.apply(PreparedOperatorAuth {
                            mode: AuthMode::Protected {
                                password_verifier: "unused-verifier".to_string(),
                                admin_bearer: SecretValue::new(admin_bearer.clone()).unwrap(),
                            },
                        });
                        assert!(
                            collision
                                .authenticate_bearer(&admin_hdr)
                                .is_some_and(|g| g.via() != AuthVia::OperatorToken),
                            "seed={SEED:#x} case={case}: admin_bearer escalated to OperatorToken"
                        );
                        // Mixed Bearer + valid session cookie must strip session_id (Antinomy #007 Bug #2).
                        let mixed_state = OperatorAuthState::locked(hmac_key);
                        let verifier = format!("dummy-salt-hash-{case}");
                        mixed_state.apply(PreparedOperatorAuth {
                            mode: AuthMode::Protected {
                                password_verifier: verifier,
                                admin_bearer: SecretValue::new(admin_bearer.clone()).unwrap(),
                            },
                        });
                        mixed_state
                            .set_operator_token(Some(SecretValue::new(op_token.clone()).unwrap()))
                            .unwrap();
                        let cookie_val = {
                            let snap = mixed_state.snapshot().unwrap();
                            protected_session_cookie(snap.generation, &snap.hmac_key).unwrap()
                        };
                        let mut mixed_bearer = f3_bearer(&admin_bearer);
                        mixed_bearer.insert(
                            axum::http::header::COOKIE,
                            axum::http::HeaderValue::from_str(&cookie_val).unwrap(),
                        );
                        let mbg = mixed_state.authenticate(&mixed_bearer).unwrap();
                        assert_eq!(
                            mbg.via(),
                            AuthVia::Bearer,
                            "seed={SEED:#x} case={case}: mixed Bearer+cookie did not classify as Bearer"
                        );
                        assert!(
                            mbg.session_id().is_none(),
                            "seed={SEED:#x} case={case}: mixed Bearer+cookie leaked session_id"
                        );
                        let mut mixed_op = f3_bearer(&op_token);
                        mixed_op.insert(
                            axum::http::header::COOKIE,
                            axum::http::HeaderValue::from_str(&cookie_val).unwrap(),
                        );
                        let mog = mixed_state.authenticate(&mixed_op).unwrap();
                        assert_eq!(
                            mog.via(),
                            AuthVia::OperatorToken,
                            "seed={SEED:#x} case={case}: mixed OpToken+cookie did not classify as OperatorToken"
                        );
                        assert!(
                            mog.session_id().is_none(),
                            "seed={SEED:#x} case={case}: mixed OpToken+cookie leaked session_id"
                        );
                    }
                }
            }
        }
    }
}
