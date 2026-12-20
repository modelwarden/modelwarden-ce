//! Immutable local provider credentials, separate from saved configuration.
//!
//! Preparation reads each distinct reference once. A bad pool member makes
//! that account unavailable as a unit; unrelated accounts retain their own
//! result. Operator publications use `prepare_update` for changed references;
//! an explicit full reload calls `ensure_ready` before publication.
//! Runtime readers must capture the configuration and this state's snapshot
//! under the same configuration lock. No lookup opens files or reads the
//! environment, and an admitted snapshot remains valid after later rotation.

use crate::{
    config::{
        ModelWardenConfig, ProviderAccountConfig, ProviderAuthStyle, ProviderConfig,
        ProviderTransportConfig,
    },
    credentials::{CredentialError, SecretReference, SecretValue, resolve_secret_reference_sync},
};
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    sync::{Arc, RwLock},
};

mod inline;

/// Raw primary identity and normalized forwarding pool have different legacy
/// semantics. In particular, a pool-only account retains an empty primary;
/// signed-credential precedence must not infer a new primary from its pool.
pub struct PreparedAccountPool {
    primary: Option<SecretValue>,
    additional: Vec<SecretValue>,
    keys: Vec<SecretValue>,
}

impl PreparedAccountPool {
    pub fn primary(&self) -> &str {
        self.primary.as_ref().map_or("", SecretValue::expose)
    }

    /// Exact admitted slots for credential migration/rollback. Unlike the
    /// forwarding pool, these retain whitespace, duplicates and slot identity.
    pub fn primary_slot(&self) -> Option<&str> {
        self.primary.as_ref().map(SecretValue::expose)
    }

    pub fn additional_slots(&self) -> impl ExactSizeIterator<Item = &str> {
        self.additional.iter().map(SecretValue::expose)
    }

    pub fn keys(&self) -> impl ExactSizeIterator<Item = &str> {
        self.keys.iter().map(SecretValue::expose)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl fmt::Debug for PreparedAccountPool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PreparedAccountPool([REDACTED])")
    }
}

#[derive(Clone, PartialEq, Eq)]
struct AccountManifest {
    primary: Option<SecretReference>,
    additional: Vec<SecretReference>,
    transports: BTreeMap<String, ProviderTransportConfig>,
    requires_static: bool,
    invalid: bool,
}

impl AccountManifest {
    fn from_account(account: &ProviderAccountConfig) -> Option<Self> {
        account.uses_secret_references().then(|| Self {
            primary: account.api_key_ref.clone(),
            additional: account.api_key_refs.clone(),
            transports: account.transports.clone(),
            requires_static: account
                .transports
                .values()
                .any(|transport| transport.auth_style != ProviderAuthStyle::None),
            invalid: account.validate_secret_references().is_err(),
        })
    }
}

struct PreparedAccount {
    manifest: AccountManifest,
    pool: Result<Option<PreparedAccountPool>, CredentialError>,
}

/// Not serializable and deliberately opaque in diagnostics. The manifest
/// binds each recovered pool to its original account and reference order.
pub struct PreparedProviderCredentials {
    accounts: BTreeMap<String, Arc<PreparedAccount>>,
    inline: inline::InlineCredentials,
    revision: String,
}

impl fmt::Debug for PreparedProviderCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PreparedProviderCredentials([REDACTED])")
    }
}

impl PreparedProviderCredentials {
    pub fn locked() -> Self {
        Self {
            accounts: BTreeMap::new(),
            inline: inline::InlineCredentials::default(),
            revision: uuid::Uuid::new_v4().to_string(),
        }
    }

    /// Opaque generation identity, independent of key values and source paths.
    /// A source reload changes this even when saved JSON is unchanged.
    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// Resolve local credentials without source I/O or a license overlay.
    /// Capture this snapshot with the configuration under its read lock. The
    /// returned runtime value may retain admitted keys across later rotation;
    /// it must not be serialized as an operator configuration response.
    pub fn resolve_provider(
        &self,
        config: &ModelWardenConfig,
        provider: &ProviderConfig,
    ) -> Result<ProviderConfig, String> {
        if let Some(reference) = &provider.api_key_ref {
            let mut resolved = config.resolve_provider_metadata(provider)?;
            resolved.api_key_ref = None;
            if resolved.auth_style != Some(ProviderAuthStyle::None) {
                resolved.api_key = self
                    .inline
                    .value(reference)
                    .map_err(|_| "Inline provider credentials are unavailable".to_owned())?
                    .to_owned();
            }
            return Ok(resolved);
        }
        let mut resolved = config.resolve_provider_metadata(provider)?;
        let Some(account_ref) = config.provider_account_ref(&resolved) else {
            return config.resolve_provider_config(provider);
        };
        let Some(account) = config.provider_accounts.get(account_ref) else {
            return Err("Provider account is unavailable".into());
        };
        if !account.uses_secret_references() {
            return config.resolve_provider_config(provider);
        }
        if resolved
            .auth_style
            .as_ref()
            .is_some_and(|style| matches!(style, ProviderAuthStyle::None))
        {
            return Ok(resolved);
        }
        if let Some(pool) = self
            .account_pool(config, account_ref)
            .map_err(|_| "Provider account credentials are unavailable".to_string())?
        {
            resolved.api_key = pool.primary().to_owned();
            resolved.api_keys = pool.keys().map(str::to_owned).collect();
        }
        Ok(resolved)
    }

    /// Resolve a complete local Judge chain from this admitted generation.
    /// Signed-only slots remain unavailable without verified license authority.
    pub fn resolve_judge_chain(
        &self,
        config: &ModelWardenConfig,
    ) -> Vec<Result<ProviderConfig, String>> {
        config.resolve_judge_chain_with_all_resolvers(
            |_| Err("Licensed judge provider unavailable: verified license policy required".into()),
            |reference| self.resolve_provider(config, &ProviderConfig::reference(reference, 0)),
            |provider| self.resolve_manual_judge(config, provider),
        )
    }

    pub fn resolve_manual_judge(
        &self,
        config: &ModelWardenConfig,
        provider: &crate::config::JudgeProvider,
    ) -> Result<ProviderConfig, String> {
        let binding = provider.manual_provider().map_err(str::to_owned)?;
        let mut resolved = self.resolve_provider(config, &binding)?;
        // Manual slots historically retain the exact singular key in their
        // one-element pool; account pool normalization does not apply here.
        resolved.api_keys = if resolved.api_key.trim().is_empty() {
            Vec::new()
        } else {
            vec![resolved.api_key.clone()]
        };
        Ok(resolved)
    }

    /// Resolve one saved account transport, including accounts without a
    /// model binding yet. This is local credential authority only.
    pub fn resolve_account_transport(
        &self,
        config: &ModelWardenConfig,
        account_ref: &str,
        transport_ref: &str,
    ) -> Result<ProviderConfig, String> {
        let account = config
            .provider_accounts
            .get(account_ref)
            .ok_or_else(|| "The selected provider account is unavailable".to_string())?;
        let transport = account
            .transports
            .get(transport_ref)
            .ok_or_else(|| "The selected provider transport is unavailable".to_string())?;
        let mut resolved = ProviderConfig {
            name: account_ref.to_owned(),
            endpoint: transport.endpoint.clone(),
            format: transport.format.clone(),
            auth: account.auth.clone(),
            auth_style: Some(transport.auth_style.clone()),
            post_quantum_key_exchange: transport.post_quantum_key_exchange,
            session_header: transport.session_header.clone(),
            ..ProviderConfig::default()
        };
        if transport.auth_style == ProviderAuthStyle::None {
            return Ok(resolved);
        }
        if account.uses_secret_references() {
            if let Some(pool) = self
                .account_pool(config, account_ref)
                .map_err(|_| "Provider account credentials are unavailable".to_string())?
            {
                resolved.api_key = pool.primary().to_owned();
                resolved.api_keys = pool.keys().map(str::to_owned).collect();
            }
        } else {
            resolved.api_key = account.api_key.clone();
            resolved.api_keys = account.effective_api_keys();
        }
        Ok(resolved)
    }

    pub async fn prepare(config: &ModelWardenConfig) -> Result<Self, CredentialError> {
        // Move only reference metadata to the blocking worker, never a clone
        // of unrelated plaintext credentials or the complete config document.
        let manifest = Self::manifest(config);
        let inline = inline::references(config);
        tokio::task::spawn_blocking(move || Self::prepare_manifest(manifest, inline))
            .await
            .map_err(|_| CredentialError::Unavailable)
    }

    pub fn prepare_sync(config: &ModelWardenConfig) -> Result<Self, CredentialError> {
        Ok(Self::prepare_manifest(
            Self::manifest(config),
            inline::references(config),
        ))
    }

    /// Prepare an ordinary settings update without rereading unchanged sources.
    /// New or changed owners must be ready before persistence. An unchanged
    /// unavailable startup account stays unavailable without preventing repair
    /// of an unrelated account. Explicit source reload instead uses `prepare`
    /// followed by `ensure_ready` to require an entirely valid replacement.
    pub async fn prepare_update(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
    ) -> Result<Arc<Self>, CredentialError> {
        Self::prepare_selected_update(config, previous, None, None).await
    }

    /// Explicitly reread one complete account pool. Other unchanged accounts,
    /// including unavailable startup accounts, retain their admitted snapshot.
    /// The returned generation is private until the caller publishes it with
    /// the matching configuration. Any selected-source failure retains all of
    /// the previous generation; no partially reloaded pool is returned.
    pub async fn prepare_account_reload(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
        account_id: &str,
    ) -> Result<Arc<Self>, CredentialError> {
        Self::prepare_selected_update(config, previous, Some(account_id.to_owned()), None).await
    }

    /// Reload one explicit inline source. All inline bindings sharing that
    /// reference update together; account pools and other sources retain their
    /// admitted values. Failure leaves the previous snapshot usable.
    pub async fn prepare_inline_reload(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
        reference: &SecretReference,
    ) -> Result<Arc<Self>, CredentialError> {
        Self::prepare_selected_update(config, previous, None, Some(reference.clone())).await
    }

    async fn prepare_selected_update(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
        reload_account: Option<String>,
        reload_inline: Option<SecretReference>,
    ) -> Result<Arc<Self>, CredentialError> {
        inline::validate(config)?;
        let manifest = Self::manifest(config);
        let inline = inline::references(config);
        if reload_inline
            .as_ref()
            .is_some_and(|reference| !inline.contains(reference))
        {
            return Err(CredentialError::InvalidReference);
        }
        if let Some(identity) = &reload_account
            && !manifest
                .get(identity)
                .is_some_and(|item| item.requires_static)
        {
            return Err(CredentialError::InvalidReference);
        }
        if reload_account.is_none()
            && reload_inline.is_none()
            && previous.inline.matches(&inline)
            && manifest.len() == previous.accounts.len()
            && manifest.iter().all(|(identity, manifest)| {
                previous
                    .accounts
                    .get(identity)
                    .is_some_and(|prepared| prepared.manifest == *manifest)
            })
        {
            return Ok(previous);
        }
        tokio::task::spawn_blocking(move || {
            let mut sources = HashMap::new();
            let mut accounts = BTreeMap::new();
            for (identity, manifest) in manifest {
                let prepared = if let Some(prepared) = previous.accounts.get(&identity)
                    && prepared.manifest == manifest
                    && reload_account.as_ref() != Some(&identity)
                {
                    prepared.clone()
                } else {
                    let prepared = prepare_account(manifest, &mut sources);
                    if let Err(error) = &prepared.pool {
                        return Err(*error);
                    }
                    Arc::new(prepared)
                };
                accounts.insert(identity, prepared);
            }
            Ok(Arc::new(Self {
                accounts,
                inline: previous
                    .inline
                    .updated(inline, reload_inline.as_ref(), &mut sources)?,
                revision: uuid::Uuid::new_v4().to_string(),
            }))
        })
        .await
        .map_err(|_| CredentialError::Unavailable)?
    }

    fn manifest(config: &ModelWardenConfig) -> BTreeMap<String, AccountManifest> {
        config
            .provider_accounts
            .iter()
            .filter_map(|(identity, account)| {
                AccountManifest::from_account(account).map(|manifest| (identity.clone(), manifest))
            })
            .collect()
    }

    fn prepare_manifest(
        manifest: BTreeMap<String, AccountManifest>,
        inline: std::collections::HashSet<SecretReference>,
    ) -> Self {
        let mut sources = HashMap::new();
        let accounts = manifest
            .into_iter()
            .map(|(identity, manifest)| {
                (identity, Arc::new(prepare_account(manifest, &mut sources)))
            })
            .collect();
        Self {
            accounts,
            inline: inline::InlineCredentials::initial(inline, &mut sources),
            revision: uuid::Uuid::new_v4().to_string(),
        }
    }

    pub fn account_pool<'a>(
        &'a self,
        config: &ModelWardenConfig,
        account_id: &str,
    ) -> Result<Option<&'a PreparedAccountPool>, CredentialError> {
        let account = config
            .provider_accounts
            .get(account_id)
            .ok_or(CredentialError::Unavailable)?;
        let current = AccountManifest::from_account(account);
        match (current, self.accounts.get(account_id)) {
            (None, None) => Ok(None),
            (Some(current), Some(prepared)) if current == prepared.manifest => prepared
                .pool
                .as_ref()
                .map(Option::as_ref)
                .map_err(|error| *error),
            _ => Err(CredentialError::Unavailable),
        }
    }

    /// Require the entire proposed manifest to match and be ready before an
    /// operator changes durable state. Startup may inspect per-account errors
    /// instead so healthy alternative providers can remain usable.
    pub fn ensure_ready(&self, config: &ModelWardenConfig) -> Result<(), CredentialError> {
        self.inline.ensure_ready(config)?;
        for (identity, account) in &config.provider_accounts {
            if account.uses_secret_references() || self.accounts.contains_key(identity) {
                self.account_pool(config, identity)?;
            }
        }
        if self
            .accounts
            .keys()
            .any(|identity| !config.provider_accounts.contains_key(identity))
        {
            return Err(CredentialError::Unavailable);
        }
        Ok(())
    }
}

fn prepare_account(
    manifest: AccountManifest,
    sources: &mut HashMap<SecretReference, Result<SecretValue, CredentialError>>,
) -> PreparedAccount {
    let pool = if manifest.invalid {
        Err(CredentialError::InvalidReference)
    } else if !manifest.requires_static {
        // Deliberately keyless accounts do not open dormant sources.
        Ok(None)
    } else {
        prepare_pool(&manifest, sources).map(Some)
    };
    PreparedAccount { manifest, pool }
}

fn prepare_pool(
    manifest: &AccountManifest,
    sources: &mut HashMap<SecretReference, Result<SecretValue, CredentialError>>,
) -> Result<PreparedAccountPool, CredentialError> {
    let mut resolve = |reference: &SecretReference| {
        sources
            .entry(reference.clone())
            .or_insert_with(|| resolve_secret_reference_sync(reference))
            .clone()
    };
    let primary = manifest.primary.as_ref().map(&mut resolve).transpose()?;
    let mut pool = PreparedAccountPool {
        primary,
        additional: Vec::new(),
        keys: Vec::new(),
    };
    if let Some(primary) = &pool.primary {
        append_key(&mut pool.keys, primary)?;
    }
    for reference in &manifest.additional {
        let value = resolve(reference)?;
        append_key(&mut pool.keys, &value)?;
        pool.additional.push(value);
    }
    if pool.is_empty() {
        return Err(CredentialError::InvalidSecret);
    }
    Ok(pool)
}

/// A provider key without the one line break a key file written with
/// `echo key > file` ends in (CRLF on Windows). It is not part of the key, so
/// exactly one is dropped; any other control character still refuses the key
/// where it is checked.
pub fn without_one_line_break(value: &str) -> &str {
    value
        .strip_suffix("\r\n")
        .or_else(|| value.strip_suffix('\n'))
        .unwrap_or(value)
}

fn append_key(keys: &mut Vec<SecretValue>, value: &SecretValue) -> Result<(), CredentialError> {
    // The slot itself keeps its exact bytes for migration and rollback.
    let raw = without_one_line_break(value.expose());
    let normalized = raw.trim();
    if normalized.is_empty()
        || raw.chars().any(char::is_control)
        || !reqwest::header::HeaderValue::from_bytes(raw.as_bytes())
            .is_ok_and(|header| header.to_str().is_ok())
    {
        return Err(CredentialError::InvalidSecret);
    }
    if !keys.iter().any(|key| key.expose() == normalized) {
        keys.push(SecretValue::new(normalized.to_owned())?);
    }
    Ok(())
}

#[derive(Clone)]
pub struct ProviderCredentialState(Arc<RwLock<Arc<PreparedProviderCredentials>>>);

impl fmt::Debug for ProviderCredentialState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProviderCredentialState([REDACTED])")
    }
}

impl ProviderCredentialState {
    pub fn new(prepared: PreparedProviderCredentials) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(prepared))))
    }

    pub fn locked() -> Self {
        Self::new(PreparedProviderCredentials::locked())
    }

    pub fn snapshot(&self) -> Arc<PreparedProviderCredentials> {
        self.0.read().map_or_else(
            |_| Arc::new(PreparedProviderCredentials::locked()),
            |snapshot| snapshot.clone(),
        )
    }

    /// Caller holds the paired configuration write lock throughout publication.
    /// Each returned Arc is also a unique cache-generation identity: consumers
    /// can compare retained snapshots with Arc::ptr_eq without hashing secrets.
    pub fn apply(&self, prepared: PreparedProviderCredentials) {
        self.apply_snapshot(Arc::new(prepared));
    }

    /// Publish a prepared update, retaining generation identity for unchanged
    /// manifests. Caller holds the paired configuration write lock.
    pub fn apply_snapshot(&self, prepared: Arc<PreparedProviderCredentials>) {
        *self.0.write().unwrap_or_else(|error| error.into_inner()) = prepared;
    }
}
