//! Prepared remote-wrapper registration secrets, kept outside saved config.
//! Capture and publish the immutable snapshot under the configuration lock.

use crate::{
    config::{RemoteWrapperPeer, WrapperMode, WrapperRuntimeConfig},
    credentials::{
        CredentialError, SecretReference, SecretValue, resolve_secret_reference,
        resolve_secret_reference_sync,
    },
};
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

pub struct PreparedWrapperCredentials {
    reference: Option<SecretReference>,
    secret: Option<SecretValue>,
    peer_secrets: BTreeMap<String, (SecretReference, SecretValue)>,
    revision: String,
}

impl std::fmt::Debug for PreparedWrapperCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparedWrapperCredentials([REDACTED])")
    }
}

impl PreparedWrapperCredentials {
    pub fn locked() -> Self {
        Self {
            reference: None,
            secret: None,
            peer_secrets: BTreeMap::new(),
            revision: uuid::Uuid::new_v4().to_string(),
        }
    }

    fn source(config: &WrapperRuntimeConfig) -> Result<Option<&SecretReference>, CredentialError> {
        if config.auth_token_ref.is_some() && !config.auth_token.is_empty() {
            return Err(CredentialError::InvalidReference);
        }
        // Dormant local inspection never reads a remote credential source.
        if matches!(config.mode, WrapperMode::Loopback) {
            return Ok(None);
        }
        Ok(config.auth_token_ref.as_ref())
    }

    fn peer_sources(
        config: &WrapperRuntimeConfig,
    ) -> Result<BTreeMap<String, SecretReference>, CredentialError> {
        let mut out = BTreeMap::new();
        for peer in &config.peers {
            if peer.auth_token_ref.is_some() && !peer.auth_token.is_empty() {
                return Err(CredentialError::InvalidReference);
            }
            if let Some(reference) = &peer.auth_token_ref {
                out.insert(peer.wrapper_id.clone(), reference.clone());
            }
        }
        Ok(out)
    }

    fn resolved(
        reference: Option<SecretReference>,
        secret: Option<SecretValue>,
        peer_secrets: BTreeMap<String, (SecretReference, SecretValue)>,
    ) -> Result<Self, CredentialError> {
        if let Some(s) = &secret
            && s.expose().trim().is_empty()
        {
            return Err(CredentialError::InvalidSecret);
        }
        for (_, s) in peer_secrets.values() {
            if s.expose().trim().is_empty() {
                return Err(CredentialError::InvalidSecret);
            }
        }
        Ok(Self {
            reference,
            secret,
            peer_secrets,
            revision: uuid::Uuid::new_v4().to_string(),
        })
    }

    /// Opaque loaded-generation identity; never derived from credential bytes.
    pub fn revision(&self) -> &str {
        &self.revision
    }

    pub fn prepare_sync(config: &WrapperRuntimeConfig) -> Result<Self, CredentialError> {
        let source = Self::source(config)?;
        let peer_sources = Self::peer_sources(config)?;
        if source.is_none() && peer_sources.is_empty() {
            return Ok(Self::locked());
        }
        let secret = match source {
            Some(reference) => Some(resolve_secret_reference_sync(reference)?),
            None => None,
        };
        let mut peer_secrets = BTreeMap::new();
        for (id, reference) in peer_sources {
            match resolve_secret_reference_sync(&reference) {
                Ok(val) if !val.expose().trim().is_empty() => {
                    peer_secrets.insert(id, (reference, val));
                }
                _ => {
                    tracing::warn!(
                        wrapper_id = %id,
                        "remote wrapper peer auth_token_ref unavailable; peer stays locked"
                    );
                }
            }
        }
        Self::resolved(source.cloned(), secret, peer_secrets)
    }

    pub async fn prepare(config: &WrapperRuntimeConfig) -> Result<Self, CredentialError> {
        let source = Self::source(config)?;
        let peer_sources = Self::peer_sources(config)?;
        if source.is_none() && peer_sources.is_empty() {
            return Ok(Self::locked());
        }
        let secret = match source {
            Some(reference) => Some(resolve_secret_reference(reference).await?),
            None => None,
        };
        let mut peer_secrets = BTreeMap::new();
        for (id, reference) in peer_sources {
            match resolve_secret_reference(&reference).await {
                Ok(val) if !val.expose().trim().is_empty() => {
                    peer_secrets.insert(id, (reference, val));
                }
                _ => {
                    tracing::warn!(
                        wrapper_id = %id,
                        "remote wrapper peer auth_token_ref unavailable; peer stays locked"
                    );
                }
            }
        }
        Self::resolved(source.cloned(), secret, peer_secrets)
    }

    /// Ordinary saves retain admitted bytes for unchanged, ready references.
    /// A failed startup reference can be repaired by a later explicit save.
    pub async fn prepare_update(
        config: &WrapperRuntimeConfig,
        previous: Arc<Self>,
    ) -> Result<Arc<Self>, CredentialError> {
        let source = Self::source(config)?;
        let peer_sources = Self::peer_sources(config)?;
        let primary_same = source == previous.reference.as_ref()
            && (source.is_none() || previous.secret.is_some());
        let peers_same = peer_sources.len() == previous.peer_secrets.len()
            && peer_sources.iter().all(|(id, r)| {
                previous
                    .peer_secrets
                    .get(id)
                    .is_some_and(|(prev_ref, _)| prev_ref == r)
            });
        if primary_same && peers_same {
            return Ok(previous);
        }
        Self::prepare(config).await.map(Arc::new)
    }

    /// An explicit action reloads the saved source even when JSON is unchanged.
    /// Local mode does not activate remote credential sources as a side effect.
    pub async fn prepare_reload(
        config: &WrapperRuntimeConfig,
    ) -> Result<Arc<Self>, CredentialError> {
        if Self::source(config)?.is_none() && Self::peer_sources(config)?.is_empty() {
            return Err(CredentialError::InvalidReference);
        }
        Self::prepare(config).await.map(Arc::new)
    }

    /// Does no file/environment I/O. Legacy JSON registration tokens preserve
    /// exact bytes; a missing prepared reference is never an empty token.
    pub fn token_for_config<'a>(
        &'a self,
        config: &'a WrapperRuntimeConfig,
    ) -> Result<&'a str, CredentialError> {
        if config.auth_token_ref.is_none() {
            return Ok(&config.auth_token);
        }
        if !config.auth_token.is_empty()
            || self.reference.as_ref() != config.auth_token_ref.as_ref()
        {
            return Err(CredentialError::Unavailable);
        }
        self.secret
            .as_ref()
            .map(SecretValue::expose)
            .ok_or(CredentialError::Unavailable)
    }

    /// Resolve a configured peer's auth token without file/environment I/O.
    pub fn token_for_peer<'a>(
        &'a self,
        peer: &'a RemoteWrapperPeer,
    ) -> Result<&'a str, CredentialError> {
        let Some(reference) = &peer.auth_token_ref else {
            return Ok(&peer.auth_token);
        };
        if !peer.auth_token.is_empty() {
            return Err(CredentialError::Unavailable);
        }
        self.peer_secrets
            .get(&peer.wrapper_id)
            .filter(|(stored_ref, _)| stored_ref == reference)
            .map(|(_, secret)| secret.expose())
            .ok_or(CredentialError::Unavailable)
    }
}

#[derive(Clone)]
pub struct WrapperCredentialState(Arc<RwLock<Arc<PreparedWrapperCredentials>>>);

impl std::fmt::Debug for WrapperCredentialState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WrapperCredentialState([REDACTED])")
    }
}

impl WrapperCredentialState {
    pub fn new(prepared: PreparedWrapperCredentials) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(prepared))))
    }
    pub fn locked() -> Self {
        Self::new(PreparedWrapperCredentials::locked())
    }
    pub fn snapshot(&self) -> Arc<PreparedWrapperCredentials> {
        self.0
            .read()
            .map(|value| value.clone())
            .unwrap_or_else(|_| Arc::new(PreparedWrapperCredentials::locked()))
    }
    /// Caller holds the paired config write guard.
    pub fn apply_snapshot(&self, prepared: Arc<PreparedWrapperCredentials>) {
        *self.0.write().unwrap_or_else(|error| error.into_inner()) = prepared;
    }
}
