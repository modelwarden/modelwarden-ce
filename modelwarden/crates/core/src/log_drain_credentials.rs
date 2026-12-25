//! Config-admitted log-drain credentials. Lookups never read external sources.
use crate::{
    config::{LogDrainConfig, LogDrainKind, ModelWardenConfig},
    credentials::{
        CredentialError, SecretReference, SecretValue, resolve_secret_reference_sync,
        validate_secret_reference,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    sync::Arc,
};

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogDrainCredentialReferences {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<SecretReference>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, SecretReference>,
}

impl fmt::Debug for LogDrainCredentialReferences {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogDrainCredentialReferences([REDACTED])")
    }
}

impl LogDrainCredentialReferences {
    pub fn redacted(&self) -> Self {
        let mut value = self.clone();
        for reference in value.endpoint.iter_mut().chain(value.headers.values_mut()) {
            match reference {
                SecretReference::File { path } => *path = "<redacted>".into(),
                SecretReference::Environment { name } => *name = "<redacted>".into(),
            }
        }
        value
    }

    pub fn is_empty(&self) -> bool {
        self.endpoint.is_none() && self.headers.is_empty()
    }

    fn references(&self) -> impl Iterator<Item = &SecretReference> {
        self.endpoint.iter().chain(self.headers.values())
    }
}

impl LogDrainConfig {
    pub fn validate_credential_references(&self) -> Result<(), CredentialError> {
        let refs = &self.credential_refs;
        if self.kind != LogDrainKind::Http {
            return if refs.is_empty() {
                Ok(())
            } else {
                Err(CredentialError::InvalidReference)
            };
        }
        if refs.endpoint.is_some() && !self.endpoint.is_empty() {
            return Err(CredentialError::InvalidReference);
        }
        let mut headers = HashSet::new();
        for name in self.headers.keys().chain(refs.headers.keys()) {
            if reqwest::header::HeaderName::from_bytes(name.as_bytes()).is_err()
                || !headers.insert(name.to_ascii_lowercase())
            {
                return Err(CredentialError::InvalidReference);
            }
        }
        for reference in refs.references() {
            validate_secret_reference(reference)?;
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Manifest {
    refs: LogDrainCredentialReferences,
    kind: LogDrainKind,
    active: bool,
    valid: bool,
    destination_digest: Option<[u8; 32]>,
}

fn canonical_endpoint_digest(raw: &str) -> [u8; 32] {
    let trimmed = raw.trim();
    let mut hasher = Sha256::new();
    if let Ok(url) = reqwest::Url::parse(trimmed) {
        hasher.update(b"url\0");
        hasher.update(url.scheme().to_ascii_lowercase().as_bytes());
        hasher.update([0]);
        if !url.username().is_empty() || url.password().is_some() {
            hasher.update(url.username().as_bytes());
            hasher.update([b':']);
            hasher.update(url.password().unwrap_or("").as_bytes());
        }
        hasher.update([0]);
        hasher.update(url.host_str().unwrap_or("").to_ascii_lowercase().as_bytes());
        hasher.update([0]);
        if let Some(port) = url.port_or_known_default() {
            hasher.update(port.to_be_bytes());
        }
        hasher.update([0]);
        hasher.update(url.path().as_bytes());
        hasher.update([0]);
        hasher.update(url.query().unwrap_or("").as_bytes());
    } else {
        hasher.update(b"raw\0");
        hasher.update(trimmed.as_bytes());
    }
    hasher.finalize().into()
}

fn canonical_destination_digest(drain: &LogDrainConfig) -> Option<[u8; 32]> {
    if drain.credential_refs.endpoint.is_some() || drain.endpoint.is_empty() {
        return None;
    }
    Some(canonical_endpoint_digest(&drain.endpoint))
}

struct PreparedDrain {
    manifest: Manifest,
    resolved_endpoint_digest: Option<[u8; 32]>,
    values: Result<Option<HashMap<SecretReference, SecretValue>>, CredentialError>,
}

struct Reload {
    drain: String,
    reference: Option<SecretReference>,
}

pub struct PreparedLogDrainCredentials {
    drains: BTreeMap<String, Arc<PreparedDrain>>,
    revision: String,
}

impl fmt::Debug for PreparedLogDrainCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreparedLogDrainCredentials([REDACTED])")
    }
}

impl PreparedLogDrainCredentials {
    pub fn locked() -> Self {
        Self {
            drains: BTreeMap::new(),
            revision: uuid::Uuid::new_v4().to_string(),
        }
    }

    pub fn revision(&self) -> &str {
        &self.revision
    }

    pub fn ensure_ready(&self) -> Result<(), CredentialError> {
        for drain in self.drains.values().filter(|drain| drain.manifest.active) {
            drain.values.as_ref().map_err(|error| *error)?;
        }
        Ok(())
    }

    fn manifest(drain: &LogDrainConfig) -> Manifest {
        Manifest {
            refs: drain.credential_refs.clone(),
            kind: drain.kind.clone(),
            active: drain.enabled && drain.kind == LogDrainKind::Http,
            valid: drain.validate_credential_references().is_ok(),
            destination_digest: canonical_destination_digest(drain),
        }
    }

    /// Startup isolates an unavailable drain; other drains remain usable.
    pub fn prepare_sync(config: &ModelWardenConfig) -> Self {
        let mut sources = HashMap::new();
        let drains = config
            .logging
            .drains
            .iter()
            .filter(|c| !c.credential_refs.is_empty())
            .map(|drain| {
                let manifest = Self::manifest(drain);
                (
                    drain.name.clone(),
                    Arc::new(prepare_drain(
                        drain,
                        manifest,
                        &mut sources,
                        None,
                        None,
                        None,
                    )),
                )
            })
            .collect();
        Self {
            drains,
            revision: uuid::Uuid::new_v4().to_string(),
        }
    }

    /// Keep only matching admitted sources while delivery is unentitled. No IO;
    /// removed or changed preferences cannot reuse another source's loaded value.
    pub fn retain_for(config: &ModelWardenConfig, previous: Arc<Self>) -> Arc<Self> {
        let drains: BTreeMap<_, _> = config
            .logging
            .drains
            .iter()
            .filter_map(|drain| {
                previous
                    .drains
                    .get(&drain.name)
                    .filter(|old| old.manifest == Self::manifest(drain))
                    .map(|old| (drain.name.clone(), old.clone()))
            })
            .collect();
        if drains.len() == previous.drains.len() {
            return previous;
        }
        Arc::new(Self {
            drains,
            revision: uuid::Uuid::new_v4().to_string(),
        })
    }

    pub async fn prepare_update(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
    ) -> Result<Arc<Self>, CredentialError> {
        Self::prepare_selected(config, previous, None).await
    }

    pub async fn prepare_drain_reload(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
        name: &str,
    ) -> Result<Arc<Self>, CredentialError> {
        Self::prepare_selected(
            config,
            previous,
            Some(Reload {
                drain: name.to_owned(),
                reference: None,
            }),
        )
        .await
    }

    /// Explicitly refresh one selected source while retaining the drain's
    /// other admitted sources, even if their external files have disappeared.
    pub async fn prepare_drain_source_reload(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
        name: &str,
        reference: SecretReference,
    ) -> Result<Arc<Self>, CredentialError> {
        Self::prepare_selected(
            config,
            previous,
            Some(Reload {
                drain: name.to_owned(),
                reference: Some(reference),
            }),
        )
        .await
    }

    async fn prepare_selected(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
        reload: Option<Reload>,
    ) -> Result<Arc<Self>, CredentialError> {
        let drains = config.logging.drains.clone();
        tokio::task::spawn_blocking(move || {
            if let Some(reload) = &reload
                && !drains.iter().any(|drain| {
                    drain.name == reload.drain
                        && !drain.credential_refs.is_empty()
                        && Self::manifest(drain).active
                        && reload.reference.as_ref().is_none_or(|reference| {
                            drain
                                .credential_refs
                                .references()
                                .any(|item| item == reference)
                        })
                })
            {
                return Err(CredentialError::InvalidReference);
            }
            let mut prepared = BTreeMap::new();
            let mut sources = HashMap::new();
            for drain in drains.iter().filter(|c| !c.credential_refs.is_empty()) {
                let manifest = Self::manifest(drain);
                let selected = reload.as_ref().filter(|reload| reload.drain == drain.name);
                let value = if let Some(old) = previous.drains.get(&drain.name)
                    && old.manifest == manifest
                    && selected.is_none()
                {
                    old.clone()
                } else {
                    let old = previous.drains.get(&drain.name).filter(|old| {
                        old.manifest.kind == manifest.kind
                            && old.manifest.active
                            && manifest.active
                            && old.manifest.destination_digest == manifest.destination_digest
                            && old.manifest.refs.endpoint == manifest.refs.endpoint
                    });
                    let retained =
                        old.and_then(|old| old.values.as_ref().ok().and_then(Option::as_ref));
                    let old_resolved_endpoint_digest =
                        old.and_then(|old| old.resolved_endpoint_digest);
                    let value = prepare_drain(
                        drain,
                        manifest,
                        &mut sources,
                        retained,
                        old_resolved_endpoint_digest,
                        selected,
                    );
                    value.values.as_ref().map_err(|error| *error)?;
                    Arc::new(value)
                };
                prepared.insert(drain.name.clone(), value);
            }
            if prepared.len() == previous.drains.len()
                && prepared.iter().all(|(name, value)| {
                    previous
                        .drains
                        .get(name)
                        .is_some_and(|old| Arc::ptr_eq(old, value))
                })
            {
                return Ok(previous);
            }
            Ok(Arc::new(Self {
                drains: prepared,
                revision: uuid::Uuid::new_v4().to_string(),
            }))
        })
        .await
        .map_err(|_| CredentialError::Unavailable)?
    }

    /// Runtime-only result for constructing a sender; never publish or serialize
    /// this value as configuration. Capture this snapshot with its config guard.
    pub(crate) fn resolve_http(
        &self,
        drain: &LogDrainConfig,
    ) -> Result<HttpDestination, CredentialError> {
        drain.validate_credential_references()?;
        if drain.credential_refs.is_empty() {
            return resolve_http(drain, &HashMap::new());
        }
        let prepared = self
            .drains
            .get(&drain.name)
            .ok_or(CredentialError::Unavailable)?;
        if !prepared.manifest.active || prepared.manifest != Self::manifest(drain) {
            return Err(CredentialError::Unavailable);
        }
        resolve_http(
            drain,
            prepared
                .values
                .as_ref()
                .map_err(|error| *error)?
                .as_ref()
                .ok_or(CredentialError::Unavailable)?,
        )
    }

    /// Inspect admission readiness without exposing credentials or reading sources.
    pub fn drain_ready(&self, drain: &LogDrainConfig) -> Result<(), CredentialError> {
        self.resolve_http(drain).map(|_| ())
    }

    /// Return only previously admitted bytes for protected rollback. No I/O.
    pub fn source_for_drain(
        &self,
        drain: &LogDrainConfig,
        reference: &SecretReference,
    ) -> Result<SecretValue, CredentialError> {
        let prepared = self
            .drains
            .get(&drain.name)
            .ok_or(CredentialError::Unavailable)?;
        if !prepared.manifest.active || prepared.manifest != Self::manifest(drain) {
            return Err(CredentialError::Unavailable);
        }
        prepared
            .values
            .as_ref()
            .map_err(|error| *error)?
            .as_ref()
            .and_then(|values| values.get(reference))
            .cloned()
            .ok_or(CredentialError::Unavailable)
    }
}

fn resolve_http(
    drain: &LogDrainConfig,
    values: &HashMap<SecretReference, SecretValue>,
) -> Result<HttpDestination, CredentialError> {
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
    let get = |reference: &SecretReference| {
        values
            .get(reference)
            .map(SecretValue::expose)
            .ok_or(CredentialError::Unavailable)
    };
    let endpoint = if let Some(reference) = &drain.credential_refs.endpoint {
        get(reference)?
    } else {
        drain.endpoint.trim()
    };
    let endpoint = reqwest::Url::parse(endpoint).map_err(|_| CredentialError::InvalidSecret)?;
    if !matches!(endpoint.scheme(), "http" | "https") || endpoint.host().is_none() {
        return Err(CredentialError::InvalidSecret);
    }
    let mut headers = HeaderMap::new();
    for (name, value) in &drain.headers {
        let name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| CredentialError::InvalidSecret)?;
        let mut value = HeaderValue::from_str(value).map_err(|_| CredentialError::InvalidSecret)?;
        value.set_sensitive(true);
        headers.insert(name, value);
    }
    for (name, reference) in &drain.credential_refs.headers {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| CredentialError::InvalidReference)?;
        let mut value =
            HeaderValue::from_str(get(reference)?).map_err(|_| CredentialError::InvalidSecret)?;
        value.set_sensitive(true);
        headers.insert(name, value);
    }
    Ok(HttpDestination { endpoint, headers })
}

/// Opaque request-only destination; never serialized as configuration.
pub(crate) struct HttpDestination {
    pub(crate) endpoint: reqwest::Url,
    pub(crate) headers: reqwest::header::HeaderMap,
}

fn prepare_drain(
    drain: &LogDrainConfig,
    manifest: Manifest,
    sources: &mut HashMap<SecretReference, Result<SecretValue, CredentialError>>,
    retained: Option<&HashMap<SecretReference, SecretValue>>,
    old_resolved_endpoint_digest: Option<[u8; 32]>,
    reload: Option<&Reload>,
) -> PreparedDrain {
    let mut resolved_endpoint_digest = manifest.destination_digest;
    let values = (|| {
        if !manifest.valid {
            return Err(CredentialError::InvalidReference);
        }
        if !manifest.active {
            return Ok(None);
        }
        let mut effective_retained = retained;
        let mut values = HashMap::new();
        if let Some(ep_ref) = &manifest.refs.endpoint {
            let refresh_ep = reload.is_some_and(|reload| {
                reload
                    .reference
                    .as_ref()
                    .is_none_or(|selected| selected == ep_ref)
            });
            let ep_val = if !refresh_ep
                && let Some(old) = effective_retained.and_then(|values| values.get(ep_ref))
            {
                old.clone()
            } else {
                let value = sources
                    .entry(ep_ref.clone())
                    .or_insert_with(|| resolve_secret_reference_sync(ep_ref));
                value.as_ref().map_err(|error| *error)?.clone()
            };
            let ep_digest = canonical_endpoint_digest(ep_val.expose());
            resolved_endpoint_digest = Some(ep_digest);
            if old_resolved_endpoint_digest != Some(ep_digest) {
                effective_retained = None;
            }
            values.insert(ep_ref.clone(), ep_val);
        }
        for reference in manifest.refs.headers.values() {
            if values.contains_key(reference) {
                continue;
            }
            let refresh = reload.is_some_and(|reload| {
                reload
                    .reference
                    .as_ref()
                    .is_none_or(|selected| selected == reference)
            });
            if !refresh
                && let Some(old) = effective_retained.and_then(|values| values.get(reference))
            {
                values.insert(reference.clone(), old.clone());
                continue;
            }
            let value = sources
                .entry(reference.clone())
                .or_insert_with(|| resolve_secret_reference_sync(reference));
            values.insert(
                reference.clone(),
                value.as_ref().map_err(|error| *error)?.clone(),
            );
        }
        resolve_http(drain, &values)?;
        Ok(Some(values))
    })();
    PreparedDrain {
        manifest,
        resolved_endpoint_digest,
        values,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sensitive_file::{private_test_tempdir, write_sensitive_file_sync};

    fn http_drain(name: &str, endpoint: &str, header_ref: SecretReference) -> LogDrainConfig {
        serde_json::from_value(serde_json::json!({
            "name": name,
            "kind": "http",
            "endpoint": endpoint,
            "credential_refs": {
                "headers": {
                    "Authorization": header_ref
                }
            }
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn literal_destination_change_invalidates_manifest_and_forces_readmission() {
        let dir = private_test_tempdir().unwrap();
        let secret_path = dir.path().join("auth-token");
        write_sensitive_file_sync(&secret_path, b"Bearer token-a").unwrap();
        let header_ref = SecretReference::File {
            path: secret_path.clone(),
        };

        let mut cfg_a = ModelWardenConfig::default_valid();
        cfg_a.logging.drains = vec![http_drain(
            "d",
            "https://logs-a.invalid/ingest",
            header_ref.clone(),
        )];
        let prepared_a = Arc::new(PreparedLogDrainCredentials::prepare_sync(&cfg_a));
        assert!(prepared_a.drain_ready(&cfg_a.logging.drains[0]).is_ok());

        // Case/default-port normalization preserves the manifest.
        let mut cfg_norm = cfg_a.clone();
        cfg_norm.logging.drains[0].endpoint = "https://LOGS-A.INVALID:443/ingest".into();
        let retained_norm = PreparedLogDrainCredentials::retain_for(&cfg_norm, prepared_a.clone());
        assert!(Arc::ptr_eq(&prepared_a, &retained_norm));

        // Changing literal destination A -> B drops admission in retain_for,
        // resolve_http, source_for_drain, and refuses stale reuse in prepare_update.
        let mut cfg_b = cfg_a.clone();
        cfg_b.logging.drains[0].endpoint = "https://logs-b.invalid/ingest".into();
        let retained_b = PreparedLogDrainCredentials::retain_for(&cfg_b, prepared_a.clone());
        assert!(!Arc::ptr_eq(&prepared_a, &retained_b));
        assert!(prepared_a.resolve_http(&cfg_b.logging.drains[0]).is_err());
        assert!(
            prepared_a
                .source_for_drain(&cfg_b.logging.drains[0], &header_ref)
                .is_err()
        );

        // Removing the external source proves prepare_update does not reuse A's cached value.
        std::fs::remove_file(&secret_path).unwrap();
        assert!(
            PreparedLogDrainCredentials::prepare_update(&cfg_b, prepared_a.clone())
                .await
                .is_err()
        );

        // Supplying a fresh secret for B succeeds with re-admitted bytes.
        write_sensitive_file_sync(&secret_path, b"Bearer token-b").unwrap();
        let prepared_b = PreparedLogDrainCredentials::prepare_update(&cfg_b, prepared_a)
            .await
            .unwrap();
        assert_eq!(
            prepared_b
                .source_for_drain(&cfg_b.logging.drains[0], &header_ref)
                .unwrap()
                .expose(),
            "Bearer token-b"
        );
    }

    #[tokio::test]
    async fn h30_02_secret_ref_endpoint_change_or_reload_invalidates_retained_header_secrets() {
        let dir = private_test_tempdir().unwrap();
        let ep_a_path = dir.path().join("ep-a");
        let ep_b_path = dir.path().join("ep-b");
        let hdr_path = dir.path().join("auth-token");
        write_sensitive_file_sync(&ep_a_path, b"https://logs-a.example.test/ingest").unwrap();
        write_sensitive_file_sync(&ep_b_path, b"https://logs-b.example.test/ingest").unwrap();
        write_sensitive_file_sync(&hdr_path, b"Bearer token-a").unwrap();
        let ep_a_ref = SecretReference::File {
            path: ep_a_path.clone(),
        };
        let ep_b_ref = SecretReference::File {
            path: ep_b_path.clone(),
        };
        let hdr_ref = SecretReference::File {
            path: hdr_path.clone(),
        };

        let mut cfg = ModelWardenConfig::default_valid();
        let mut drain = http_drain("d", "", hdr_ref.clone());
        drain.credential_refs.endpoint = Some(ep_a_ref.clone());
        cfg.logging.drains = vec![drain];
        let prepared = Arc::new(PreparedLogDrainCredentials::prepare_sync(&cfg));
        assert!(prepared.drain_ready(&cfg.logging.drains[0]).is_ok());

        // Reloading the endpoint ref to the same canonical URL preserves retained header credentials.
        write_sensitive_file_sync(&ep_a_path, b"https://LOGS-A.EXAMPLE.TEST:443/ingest").unwrap();
        std::fs::remove_file(&hdr_path).unwrap();
        let same_dest = PreparedLogDrainCredentials::prepare_drain_source_reload(
            &cfg,
            prepared.clone(),
            "d",
            ep_a_ref.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            same_dest
                .source_for_drain(&cfg.logging.drains[0], &hdr_ref)
                .unwrap()
                .expose(),
            "Bearer token-a"
        );

        // Reloading the endpoint ref when its secret now resolves to a DIFFERENT host MUST clear
        // retained header credentials instead of forwarding token-a to logs-b.
        write_sensitive_file_sync(&ep_a_path, b"https://logs-b.example.test/ingest").unwrap();
        assert!(
            PreparedLogDrainCredentials::prepare_drain_source_reload(
                &cfg,
                same_dest.clone(),
                "d",
                ep_a_ref.clone(),
            )
            .await
            .is_err()
        );

        // Swapping to a different endpoint SecretReference also clears retained header credentials.
        let mut cfg_swapped = cfg.clone();
        cfg_swapped.logging.drains[0].credential_refs.endpoint = Some(ep_b_ref);
        assert!(
            PreparedLogDrainCredentials::prepare_update(&cfg_swapped, same_dest.clone())
                .await
                .is_err()
        );

        // Supplying a fresh header secret for the new destination succeeds with re-admitted bytes.
        write_sensitive_file_sync(&hdr_path, b"Bearer token-b").unwrap();
        let reloaded = PreparedLogDrainCredentials::prepare_drain_source_reload(
            &cfg, same_dest, "d", ep_a_ref,
        )
        .await
        .unwrap();
        assert_eq!(
            reloaded
                .source_for_drain(&cfg.logging.drains[0], &hdr_ref)
                .unwrap()
                .expose(),
            "Bearer token-b"
        );
    }
}
