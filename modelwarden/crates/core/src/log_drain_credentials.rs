//! Config-admitted log-drain credentials. Lookups never read external sources.
use crate::{
    config::{LogDrainConfig, LogDrainKind, ModelWardenConfig},
    credentials::{
        CredentialError, SecretReference, SecretValue, resolve_secret_reference_sync,
        validate_secret_reference,
    },
};
use serde::{Deserialize, Serialize};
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
}

struct PreparedDrain {
    manifest: Manifest,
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
                    Arc::new(prepare_drain(drain, manifest, &mut sources, None, None)),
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
                        old.manifest.kind == manifest.kind && old.manifest.active && manifest.active
                    });
                    let retained =
                        old.and_then(|old| old.values.as_ref().ok().and_then(Option::as_ref));
                    let value = prepare_drain(drain, manifest, &mut sources, retained, selected);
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
    reload: Option<&Reload>,
) -> PreparedDrain {
    let values = (|| {
        if !manifest.valid {
            return Err(CredentialError::InvalidReference);
        }
        if !manifest.active {
            return Ok(None);
        }
        let mut values = HashMap::new();
        for reference in manifest.refs.references() {
            let refresh = reload.is_some_and(|reload| {
                reload
                    .reference
                    .as_ref()
                    .is_none_or(|selected| selected == reference)
            });
            if !refresh && let Some(old) = retained.and_then(|values| values.get(reference)) {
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
    PreparedDrain { manifest, values }
}
