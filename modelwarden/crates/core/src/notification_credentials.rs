//! Config-admitted notification credentials. Lookups never read external sources.
use crate::{
    config::{ModelWardenConfig, NotificationChannelConfig},
    credentials::{
        CredentialError, SecretReference, SecretValue, resolve_secret_reference_sync,
        validate_secret_reference,
    },
    observability::AlertChannel,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    sync::{Arc, RwLock},
};

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationCredentialReferences {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<SecretReference>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, SecretReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_password: Option<SecretReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_key: Option<SecretReference>,
}

impl fmt::Debug for NotificationCredentialReferences {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NotificationCredentialReferences([REDACTED])")
    }
}

impl NotificationCredentialReferences {
    pub fn redacted(&self) -> Self {
        let mut value = self.clone();
        for reference in value
            .endpoint
            .iter_mut()
            .chain(value.headers.values_mut())
            .chain(value.smtp_password.iter_mut())
            .chain(value.routing_key.iter_mut())
        {
            match reference {
                SecretReference::File { path } => *path = "<redacted>".into(),
                SecretReference::Environment { name } => *name = "<redacted>".into(),
            }
        }
        value
    }

    pub fn is_empty(&self) -> bool {
        self.endpoint.is_none()
            && self.headers.is_empty()
            && self.smtp_password.is_none()
            && self.routing_key.is_none()
    }

    fn references(&self) -> impl Iterator<Item = &SecretReference> {
        self.endpoint
            .iter()
            .chain(self.headers.values())
            .chain(self.smtp_password.iter())
            .chain(self.routing_key.iter())
    }
}

impl NotificationChannelConfig {
    pub fn validate_credential_references(&self) -> Result<(), CredentialError> {
        let refs = &self.credential_refs;
        if (refs.endpoint.is_some() && !self.endpoint.is_empty())
            || (refs.smtp_password.is_some()
                && self.smtp_password.as_ref().is_some_and(|v| !v.is_empty()))
            || (refs.routing_key.is_some()
                && self.routing_key.as_ref().is_some_and(|v| !v.is_empty()))
            || (refs.smtp_password.is_some() && self.kind != AlertChannel::Email)
            || (refs.routing_key.is_some() && self.kind != AlertChannel::PagerDuty)
            || (!refs.headers.is_empty()
                && !matches!(
                    self.kind,
                    AlertChannel::Webhook
                        | AlertChannel::Slack
                        | AlertChannel::Discord
                        | AlertChannel::PagerDuty
                ))
        {
            return Err(CredentialError::InvalidReference);
        }
        let mut headers: HashSet<_> = self
            .headers
            .keys()
            .map(|key| key.to_ascii_lowercase())
            .collect();
        for name in refs.headers.keys() {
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
    refs: NotificationCredentialReferences,
    kind: AlertChannel,
    active: bool,
    valid: bool,
}

struct PreparedChannel {
    manifest: Manifest,
    values: Result<Option<HashMap<SecretReference, SecretValue>>, CredentialError>,
}

struct Reload {
    channel: String,
    reference: Option<SecretReference>,
}

pub struct PreparedNotificationCredentials {
    channels: BTreeMap<String, Arc<PreparedChannel>>,
    revision: String,
}

impl fmt::Debug for PreparedNotificationCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreparedNotificationCredentials([REDACTED])")
    }
}

impl PreparedNotificationCredentials {
    pub fn locked() -> Self {
        Self {
            channels: BTreeMap::new(),
            revision: uuid::Uuid::new_v4().to_string(),
        }
    }

    pub fn revision(&self) -> &str {
        &self.revision
    }

    pub fn ensure_ready(&self) -> Result<(), CredentialError> {
        for channel in self
            .channels
            .values()
            .filter(|channel| channel.manifest.active)
        {
            channel.values.as_ref().map_err(|error| *error)?;
        }
        Ok(())
    }

    fn manifest(channel: &NotificationChannelConfig, enabled: bool) -> Manifest {
        Manifest {
            refs: channel.credential_refs.clone(),
            kind: channel.kind,
            active: enabled
                && channel.enabled
                && !matches!(channel.kind, AlertChannel::History | AlertChannel::Log),
            valid: channel.validate_credential_references().is_ok(),
        }
    }

    /// Startup isolates an unavailable channel; other channels remain usable.
    pub fn prepare_sync(config: &ModelWardenConfig) -> Self {
        let mut sources = HashMap::new();
        let channels = config
            .alerting
            .notification_channels
            .iter()
            .filter(|c| !c.credential_refs.is_empty())
            .map(|channel| {
                let manifest = Self::manifest(channel, config.alerting.enabled);
                (
                    channel.name.clone(),
                    Arc::new(prepare_channel(channel, manifest, &mut sources, None, None)),
                )
            })
            .collect();
        Self {
            channels,
            revision: uuid::Uuid::new_v4().to_string(),
        }
    }

    pub async fn prepare_update(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
    ) -> Result<Arc<Self>, CredentialError> {
        Self::prepare_selected(config, previous, None).await
    }

    pub async fn prepare_channel_reload(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
        name: &str,
    ) -> Result<Arc<Self>, CredentialError> {
        Self::prepare_selected(
            config,
            previous,
            Some(Reload {
                channel: name.to_owned(),
                reference: None,
            }),
        )
        .await
    }

    /// Explicitly refresh one selected source while retaining the channel's
    /// other admitted sources, even if their external files have disappeared.
    pub async fn prepare_channel_source_reload(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
        name: &str,
        reference: SecretReference,
    ) -> Result<Arc<Self>, CredentialError> {
        Self::prepare_selected(
            config,
            previous,
            Some(Reload {
                channel: name.to_owned(),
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
        let enabled = config.alerting.enabled;
        let channels = config.alerting.notification_channels.clone();
        tokio::task::spawn_blocking(move || {
            if let Some(reload) = &reload
                && !channels.iter().any(|channel| {
                    channel.name == reload.channel
                        && !channel.credential_refs.is_empty()
                        && Self::manifest(channel, enabled).active
                        && reload.reference.as_ref().is_none_or(|reference| {
                            channel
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
            for channel in channels.iter().filter(|c| !c.credential_refs.is_empty()) {
                let manifest = Self::manifest(channel, enabled);
                let selected = reload
                    .as_ref()
                    .filter(|reload| reload.channel == channel.name);
                let value = if let Some(old) = previous.channels.get(&channel.name)
                    && old.manifest == manifest
                    && selected.is_none()
                {
                    old.clone()
                } else {
                    let old = previous.channels.get(&channel.name).filter(|old| {
                        old.manifest.kind == manifest.kind && old.manifest.active && manifest.active
                    });
                    let retained =
                        old.and_then(|old| old.values.as_ref().ok().and_then(Option::as_ref));
                    let value =
                        prepare_channel(channel, manifest, &mut sources, retained, selected);
                    value.values.as_ref().map_err(|error| *error)?;
                    Arc::new(value)
                };
                prepared.insert(channel.name.clone(), value);
            }
            if prepared.len() == previous.channels.len()
                && prepared.iter().all(|(name, value)| {
                    previous
                        .channels
                        .get(name)
                        .is_some_and(|old| Arc::ptr_eq(old, value))
                })
            {
                return Ok(previous);
            }
            Ok(Arc::new(Self {
                channels: prepared,
                revision: uuid::Uuid::new_v4().to_string(),
            }))
        })
        .await
        .map_err(|_| CredentialError::Unavailable)?
    }

    /// Runtime-only result for constructing a sender; never publish or serialize
    /// this value as configuration. Capture this snapshot with its config guard.
    pub fn resolve(
        &self,
        channel: &NotificationChannelConfig,
    ) -> Result<NotificationChannelConfig, CredentialError> {
        channel.validate_credential_references()?;
        if channel.credential_refs.is_empty() {
            return Ok(channel.clone());
        }
        let prepared = self
            .channels
            .get(&channel.name)
            .ok_or(CredentialError::Unavailable)?;
        if !prepared.manifest.active || prepared.manifest != Self::manifest(channel, true) {
            return Err(CredentialError::Unavailable);
        }
        resolve_channel(
            channel,
            prepared
                .values
                .as_ref()
                .map_err(|error| *error)?
                .as_ref()
                .ok_or(CredentialError::Unavailable)?,
        )
    }

    /// Return only previously admitted bytes for protected rollback. No I/O.
    pub fn source_for_channel(
        &self,
        channel: &NotificationChannelConfig,
        reference: &SecretReference,
    ) -> Result<SecretValue, CredentialError> {
        let prepared = self
            .channels
            .get(&channel.name)
            .ok_or(CredentialError::Unavailable)?;
        if !prepared.manifest.active || prepared.manifest != Self::manifest(channel, true) {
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

fn resolve_channel(
    channel: &NotificationChannelConfig,
    values: &HashMap<SecretReference, SecretValue>,
) -> Result<NotificationChannelConfig, CredentialError> {
    let get = |reference: &SecretReference| {
        values
            .get(reference)
            .map(|value| value.expose().to_owned())
            .ok_or(CredentialError::Unavailable)
    };
    let refs = &channel.credential_refs;
    let mut resolved = channel.clone();
    if let Some(reference) = &refs.endpoint {
        resolved.endpoint = get(reference)?;
    }
    if let Some(reference) = &refs.smtp_password {
        resolved.smtp_password = Some(get(reference)?);
    }
    if let Some(reference) = &refs.routing_key {
        resolved.routing_key = Some(get(reference)?);
    }
    for (name, reference) in &refs.headers {
        resolved.headers.insert(name.clone(), get(reference)?);
    }
    resolved.credential_refs = NotificationCredentialReferences::default();
    let mut errors = Vec::new();
    crate::config::validate_alerting_config(std::slice::from_ref(&resolved), &mut errors);
    if !errors.is_empty() {
        return Err(CredentialError::InvalidSecret);
    }
    for (name, value) in &resolved.headers {
        if reqwest::header::HeaderName::from_bytes(name.as_bytes()).is_err()
            || reqwest::header::HeaderValue::from_str(value).is_err()
        {
            return Err(CredentialError::InvalidSecret);
        }
    }
    Ok(resolved)
}

fn prepare_channel(
    channel: &NotificationChannelConfig,
    manifest: Manifest,
    sources: &mut HashMap<SecretReference, Result<SecretValue, CredentialError>>,
    retained: Option<&HashMap<SecretReference, SecretValue>>,
    reload: Option<&Reload>,
) -> PreparedChannel {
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
        resolve_channel(channel, &values)?;
        Ok(Some(values))
    })();
    PreparedChannel { manifest, values }
}

#[derive(Clone)]
pub struct NotificationCredentialState(Arc<RwLock<Arc<PreparedNotificationCredentials>>>);

impl NotificationCredentialState {
    pub fn new(prepared: PreparedNotificationCredentials) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(prepared))))
    }
    pub fn locked() -> Self {
        Self::new(PreparedNotificationCredentials::locked())
    }
    pub fn snapshot(&self) -> Arc<PreparedNotificationCredentials> {
        self.0
            .read()
            .map(|value| value.clone())
            .unwrap_or_else(|_| Arc::new(PreparedNotificationCredentials::locked()))
    }
    /// Caller holds the paired configuration write guard.
    pub fn apply_snapshot(&self, prepared: Arc<PreparedNotificationCredentials>) {
        *self.0.write().unwrap_or_else(|error| error.into_inner()) = prepared;
    }
}

impl fmt::Debug for NotificationCredentialState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NotificationCredentialState([REDACTED])")
    }
}
