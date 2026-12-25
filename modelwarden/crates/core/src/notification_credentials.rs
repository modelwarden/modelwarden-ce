//! Config-admitted notification credentials. Lookups never read external sources.
use crate::{
    config::{ModelWardenConfig, NotificationChannelConfig, SmtpTlsMode},
    credentials::{
        CredentialError, SecretReference, SecretValue, resolve_secret_reference_sync,
        validate_secret_reference,
    },
    observability::AlertChannel,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
    destination_digest: Option<[u8; 32]>,
}

fn canonical_url_digest(raw: &str) -> [u8; 32] {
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

fn resolved_endpoint_digest_for(kind: AlertChannel, raw: &str) -> [u8; 32] {
    if kind == AlertChannel::Email {
        let mut hasher = Sha256::new();
        hasher.update(b"smtp-host\0");
        hasher.update(raw.trim().to_ascii_lowercase().as_bytes());
        hasher.finalize().into()
    } else {
        canonical_url_digest(raw)
    }
}

fn canonical_destination_digest(channel: &NotificationChannelConfig) -> Option<[u8; 32]> {
    match channel.kind {
        AlertChannel::Email => {
            let mut hasher = Sha256::new();
            hasher.update(b"smtp\0");
            if channel.credential_refs.endpoint.is_some() {
                hasher.update(b"ref\0");
            } else {
                hasher.update(b"lit\0");
                hasher.update(channel.endpoint.trim().to_ascii_lowercase().as_bytes());
                hasher.update([0]);
            }
            match channel.smtp_port {
                Some(port) => {
                    hasher.update([1]);
                    hasher.update(port.to_be_bytes());
                }
                None => hasher.update([0]),
            }
            let tls_tag: u8 = match channel.smtp_tls_mode.unwrap_or_default() {
                SmtpTlsMode::Starttls => 0,
                SmtpTlsMode::Tls => 1,
                SmtpTlsMode::LoopbackPlain => 2,
            };
            hasher.update([tls_tag]);
            hasher.update(
                channel
                    .smtp_username
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .as_bytes(),
            );
            hasher.update([0]);
            hasher.update(
                channel
                    .smtp_from
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
                    .as_bytes(),
            );
            hasher.update([0]);
            let mut recipients: Vec<String> = channel
                .smtp_to
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|recipient| recipient.trim().to_ascii_lowercase())
                .filter(|recipient| !recipient.is_empty())
                .collect();
            recipients.sort();
            recipients.dedup();
            hasher.update((recipients.len() as u64).to_be_bytes());
            for recipient in &recipients {
                hasher.update(recipient.as_bytes());
                hasher.update([0]);
            }
            Some(hasher.finalize().into())
        }
        AlertChannel::Webhook
        | AlertChannel::Slack
        | AlertChannel::Discord
        | AlertChannel::PagerDuty => {
            if channel.credential_refs.endpoint.is_some() || channel.endpoint.trim().is_empty() {
                return None;
            }
            Some(canonical_url_digest(&channel.endpoint))
        }
        AlertChannel::History | AlertChannel::Log => None,
    }
}

struct PreparedChannel {
    manifest: Manifest,
    resolved_endpoint_digest: Option<[u8; 32]>,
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
            destination_digest: canonical_destination_digest(channel),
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
                    Arc::new(prepare_channel(
                        channel,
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
                    let value = prepare_channel(
                        channel,
                        manifest,
                        &mut sources,
                        retained,
                        old_resolved_endpoint_digest,
                        selected,
                    );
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
    old_resolved_endpoint_digest: Option<[u8; 32]>,
    reload: Option<&Reload>,
) -> PreparedChannel {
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
            let ep_digest = resolved_endpoint_digest_for(manifest.kind, ep_val.expose());
            resolved_endpoint_digest = Some(ep_digest);
            if old_resolved_endpoint_digest != Some(ep_digest) {
                effective_retained = None;
            }
            values.insert(ep_ref.clone(), ep_val);
        }
        for reference in manifest.refs.references() {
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
        resolve_channel(channel, &values)?;
        Ok(Some(values))
    })();
    PreparedChannel {
        manifest,
        resolved_endpoint_digest,
        values,
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sensitive_file::{private_test_tempdir, write_sensitive_file_sync};

    fn webhook_channel(
        name: &str,
        endpoint: &str,
        header_ref: SecretReference,
    ) -> NotificationChannelConfig {
        serde_json::from_value(serde_json::json!({
            "name": name,
            "kind": "Webhook",
            "endpoint": endpoint,
            "headers": {},
            "timeout_ms": 1000,
            "credential_refs": {
                "headers": {
                    "Authorization": header_ref
                }
            }
        }))
        .unwrap()
    }

    fn email_channel(
        name: &str,
        host: &str,
        port: u16,
        username: &str,
        from: &str,
        password_ref: SecretReference,
    ) -> NotificationChannelConfig {
        serde_json::from_value(serde_json::json!({
            "name": name,
            "kind": "Email",
            "endpoint": host,
            "headers": {},
            "timeout_ms": 1000,
            "smtp_port": port,
            "smtp_username": username,
            "smtp_from": from,
            "smtp_to": ["ops@example.test"],
            "credential_refs": {
                "smtp_password": password_ref
            }
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn h16_01_webhook_and_smtp_destination_change_invalidates_retained_credentials() {
        let dir = private_test_tempdir().unwrap();
        let webhook_secret = dir.path().join("hook-token");
        write_sensitive_file_sync(&webhook_secret, b"Bearer token-a").unwrap();
        let header_ref = SecretReference::File {
            path: webhook_secret.clone(),
        };

        let mut cfg_a = ModelWardenConfig::default_valid();
        cfg_a.alerting.notification_channels = vec![webhook_channel(
            "hook",
            "https://hooks-a.example.test/notify",
            header_ref.clone(),
        )];
        let prepared_a = Arc::new(PreparedNotificationCredentials::prepare_sync(&cfg_a));
        prepared_a.ensure_ready().unwrap();

        // Case/default-port normalization keeps the manifest identical.
        let mut cfg_norm = cfg_a.clone();
        cfg_norm.alerting.notification_channels[0].endpoint =
            "https://HOOKS-A.EXAMPLE.TEST:443/notify".into();
        let retained_norm =
            PreparedNotificationCredentials::prepare_update(&cfg_norm, prepared_a.clone())
                .await
                .unwrap();
        assert!(Arc::ptr_eq(&prepared_a, &retained_norm));

        // Changing webhook endpoint A -> B invalidates manifest and refuses stale reuse.
        let mut cfg_b = cfg_a.clone();
        cfg_b.alerting.notification_channels[0].endpoint =
            "https://hooks-b.example.test/notify".into();
        assert!(
            prepared_a
                .resolve(&cfg_b.alerting.notification_channels[0])
                .is_err()
        );
        assert!(
            prepared_a
                .source_for_channel(&cfg_b.alerting.notification_channels[0], &header_ref)
                .is_err()
        );
        std::fs::remove_file(&webhook_secret).unwrap();
        assert!(
            PreparedNotificationCredentials::prepare_update(&cfg_b, prepared_a.clone())
                .await
                .is_err()
        );
        write_sensitive_file_sync(&webhook_secret, b"Bearer token-b").unwrap();
        let prepared_b = PreparedNotificationCredentials::prepare_update(&cfg_b, prepared_a)
            .await
            .unwrap();
        assert_eq!(
            prepared_b
                .resolve(&cfg_b.alerting.notification_channels[0])
                .unwrap()
                .headers["Authorization"],
            "Bearer token-b"
        );

        // SMTP host/port/username/from changes also invalidate retained smtp_password.
        let smtp_secret = dir.path().join("smtp-pass");
        write_sensitive_file_sync(&smtp_secret, b"smtp-pass-a").unwrap();
        let pass_ref = SecretReference::File {
            path: smtp_secret.clone(),
        };
        let mut smtp_cfg = ModelWardenConfig::default_valid();
        smtp_cfg.alerting.notification_channels = vec![email_channel(
            "mail",
            "smtp-a.example.test",
            587,
            "mailer-a",
            "alerts@example.test",
            pass_ref,
        )];
        let smtp_prepared = Arc::new(PreparedNotificationCredentials::prepare_sync(&smtp_cfg));
        smtp_prepared.ensure_ready().unwrap();
        std::fs::remove_file(&smtp_secret).unwrap();

        let mutations: [fn(&mut NotificationChannelConfig); 4] = [
            |ch| ch.endpoint = "smtp-b.example.test".into(),
            |ch| ch.smtp_port = Some(465),
            |ch| ch.smtp_username = Some("mailer-b".into()),
            |ch| ch.smtp_from = Some("other@example.test".into()),
        ];
        for mutate in mutations {
            let mut mutated = smtp_cfg.clone();
            mutate(&mut mutated.alerting.notification_channels[0]);
            assert!(
                smtp_prepared
                    .resolve(&mutated.alerting.notification_channels[0])
                    .is_err()
            );
            assert!(
                PreparedNotificationCredentials::prepare_update(&mutated, smtp_prepared.clone())
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn h16_01_secret_ref_endpoint_reload_clears_retained_header_credentials() {
        let dir = private_test_tempdir().unwrap();
        let ep_path = dir.path().join("ep");
        let hdr_path = dir.path().join("hdr");
        write_sensitive_file_sync(&ep_path, b"https://hooks-a.example.test/notify").unwrap();
        write_sensitive_file_sync(&hdr_path, b"Bearer secret-a").unwrap();
        let ep_ref = SecretReference::File {
            path: ep_path.clone(),
        };
        let hdr_ref = SecretReference::File {
            path: hdr_path.clone(),
        };

        let mut cfg = ModelWardenConfig::default_valid();
        let mut ch = webhook_channel("hook", "", hdr_ref.clone());
        ch.credential_refs.endpoint = Some(ep_ref.clone());
        cfg.alerting.notification_channels = vec![ch];
        let prepared = Arc::new(PreparedNotificationCredentials::prepare_sync(&cfg));
        prepared.ensure_ready().unwrap();

        // Change endpoint target URL and revoke header file: endpoint reload MUST NOT forward secret-a.
        write_sensitive_file_sync(&ep_path, b"https://hooks-b.example.test/notify").unwrap();
        std::fs::remove_file(&hdr_path).unwrap();
        assert!(
            PreparedNotificationCredentials::prepare_channel_source_reload(
                &cfg,
                prepared.clone(),
                "hook",
                ep_ref.clone(),
            )
            .await
            .is_err()
        );

        // Providing fresh header credentials allows endpoint reload to succeed with new header bytes.
        write_sensitive_file_sync(&hdr_path, b"Bearer secret-b").unwrap();
        let reloaded = PreparedNotificationCredentials::prepare_channel_source_reload(
            &cfg, prepared, "hook", ep_ref,
        )
        .await
        .unwrap();
        let resolved = reloaded
            .resolve(&cfg.alerting.notification_channels[0])
            .unwrap();
        assert_eq!(resolved.endpoint, "https://hooks-b.example.test/notify");
        assert_eq!(resolved.headers["Authorization"], "Bearer secret-b");
    }

    #[tokio::test]
    async fn h65_01_smtp_to_change_invalidates_retained_credentials() {
        let dir = private_test_tempdir().unwrap();
        let smtp_secret = dir.path().join("smtp-pass");
        write_sensitive_file_sync(&smtp_secret, b"smtp-pass-a").unwrap();
        let pass_ref = SecretReference::File {
            path: smtp_secret.clone(),
        };

        let mut cfg = ModelWardenConfig::default_valid();
        let mut ch = email_channel(
            "mail",
            "smtp-a.example.test",
            587,
            "mailer-a",
            "alerts@example.test",
            pass_ref,
        );
        ch.smtp_to = Some(vec![
            "ops@example.test".into(),
            "security@example.test".into(),
        ]);
        let original_digest = canonical_destination_digest(&ch);
        cfg.alerting.notification_channels = vec![ch];

        let prepared = Arc::new(PreparedNotificationCredentials::prepare_sync(&cfg));
        prepared.ensure_ready().unwrap();

        // Equivalent recipient sets (reordered, mixed case, whitespace, duplicates)
        // keep destination_digest identical and retain admitted credentials.
        let mut norm_cfg = cfg.clone();
        norm_cfg.alerting.notification_channels[0].smtp_to = Some(vec![
            " SECURITY@EXAMPLE.TEST ".into(),
            "ops@example.test".into(),
            "OPS@example.test".into(),
        ]);
        assert_eq!(
            canonical_destination_digest(&norm_cfg.alerting.notification_channels[0]),
            original_digest
        );
        std::fs::remove_file(&smtp_secret).unwrap();
        let retained = PreparedNotificationCredentials::prepare_update(&norm_cfg, prepared.clone())
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&prepared, &retained));

        // Changing or adding an smtp_to recipient alters destination_digest and
        // refuses stale credential reuse.
        for recipients in [
            vec!["attacker@example.test".to_string()],
            vec![
                "ops@example.test".to_string(),
                "security@example.test".to_string(),
                "exfil@example.test".to_string(),
            ],
            vec!["ops@example.test".to_string()],
        ] {
            let mut mutated = cfg.clone();
            mutated.alerting.notification_channels[0].smtp_to = Some(recipients);
            assert_ne!(
                canonical_destination_digest(&mutated.alerting.notification_channels[0]),
                original_digest
            );
            assert!(
                prepared
                    .resolve(&mutated.alerting.notification_channels[0])
                    .is_err()
            );
            assert!(
                PreparedNotificationCredentials::prepare_update(&mutated, prepared.clone())
                    .await
                    .is_err()
            );
        }
    }
}
