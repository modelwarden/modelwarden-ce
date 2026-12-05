//! Inline bindings sharing an explicit source share one admitted value. No
//! source metadata or recovered key is serialized from this runtime store.
use super::*;
use std::collections::HashSet;

#[derive(Default)]
pub(super) struct InlineCredentials {
    sources: HashMap<SecretReference, Arc<Result<SecretValue, CredentialError>>>,
}

pub(super) fn references(config: &ModelWardenConfig) -> HashSet<SecretReference> {
    config
        .route
        .values()
        .flatten()
        .filter_map(|provider| {
            (provider.validate_key_reference().is_ok()
                && provider.auth_style != Some(ProviderAuthStyle::None))
            .then(|| provider.api_key_ref.clone())
            .flatten()
        })
        .chain(config.judge.provider_chain.iter().filter_map(|provider| {
            provider
                .validate_key_reference()
                .is_ok()
                .then(|| provider.api_key_ref.clone())
                .flatten()
        }))
        .collect()
}

pub(super) fn validate(config: &ModelWardenConfig) -> Result<(), CredentialError> {
    for provider in config.route.values().flatten() {
        provider.validate_key_reference()?;
    }
    for provider in &config.judge.provider_chain {
        provider.validate_key_reference()?;
    }
    Ok(())
}

impl InlineCredentials {
    pub(super) fn matches(&self, references: &HashSet<SecretReference>) -> bool {
        self.sources.len() == references.len()
            && references
                .iter()
                .all(|reference| self.sources.contains_key(reference))
    }

    pub(super) fn initial(
        references: HashSet<SecretReference>,
        resolved: &mut HashMap<SecretReference, Result<SecretValue, CredentialError>>,
    ) -> Self {
        Self {
            sources: references
                .into_iter()
                .map(|reference| {
                    let result = resolved
                        .entry(reference.clone())
                        .or_insert_with(|| resolve_secret_reference_sync(&reference))
                        .clone();
                    (reference, Arc::new(result))
                })
                .collect(),
        }
    }

    pub(super) fn updated(
        &self,
        references: HashSet<SecretReference>,
        reload: Option<&SecretReference>,
        resolved: &mut HashMap<SecretReference, Result<SecretValue, CredentialError>>,
    ) -> Result<Self, CredentialError> {
        let mut sources = HashMap::new();
        for reference in references {
            let value = if let Some(value) = self.sources.get(&reference)
                && reload != Some(&reference)
            {
                value.clone()
            } else {
                let value = resolved
                    .entry(reference.clone())
                    .or_insert_with(|| resolve_secret_reference_sync(&reference))
                    .clone()?;
                Arc::new(Ok(value))
            };
            sources.insert(reference, value);
        }
        Ok(Self { sources })
    }

    pub(super) fn value(&self, reference: &SecretReference) -> Result<&str, CredentialError> {
        self.sources
            .get(reference)
            .ok_or(CredentialError::Unavailable)?
            .as_ref()
            .as_ref()
            .map(SecretValue::expose)
            .map_err(|error| *error)
    }

    pub(super) fn ensure_ready(&self, config: &ModelWardenConfig) -> Result<(), CredentialError> {
        validate(config)?;
        if !self.matches(&references(config)) {
            return Err(CredentialError::Unavailable);
        }
        for reference in self.sources.keys() {
            self.value(reference)?;
        }
        Ok(())
    }
}
