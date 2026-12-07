//! Request-local Judge provider resolution (Community Edition — BYO only).

use mw_core::config::{
    JudgeLicenseProviderRef, ModelWardenConfig, ProviderAuthStyle, ProviderConfig,
};
use mw_core::provider_credentials::PreparedProviderCredentials;
use mw_core::types::ProviderAuthConfig;

pub(crate) type ResolvedJudgeChain = Vec<Result<ProviderConfig, String>>;

/// One-shot callers have no shared publisher. Admit sources once for the
/// complete operation, keeping missing accounts isolated and fail-closed.
/// Literal-only configurations require neither source I/O nor a blocking task.
pub(crate) async fn prepare_standalone_judge_credentials(
    config: &ModelWardenConfig,
) -> Option<PreparedProviderCredentials> {
    if !config
        .provider_accounts
        .values()
        .any(|account| account.uses_secret_references())
    {
        return None;
    }
    Some(
        PreparedProviderCredentials::prepare(config)
            .await
            .unwrap_or_else(|_| PreparedProviderCredentials::locked()),
    )
}

pub(crate) async fn resolve_standalone_judge_chain(
    config: &ModelWardenConfig,
) -> ResolvedJudgeChain {
    let credentials = prepare_standalone_judge_credentials(config).await;
    config
        .judge
        .retain_enabled_slots(resolve_judge_chain_with_credentials(
            config,
            credentials.as_ref(),
        ))
}

/// Resolve local references only from the admitted generation.
/// Licensed/managed judge providers are unavailable in Community Edition.
pub(crate) fn resolve_judge_chain_with_credentials(
    config: &ModelWardenConfig,
    credentials: Option<&PreparedProviderCredentials>,
) -> ResolvedJudgeChain {
    config.resolve_judge_chain_with_all_resolvers(
        resolve_license_provider,
        |reference| {
            let binding = ProviderConfig::reference(reference, 0);
            let provider = config.resolve_provider_metadata(&binding)?;
            if provider.auth_style == Some(ProviderAuthStyle::None)
                || matches!(provider.auth, Some(ProviderAuthConfig::OpenAiOAuth { .. }))
            {
                return config.resolve_provider_config(&binding);
            }
            match credentials {
                Some(credentials) => credentials.resolve_provider(config, &binding),
                None => config.resolve_provider_config(&binding),
            }
        },
        |provider| match credentials {
            Some(credentials) => credentials.resolve_manual_judge(config, provider),
            None => {
                let binding = provider.manual_provider().map_err(str::to_owned)?;
                config.resolve_provider_config(&binding)
            }
        },
    )
}

/// Resolve the chain used by one complete runtime evaluation.
pub(crate) fn resolve_runtime_judge_chain_with_credentials(
    config: &ModelWardenConfig,
    credentials: Option<&PreparedProviderCredentials>,
) -> ResolvedJudgeChain {
    config
        .judge
        .retain_enabled_slots(resolve_judge_chain_with_credentials(config, credentials))
}

fn resolve_license_provider(reference: &JudgeLicenseProviderRef) -> Result<ProviderConfig, String> {
    reference
        .validate()
        .map_err(|error| format!("Licensed judge provider reference is invalid: {error}"))?;
    Err(format!(
        "Licensed judge provider '{}' is unavailable in Community Edition",
        reference.credential_ref
    ))
}
