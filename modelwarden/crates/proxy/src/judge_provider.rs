//! Request-local resolution of customer-supplied Judge credentials.
use mw_core::config::{ModelWardenConfig, ProviderConfig};
use mw_core::provider_credentials::PreparedProviderCredentials;

pub(crate) type ResolvedJudgeChain = Vec<Result<ProviderConfig, String>>;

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
    resolve_runtime_judge_chain_with_credentials(config, credentials.as_ref())
}

pub(crate) fn resolve_judge_chain_with_credentials(
    config: &ModelWardenConfig,
    credentials: Option<&PreparedProviderCredentials>,
) -> ResolvedJudgeChain {
    config.resolve_judge_chain_with_all_resolvers(
        |reference| {
            let binding = ProviderConfig::reference(reference, 0);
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

pub(crate) fn resolve_runtime_judge_chain_with_credentials(
    config: &ModelWardenConfig,
    credentials: Option<&PreparedProviderCredentials>,
) -> ResolvedJudgeChain {
    config
        .judge
        .retain_enabled_slots(resolve_judge_chain_with_credentials(config, credentials))
}
