use async_trait::async_trait;
use mw_core::config::ContextSinksConfig;

use crate::judge_context::ContextSinkSummary;
use crate::wrapper_client::{EnvVarsResponse, WrapperAccessError, WrapperClient};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextSinkConfig {
    pub workspace_listing: bool,
    pub git_status: bool,
    pub env_vars: bool,
    pub env_var_redact_keys: Vec<String>,
}

impl Default for ContextSinkConfig {
    fn default() -> Self {
        Self {
            workspace_listing: false,
            git_status: false,
            env_vars: false,
            env_var_redact_keys: default_env_var_redact_keys(),
        }
    }
}

impl From<&ContextSinksConfig> for ContextSinkConfig {
    fn from(config: &ContextSinksConfig) -> Self {
        if !config.enabled {
            return Self::default();
        }

        Self {
            workspace_listing: config.workspace_listing,
            git_status: config.git_status,
            env_vars: config.env_vars,
            env_var_redact_keys: merged_redact_keys(&config.env_var_redact_keys),
        }
    }
}

#[async_trait]
pub trait ContextSinkCollector: Send + Sync {
    async fn workspace_listing(&self) -> Result<String, String>;
    async fn git_status(&self) -> Result<String, String>;
    async fn env_vars(&self) -> Result<Vec<(String, String)>, String>;
}

pub struct ContextSinks<C> {
    config: ContextSinkConfig,
    collector: C,
    redact_keys: Vec<String>,
    dlp: Option<(std::sync::Arc<mw_core::dlp::DlpEngine>, bool)>,
}

impl<C> ContextSinks<C>
where
    C: ContextSinkCollector,
{
    pub fn new(config: ContextSinkConfig, collector: C) -> Self {
        Self {
            config,
            collector,
            redact_keys: Vec::new(),
            dlp: None,
        }
    }

    /// Attach configured secret-redaction keys and optional request DLP engine
    /// so workspace listings, git status, environment values, and collector
    /// errors are scrubbed before reaching the third-party judge prompt (`R24-B1`).
    pub fn with_redaction(
        mut self,
        redact_keys: &[String],
        dlp_config: &mw_core::config::DlpConfig,
    ) -> Self {
        self.redact_keys = redact_keys.to_vec();
        self.dlp = dlp_config.enabled.then(|| {
            (
                mw_core::dlp::DlpEngine::shared_from_config(dlp_config),
                dlp_config.actions.pii != mw_core::config::DlpAction::Off,
            )
        });
        self
    }

    pub async fn collect(&self) -> Vec<ContextSinkSummary> {
        let mut summaries = Vec::new();
        let dlp = self
            .dlp
            .as_ref()
            .map(|(engine, include_pii)| (engine.as_ref(), *include_pii));

        if self.config.workspace_listing {
            summaries.push(text_sink(
                "workspace",
                "workspace listing",
                self.collector.workspace_listing().await,
                &self.redact_keys,
                dlp,
            ));
        }

        if self.config.git_status {
            summaries.push(text_sink(
                "git",
                "git status",
                self.collector.git_status().await,
                &self.redact_keys,
                dlp,
            ));
        }

        if self.config.env_vars {
            summaries.push(env_sink(
                self.collector.env_vars().await,
                &self.config.env_var_redact_keys,
                &self.redact_keys,
                dlp,
            ));
        }

        summaries
    }
}

#[derive(Debug, Clone, Default)]
pub struct NoopContextSinkCollector;

#[async_trait]
impl ContextSinkCollector for NoopContextSinkCollector {
    async fn workspace_listing(&self) -> Result<String, String> {
        Err("context sink collector not configured".into())
    }

    async fn git_status(&self) -> Result<String, String> {
        Err("context sink collector not configured".into())
    }

    async fn env_vars(&self) -> Result<Vec<(String, String)>, String> {
        Err("context sink collector not configured".into())
    }
}

pub struct WrapperContextSinkCollector<'a> {
    wrapper: &'a dyn WrapperClient,
}

impl<'a> WrapperContextSinkCollector<'a> {
    pub fn new(wrapper: &'a dyn WrapperClient) -> Self {
        Self { wrapper }
    }
}

#[async_trait]
impl ContextSinkCollector for WrapperContextSinkCollector<'_> {
    async fn workspace_listing(&self) -> Result<String, String> {
        self.wrapper
            .get_workspace_listing()
            .await
            .map(|response| response.content)
            .map_err(wrapper_error_text)
    }

    async fn git_status(&self) -> Result<String, String> {
        self.wrapper
            .get_git_status()
            .await
            .map(|response| response.content)
            .map_err(|error| match &error {
                // Round 3, A (review #15409): a timeout is named, so the
                // judge and the audit counts can tell it from other errors.
                WrapperAccessError::Transport(message)
                    if message.contains(mw_wrapper::file_inspect::GIT_INSPECTION_TIMED_OUT) =>
                {
                    mw_wrapper::file_inspect::GIT_INSPECTION_TIMED_OUT.to_string()
                }
                _ => wrapper_error_text(error),
            })
    }

    async fn env_vars(&self) -> Result<Vec<(String, String)>, String> {
        self.wrapper
            .get_env_vars()
            .await
            .map(EnvVarsResponse::into_pairs)
            .map_err(wrapper_error_text)
    }
}

/// Round 3, A (review #15409): git-status sinks that failed on the git
/// inspection timeout. One crafted repository, inspected by two calls, can
/// pin both inspection slots for the proxy's lifetime (review #15425); the
/// audit counts make that visible.
pub(crate) fn git_inspection_timeouts(sinks: &[ContextSinkSummary]) -> u32 {
    let count = sinks
        .iter()
        .filter(|sink| {
            sink.name == "git"
                && sink.summary_placeholder == "git status unavailable"
                && sink.redacted_text.as_deref().is_some_and(|text| {
                    text.ends_with(mw_wrapper::file_inspect::GIT_INSPECTION_TIMED_OUT)
                })
        })
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

fn wrapper_error_text(error: WrapperAccessError) -> String {
    match error {
        WrapperAccessError::BlockedPrefix { .. } => "blocked by wrapper path policy".into(),
        WrapperAccessError::Transport(_)
        | WrapperAccessError::Io { .. }
        | WrapperAccessError::ReadableOnRequest(_) => "wrapper transport error".into(),
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Default)]
pub struct MockContextSinkCollector {
    workspace_listing: Option<Result<String, String>>,
    git_status: Option<Result<String, String>>,
    env_vars: Option<Result<Vec<(String, String)>, String>>,
}

#[cfg(test)]
impl MockContextSinkCollector {
    pub fn with_workspace_listing(mut self, listing: impl Into<String>) -> Self {
        self.workspace_listing = Some(Ok(listing.into()));
        self
    }

    pub fn with_workspace_error(mut self, error: impl Into<String>) -> Self {
        self.workspace_listing = Some(Err(error.into()));
        self
    }

    pub fn with_git_status(mut self, status: impl Into<String>) -> Self {
        self.git_status = Some(Ok(status.into()));
        self
    }

    pub fn with_git_error(mut self, error: impl Into<String>) -> Self {
        self.git_status = Some(Err(error.into()));
        self
    }

    pub fn with_env_vars(mut self, vars: Vec<(String, String)>) -> Self {
        self.env_vars = Some(Ok(vars));
        self
    }

    pub fn with_env_error(mut self, error: impl Into<String>) -> Self {
        self.env_vars = Some(Err(error.into()));
        self
    }
}

#[cfg(test)]
#[async_trait]
impl ContextSinkCollector for MockContextSinkCollector {
    async fn workspace_listing(&self) -> Result<String, String> {
        self.workspace_listing
            .clone()
            .unwrap_or_else(|| Ok(String::new()))
    }

    async fn git_status(&self) -> Result<String, String> {
        self.git_status.clone().unwrap_or_else(|| Ok(String::new()))
    }

    async fn env_vars(&self) -> Result<Vec<(String, String)>, String> {
        self.env_vars.clone().unwrap_or_else(|| Ok(Vec::new()))
    }
}

pub fn redact_env_vars(vars: &[(String, String)], redact_keys: &[String]) -> String {
    redact_env_vars_with_dlp(vars, redact_keys, &[], None)
}

fn redact_env_vars_with_dlp(
    vars: &[(String, String)],
    env_redact_keys: &[String],
    value_redact_keys: &[String],
    dlp: Option<(&mw_core::dlp::DlpEngine, bool)>,
) -> String {
    vars.iter()
        .map(|(key, value)| {
            if should_redact_key(key, env_redact_keys) {
                format!("{key}=[REDACTED]")
            } else {
                let scrubbed = scrub_sink_text(value, value_redact_keys, dlp);
                format!("{key}={scrubbed}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn scrub_sink_text(
    text: &str,
    redact_keys: &[String],
    dlp: Option<(&mw_core::dlp::DlpEngine, bool)>,
) -> String {
    match dlp {
        Some((engine, include_pii)) => mw_core::redaction::redact_text_with_keys_and_dlp(
            text,
            redact_keys,
            engine,
            include_pii,
        ),
        None => mw_core::redaction::redact_text_with_keys(text, redact_keys),
    }
}

fn merged_redact_keys(configured_keys: &[String]) -> Vec<String> {
    let mut keys = default_env_var_redact_keys();
    for key in configured_keys {
        if !keys
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(key))
        {
            keys.push(key.clone());
        }
    }
    keys
}

pub fn default_env_var_redact_keys() -> Vec<String> {
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PASS",
        "PWD",
        "KEY",
        "AUTH",
        "CRED",
        "CREDS",
        "CREDENTIAL",
        "BEARER",
        "SIGNATURE",
        "JWT",
        "HMAC",
        "OAUTH",
        "WEBHOOK",
        "SMTP",
        "LICENSE",
        "SSH",
        "PEM",
        "PFX",
        "PKCS",
        "SALT",
        "PEPPER",
        "URL",
        "URI",
        "DSN",
        "CONNECTION_STRING",
        "COOKIE",
        "SESSION",
        "CERT",
        "PRIVATE",
        "PAT",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

#[cfg(test)]
fn required_env_var_redact_keys() -> Vec<String> {
    ["TOKEN", "SECRET", "PASSWORD", "KEY", "AUTH"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn text_sink(
    name: &str,
    label: &str,
    result: Result<String, String>,
    value_redact_keys: &[String],
    dlp: Option<(&mw_core::dlp::DlpEngine, bool)>,
) -> ContextSinkSummary {
    match result {
        Ok(text) => ContextSinkSummary {
            name: name.into(),
            summary_placeholder: format!("{label} collected"),
            redacted_text: Some(if text.trim().is_empty() {
                format!("{label} is empty")
            } else {
                scrub_sink_text(&text, value_redact_keys, dlp)
            }),
        },
        Err(error) => ContextSinkSummary {
            name: name.into(),
            summary_placeholder: format!("{label} unavailable"),
            redacted_text: Some(format!(
                "WARNING: {label} unavailable: {}",
                scrub_sink_text(&error, value_redact_keys, dlp)
            )),
        },
    }
}

fn env_sink(
    result: Result<Vec<(String, String)>, String>,
    env_redact_keys: &[String],
    value_redact_keys: &[String],
    dlp: Option<(&mw_core::dlp::DlpEngine, bool)>,
) -> ContextSinkSummary {
    match result {
        Ok(vars) => ContextSinkSummary {
            name: "environment".into(),
            summary_placeholder: "environment variables collected".into(),
            redacted_text: Some(if vars.is_empty() {
                "environment variables are empty".into()
            } else {
                redact_env_vars_with_dlp(&vars, env_redact_keys, value_redact_keys, dlp)
            }),
        },
        Err(error) => ContextSinkSummary {
            name: "environment".into(),
            summary_placeholder: "environment variables unavailable".into(),
            redacted_text: Some(format!(
                "WARNING: environment variables unavailable: {}",
                scrub_sink_text(&error, value_redact_keys, dlp)
            )),
        },
    }
}

fn should_redact_key(key: &str, redact_keys: &[String]) -> bool {
    let key = key.to_ascii_uppercase();
    redact_keys
        .iter()
        .any(|pattern| key.contains(&pattern.to_ascii_uppercase()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wrapper_client::{EnvVarsResponse, JudgeToolResponse};

    #[derive(Debug, Default)]
    struct MockWrapper;

    #[async_trait]
    impl WrapperClient for MockWrapper {
        async fn read_file(&self, _path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
            Err(WrapperAccessError::Transport("not used".into()))
        }

        async fn list_directory(
            &self,
            _path: &str,
        ) -> Result<JudgeToolResponse, WrapperAccessError> {
            Err(WrapperAccessError::Transport("not used".into()))
        }

        async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
            Ok(JudgeToolResponse::text("Cargo.toml\nsrc/"))
        }

        async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
            Err(WrapperAccessError::Transport("git unavailable".into()))
        }

        async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
            Ok(EnvVarsResponse::projected([
                ("SERVICE_KEY".into(), "secret".into()),
                ("PATH".into(), "caller-redaction-canary".into()),
                ("LANG".into(), "C.UTF-8".into()),
            ]))
        }
    }

    #[test]
    fn redact_env_vars_redacts_sensitive_key_patterns() {
        let text = redact_env_vars(
            &[
                ("API_TOKEN".into(), "token-value".into()),
                ("db_password".into(), "password-value".into()),
                ("SAFE_NAME".into(), "project".into()),
            ],
            &default_env_var_redact_keys(),
        );

        assert!(text.contains("API_TOKEN=[REDACTED]"));
        assert!(text.contains("db_password=[REDACTED]"));
        assert!(text.contains("SAFE_NAME=project"));
        assert!(!text.contains("token-value"));
        assert!(!text.contains("password-value"));
    }

    #[tokio::test]
    async fn disabled_config_collects_no_summaries() {
        let sinks = ContextSinks::new(
            ContextSinkConfig::default(),
            MockContextSinkCollector::default(),
        );

        assert!(sinks.collect().await.is_empty());
    }

    #[test]
    fn empty_configured_redact_keys_fall_back_to_safe_defaults() {
        let core_config = ContextSinksConfig {
            enabled: true,
            workspace_listing: false,
            git_status: false,
            env_vars: true,
            env_var_redact_keys: Vec::new(),
        };

        let config = ContextSinkConfig::from(&core_config);

        assert_eq!(config.env_var_redact_keys, default_env_var_redact_keys());
    }

    #[test]
    fn configured_redact_keys_merge_with_required_defaults() {
        let core_config = ContextSinksConfig {
            enabled: true,
            workspace_listing: false,
            git_status: false,
            env_vars: true,
            env_var_redact_keys: vec!["PRIVATE".into()],
        };

        let config = ContextSinkConfig::from(&core_config);

        for required_key in required_env_var_redact_keys() {
            assert!(config.env_var_redact_keys.contains(&required_key));
        }
        assert!(config.env_var_redact_keys.contains(&"PRIVATE".into()));
    }

    #[test]
    fn expanded_defaults_redact_common_secret_env_names() {
        let text = redact_env_vars(
            &[
                ("DATABASE_URL".into(), "postgres://user:pass@host/db".into()),
                ("SENTRY_DSN".into(), "https://dsn.example".into()),
                ("GITHUB_PAT".into(), concat!("gh", "p_secret").into()),
                ("SESSION_COOKIE".into(), "cookie-secret".into()),
            ],
            &default_env_var_redact_keys(),
        );

        assert!(text.contains("DATABASE_URL=[REDACTED]"));
        assert!(text.contains("SENTRY_DSN=[REDACTED]"));
        assert!(text.contains("GITHUB_PAT=[REDACTED]"));
        assert!(text.contains("SESSION_COOKIE=[REDACTED]"));
        assert!(!text.contains("postgres://"));
        assert!(!text.contains(concat!("gh", "p_secret")));
    }

    #[test]
    fn default_env_var_redaction_covers_credential_stems() {
        let text = redact_env_vars(
            &[
                ("CREDENTIALS".into(), "cred-canary-1".into()),
                ("AZURE_CREDENTIALS".into(), "cred-canary-2".into()),
                ("my_cred_bundle".into(), "cred-canary-3".into()),
                ("SAFE_LABEL".into(), "keep-me".into()),
            ],
            &default_env_var_redact_keys(),
        );
        assert!(text.contains("CREDENTIALS=[REDACTED]"));
        assert!(text.contains("AZURE_CREDENTIALS=[REDACTED]"));
        assert!(text.contains("my_cred_bundle=[REDACTED]"));
        assert!(text.contains("SAFE_LABEL=keep-me"));
        assert!(!text.contains("cred-canary-"));
    }

    #[tokio::test]
    async fn wrapper_errors_are_sanitized_before_prompt_context() {
        struct LeakyWrapper;

        #[async_trait]
        impl WrapperClient for LeakyWrapper {
            async fn read_file(
                &self,
                _path: &str,
            ) -> Result<JudgeToolResponse, WrapperAccessError> {
                Err(WrapperAccessError::Transport("not used".into()))
            }

            async fn list_directory(
                &self,
                _path: &str,
            ) -> Result<JudgeToolResponse, WrapperAccessError> {
                Err(WrapperAccessError::Transport("not used".into()))
            }

            async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
                Err(WrapperAccessError::Transport(
                    "token=secret-value stack trace".into(),
                ))
            }

            async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
                Err(WrapperAccessError::BlockedPrefix {
                    path: "/home/user/.ssh/id_rsa".into(),
                    prefix: "/home/user/.ssh".into(),
                })
            }

            async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
                Ok(EnvVarsResponse::projected(Vec::<(String, String)>::new()))
            }
        }

        let summaries = ContextSinks::new(
            ContextSinkConfig {
                workspace_listing: true,
                git_status: true,
                env_vars: false,
                env_var_redact_keys: default_env_var_redact_keys(),
            },
            WrapperContextSinkCollector::new(&LeakyWrapper),
        )
        .collect()
        .await;
        let text = summaries
            .iter()
            .filter_map(|summary| summary.redacted_text.as_deref())
            .collect::<Vec<_>>()
            .join("\n");

        assert!(text.contains("WARNING: workspace listing unavailable: wrapper transport error"));
        assert!(text.contains("WARNING: git status unavailable: blocked by wrapper path policy"));
        assert!(!text.contains("secret-value"));
        assert!(!text.contains("id_rsa"));
    }

    #[tokio::test]
    async fn enabled_collectors_return_summaries_and_warnings() {
        let sinks = ContextSinks::new(
            ContextSinkConfig {
                workspace_listing: true,
                git_status: true,
                env_vars: true,
                env_var_redact_keys: default_env_var_redact_keys(),
            },
            MockContextSinkCollector::default()
                .with_workspace_listing("src/\nCargo.toml")
                .with_git_error("not a git repo")
                .with_env_vars(vec![("AUTH_TOKEN".into(), "secret".into())]),
        );

        let summaries = sinks.collect().await;

        assert_eq!(summaries.len(), 3);
        assert_eq!(summaries[0].name, "workspace");
        assert!(
            summaries[0]
                .redacted_text
                .as_deref()
                .unwrap()
                .contains("src/")
        );
        assert_eq!(summaries[1].name, "git");
        assert!(
            summaries[1]
                .redacted_text
                .as_deref()
                .unwrap()
                .contains("WARNING")
        );
        assert_eq!(summaries[2].name, "environment");
        assert!(
            summaries[2]
                .redacted_text
                .as_deref()
                .unwrap()
                .contains("AUTH_TOKEN=[REDACTED]")
        );
    }

    #[tokio::test]
    async fn wrapper_collector_uses_wrapper_rpc_surface() {
        let collector = WrapperContextSinkCollector::new(&MockWrapper);
        let sinks = ContextSinks::new(
            ContextSinkConfig {
                workspace_listing: true,
                git_status: true,
                env_vars: true,
                env_var_redact_keys: default_env_var_redact_keys(),
            },
            collector,
        );

        let summaries = sinks.collect().await;

        assert_eq!(summaries.len(), 3);
        assert!(
            summaries[0]
                .redacted_text
                .as_deref()
                .unwrap()
                .contains("Cargo.toml")
        );
        assert!(
            summaries[1]
                .redacted_text
                .as_deref()
                .unwrap()
                .contains("WARNING: git status unavailable: wrapper transport error")
        );
        assert!(
            summaries[2]
                .redacted_text
                .as_deref()
                .unwrap()
                .contains("PATH=[REDACTED]")
        );
        assert!(
            !summaries[2]
                .redacted_text
                .as_deref()
                .unwrap()
                .contains("secret")
        );
        let environment = summaries[2].redacted_text.as_deref().unwrap();
        assert!(environment.contains("LANG=C.UTF-8"));
        assert!(!environment.contains("SERVICE_KEY"));
        assert!(!environment.contains("caller-redaction-canary"));
    }

    /// Round 3, A (review #15409): a git inspection timeout is named in the
    /// sink and counted for the audit row; another git error is neither.
    #[tokio::test]
    async fn a_git_inspection_timeout_is_named_and_counted() {
        struct TimedOut(&'static str);

        #[async_trait]
        impl WrapperClient for TimedOut {
            async fn read_file(
                &self,
                _path: &str,
            ) -> Result<JudgeToolResponse, WrapperAccessError> {
                Err(WrapperAccessError::Transport("not used".into()))
            }
            async fn list_directory(
                &self,
                _path: &str,
            ) -> Result<JudgeToolResponse, WrapperAccessError> {
                Err(WrapperAccessError::Transport("not used".into()))
            }
            async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
                Err(WrapperAccessError::Transport("not used".into()))
            }
            async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
                Err(WrapperAccessError::Transport(self.0.into()))
            }
            async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
                Err(WrapperAccessError::Transport("not used".into()))
            }
        }

        let git_only = || ContextSinkConfig {
            workspace_listing: false,
            git_status: true,
            env_vars: false,
            env_var_redact_keys: default_env_var_redact_keys(),
        };
        let timed_out = TimedOut(mw_wrapper::file_inspect::GIT_INSPECTION_TIMED_OUT);
        let summaries = ContextSinks::new(git_only(), WrapperContextSinkCollector::new(&timed_out))
            .collect()
            .await;
        assert_eq!(
            summaries[0].redacted_text.as_deref(),
            Some("WARNING: git status unavailable: git inspection timed out")
        );
        assert_eq!(git_inspection_timeouts(&summaries), 1);

        let other = TimedOut("git unavailable");
        let summaries = ContextSinks::new(git_only(), WrapperContextSinkCollector::new(&other))
            .collect()
            .await;
        assert_eq!(git_inspection_timeouts(&summaries), 0);
    }

    #[tokio::test]
    async fn r24_b1_all_sinks_scrub_secrets_via_redaction_and_dlp_and_expanded_stems() {
        let dlp = mw_core::config::DlpConfig {
            enabled: true,
            secret_patterns_extras: vec!["custom_canary_[0-9]+".into()],
            ..mw_core::config::DlpConfig::default()
        };
        let custom_keys = vec!["X_TENANT_MARKER".to_string()];

        let sinks = ContextSinks::new(
            ContextSinkConfig {
                workspace_listing: true,
                git_status: true,
                env_vars: true,
                env_var_redact_keys: default_env_var_redact_keys(),
            },
            MockContextSinkCollector::default()
                .with_workspace_listing("src/\nfile_custom_canary_12345.txt")
                .with_git_status("M config.json X_TENANT_MARKER=tenant-val-99")
                .with_env_vars(vec![
                    ("DB_PWD".into(), "short-pwd-value".into()),
                    ("SVC_PASS".into(), "short-pass-value".into()),
                    ("APP_NOTE".into(), "leak custom_canary_67890 here".into()),
                    ("SAFE_LABEL".into(), "keep-me".into()),
                ]),
        )
        .with_redaction(&custom_keys, &dlp);

        let summaries = sinks.collect().await;
        let ws = summaries[0].redacted_text.as_deref().unwrap();
        let git = summaries[1].redacted_text.as_deref().unwrap();
        let env = summaries[2].redacted_text.as_deref().unwrap();

        assert!(!ws.contains("custom_canary_12345"), "{ws}");
        assert!(!git.contains("tenant-val-99"), "{git}");
        assert!(env.contains("DB_PWD=[REDACTED]"), "{env}");
        assert!(env.contains("SVC_PASS=[REDACTED]"), "{env}");
        assert!(!env.contains("short-pwd-value"), "{env}");
        assert!(!env.contains("short-pass-value"), "{env}");
        assert!(!env.contains("custom_canary_67890"), "{env}");
        assert!(env.contains("SAFE_LABEL=keep-me"), "{env}");
    }
}
