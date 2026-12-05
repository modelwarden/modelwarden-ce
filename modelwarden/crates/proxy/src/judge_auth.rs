//! Judge-side credential resolution (judge-chain v2 symlink plan).
//!
//! Split from `forward.rs`'s `resolve_provider_auth`: the judge paths must
//! run keyless-capable, bound OAuth refresh by the judge timeout, and own
//! their refresh-on-401. A static key is placed by forward.rs's own header
//! builder (`apply_provider_auth` + `apply_format_headers`) for the wire the
//! judge speaks to the slot, so a provider record means the same on both paths.

use std::time::Duration;

use mw_core::config::{ModelWardenConfig, ProviderAuthStyle, ProviderConfig};
use mw_core::types::{ProviderAuthConfig, ProviderFormat};
use reqwest::header;

/// Resolved credentials for one judge slot attempt. `oauth_credential_ref`
/// is set only for OAuth slots: a 401 triggers one forced refresh + single
/// retry (mirroring the forward path's contract, non-compounding with
/// rate-limit retries).
#[derive(Debug, Clone)]
pub(crate) struct JudgeAuth {
    /// OAuth access token (always bearer).
    bearer: Option<String>,
    /// Static key, placed by forward.rs's header builder from `format` and
    /// `auth_style`.
    api_key: Option<String>,
    /// The wire format the judge speaks to this slot
    /// ([`mw_core::judge_core::judge_auth_format`]).
    format: ProviderFormat,
    auth_style: Option<ProviderAuthStyle>,
    chatgpt_account_id: Option<String>,
    chatgpt_subscription: bool,
    oauth_credential_ref: Option<String>,
}

impl JudgeAuth {
    fn keyless(format: ProviderFormat) -> Self {
        Self {
            bearer: None,
            api_key: None,
            format,
            auth_style: None,
            chatgpt_account_id: None,
            chatgpt_subscription: false,
            oauth_credential_ref: None,
        }
    }

    pub(crate) fn apply(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let request = if self.chatgpt_subscription {
            crate::forward::apply_chatgpt_subscription_headers(request, None)
        } else {
            request
        };
        let request = if let Some(token) = &self.bearer {
            request.header(header::AUTHORIZATION, format!("Bearer {token}"))
        } else {
            request
        };
        let request = match &self.api_key {
            Some(key) => crate::forward::apply_provider_auth(
                request,
                &self.format,
                self.auth_style.as_ref(),
                crate::forward::ProviderAuthMaterial::ApiKey(key.clone()),
            ),
            None => request,
        };
        let request = crate::forward::apply_format_headers(request, &self.format);
        if let Some(account_id) = &self.chatgpt_account_id {
            match header::HeaderValue::from_str(account_id) {
                Ok(value) => return request.header("chatgpt-account-id", value),
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        "skipping invalid ChatGPT OAuth account header value"
                    );
                    return request;
                }
            }
        }
        request
    }

    pub(crate) fn oauth_credential_ref(&self) -> Option<&str> {
        self.oauth_credential_ref.as_deref()
    }

    pub(crate) fn is_chatgpt_subscription(&self) -> bool {
        self.chatgpt_subscription
    }

    pub(crate) fn with_refreshed_token(mut self, token: String) -> Self {
        self.bearer = Some(token);
        self
    }

    fn response_redactor(&self) -> mw_core::judge_response_redaction::JudgeResponseRedactor<'_> {
        mw_core::judge_response_redaction::JudgeResponseRedactor::new(
            [self.bearer.as_deref(), self.api_key.as_deref()]
                .into_iter()
                .flatten(),
        )
    }

    pub(crate) fn redact_response_text(&self, text: &str) -> String {
        self.response_redactor().redact_response_text(text)
    }

    pub(crate) fn redact_successful_response(
        &self,
        response: serde_json::Value,
    ) -> serde_json::Value {
        self.response_redactor()
            .redact_successful_response(response)
    }
}

/// Resolve the credential material for one judge slot from its RESOLVED
/// catalog view. Explicitly keyless slots, and slots with no effective keys
/// or OAuth, send no auth header at all.
pub(crate) async fn resolve_judge_auth(
    client: &reqwest::Client,
    resolved: &ProviderConfig,
    config: &ModelWardenConfig,
) -> Result<JudgeAuth, String> {
    // An explicit keyless transport is authoritative over any credential
    // material inherited from its account. In particular, do not resolve an
    // OAuth reference here: doing so could refresh and send a credential that
    // this transport explicitly disabled.
    let format = mw_core::judge_core::judge_auth_format(&resolved.format, &resolved.endpoint);
    if matches!(&resolved.auth_style, Some(ProviderAuthStyle::None)) {
        return Ok(JudgeAuth::keyless(format));
    }

    if let Some(ProviderAuthConfig::OpenAiOAuth { credential_ref }) = &resolved.auth {
        if let Some(reason) =
            mw_core::judge_core::judge_credential_refusal(&resolved.format, true, "")
        {
            return Err(reason.into());
        }
        if !matches!(
            resolved.format,
            mw_core::types::ProviderFormat::OpenAI
                | mw_core::types::ProviderFormat::OpenAIResponses
        ) {
            return Err(format!(
                "OpenAI OAuth provider auth is not supported for format {}",
                resolved.format.as_wire_format()
            ));
        }
        let credential = tokio::time::timeout(
            Duration::from_millis(config.judge.timeout_ms),
            crate::provider_auth::refresh_openai_oauth_credential_if_needed(
                client,
                credential_ref,
                false,
                60,
            ),
        )
        .await
        .map_err(|_| {
            format!(
                "OpenAI OAuth refresh timeout after {}ms",
                config.judge.timeout_ms
            )
        })??;
        if credential.access_token.trim().is_empty() {
            return Err(format!(
                "OpenAI OAuth credential '{credential_ref}' has an empty access_token"
            ));
        }
        // ChatGPT subscription tokens are trust-gated to the same endpoints
        // the forward path allows (forward.rs resolve_provider_auth parity).
        let chatgpt_subscription = credential.is_chatgpt_subscription();
        let subscription_slot = resolved.format == mw_core::types::ProviderFormat::OpenAIResponses
            && config
                .provider_security
                .is_trusted_chatgpt_endpoint(&resolved.endpoint);
        if chatgpt_subscription && !subscription_slot {
            return Err(format!(
                "ChatGPT subscription credential '{credential_ref}' requires a trusted Responses judge endpoint"
            ));
        }
        if subscription_slot && !chatgpt_subscription {
            return Err(
                "The selected Judge endpoint requires a ChatGPT subscription credential".into(),
            );
        }
        return Ok(JudgeAuth {
            bearer: Some(credential.access_token),
            api_key: None,
            format,
            auth_style: None,
            chatgpt_account_id: if credential.workspace_id.is_empty() {
                None
            } else {
                Some(credential.workspace_id.clone())
            },
            chatgpt_subscription,
            oauth_credential_ref: Some(credential_ref.clone()),
        });
    }

    // Static / pool / keyless: first effective key is authoritative for the
    // judge (pool rotation out of scope per plan §2.2).
    let key = resolved
        .api_keys
        .first()
        .cloned()
        .unwrap_or_else(|| resolved.api_key.clone());
    if key.trim().is_empty() {
        return Ok(JudgeAuth::keyless(format));
    }
    if let Some(reason) =
        mw_core::judge_core::judge_credential_refusal(&resolved.format, false, &key)
    {
        return Err(reason.into());
    }
    // An explicit style wins (a bearer gateway in front of Messages or
    // generateContent stays bearer); the format default is the wire's own:
    // x-api-key for Messages, x-goog-api-key for generateContent, bearer for
    // the OpenAI wires.
    Ok(JudgeAuth {
        api_key: Some(key),
        auth_style: resolved.auth_style.clone(),
        ..JudgeAuth::keyless(format)
    })
}

/// One forced OAuth refresh (401 recovery). Bounded by the judge timeout.
pub(crate) async fn refresh_judge_oauth_token(
    client: &reqwest::Client,
    credential_ref: &str,
    config: &ModelWardenConfig,
) -> Result<String, String> {
    let credential = tokio::time::timeout(
        Duration::from_millis(config.judge.timeout_ms),
        crate::provider_auth::refresh_openai_oauth_credential_if_needed(
            client,
            credential_ref,
            true,
            60,
        ),
    )
    .await
    .map_err(|_| {
        format!(
            "OpenAI OAuth refresh timeout after {}ms",
            config.judge.timeout_ms
        )
    })??;
    if credential.access_token.trim().is_empty() {
        return Err(format!(
            "OpenAI OAuth credential '{credential_ref}' has an empty access_token after refresh"
        ));
    }
    Ok(credential.access_token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::types::ProviderFormat;

    #[tokio::test]
    async fn explicit_none_skips_oauth_resolution_and_has_no_refresh_identity() {
        let client = reqwest::Client::new();
        let config = ModelWardenConfig::default_valid();
        let resolved = ProviderConfig {
            endpoint: "https://example.invalid/v1".into(),
            auth: Some(ProviderAuthConfig::OpenAiOAuth {
                credential_ref: format!("missing-b81-{}", uuid::Uuid::new_v4()),
            }),
            format: ProviderFormat::OpenAIResponses,
            auth_style: Some(ProviderAuthStyle::None),
            ..ProviderConfig::default()
        };

        // A lookup of the deliberately missing credential would fail. Success
        // therefore proves auth-style None returned before OAuth resolution.
        let auth = resolve_judge_auth(&client, &resolved, &config)
            .await
            .expect("explicit None must be keyless");
        assert!(auth.bearer.is_none());
        assert!(auth.api_key.is_none());
        assert!(auth.chatgpt_account_id.is_none());
        assert!(auth.oauth_credential_ref().is_none());

        let request = auth
            .apply(client.get("https://example.invalid/judge"))
            .build()
            .unwrap();
        assert!(request.headers().get(header::AUTHORIZATION).is_none());
        assert!(request.headers().get("x-api-key").is_none());
        assert!(request.headers().get("x-goog-api-key").is_none());
        assert!(request.headers().get("chatgpt-account-id").is_none());
    }

    fn keyed(format: ProviderFormat, auth_style: Option<ProviderAuthStyle>) -> ProviderConfig {
        ProviderConfig {
            endpoint: "https://judge.example.test".into(),
            api_key: "judge-test-key".into(),
            format,
            auth_style,
            ..ProviderConfig::default()
        }
    }

    async fn sent_headers(resolved: &ProviderConfig) -> header::HeaderMap {
        let client = reqwest::Client::new();
        let auth = resolve_judge_auth(&client, resolved, &ModelWardenConfig::default_valid())
            .await
            .expect("static key resolves");
        auth.apply(client.post("https://judge.example.test/v1/messages"))
            .build()
            .unwrap()
            .headers()
            .clone()
    }

    #[tokio::test]
    async fn anthropic_slots_place_the_key_like_forwarded_traffic() {
        // format_default (and an absent style) is the Messages wire's own.
        for style in [None, Some(ProviderAuthStyle::FormatDefault)] {
            let headers = sent_headers(&keyed(ProviderFormat::Anthropic, style)).await;
            assert_eq!(headers["x-api-key"], "judge-test-key");
            assert_eq!(headers["anthropic-version"], "2023-06-01");
            assert!(headers.get(header::AUTHORIZATION).is_none());
        }
        // An explicit bearer (a gateway in front of Messages) stays bearer.
        let headers = sent_headers(&keyed(
            ProviderFormat::Anthropic,
            Some(ProviderAuthStyle::Bearer),
        ))
        .await;
        assert_eq!(headers[header::AUTHORIZATION], "Bearer judge-test-key");
        assert!(headers.get("x-api-key").is_none());
        assert_eq!(headers["anthropic-version"], "2023-06-01");
        // Keyless still sends the protocol header and no credential.
        let headers = sent_headers(&keyed(
            ProviderFormat::Anthropic,
            Some(ProviderAuthStyle::None),
        ))
        .await;
        assert!(headers.get("x-api-key").is_none());
        assert!(headers.get(header::AUTHORIZATION).is_none());
        assert_eq!(headers["anthropic-version"], "2023-06-01");
    }

    #[tokio::test]
    async fn chat_wire_slots_keep_their_existing_headers() {
        for format in [
            ProviderFormat::OpenAI,
            ProviderFormat::OpenAIResponses,
            ProviderFormat::Ollama,
            // The Judge speaks Chat to a Gemini slot whose endpoint is not a
            // native Gemini endpoint (this one), and (step 3) to Bedrock.
            ProviderFormat::Gemini,
            ProviderFormat::Bedrock,
        ] {
            let headers = sent_headers(&keyed(format.clone(), None)).await;
            assert_eq!(
                headers[header::AUTHORIZATION],
                "Bearer judge-test-key",
                "{format:?}"
            );
            assert!(headers.get("x-api-key").is_none(), "{format:?}");
            assert!(headers.get("x-goog-api-key").is_none(), "{format:?}");
            assert!(headers.get("anthropic-version").is_none(), "{format:?}");
            let headers =
                sent_headers(&keyed(format.clone(), Some(ProviderAuthStyle::XApiKey))).await;
            assert_eq!(headers["x-api-key"], "judge-test-key", "{format:?}");
            assert!(headers.get(header::AUTHORIZATION).is_none(), "{format:?}");
        }
    }

    #[tokio::test]
    async fn native_gemini_slots_place_the_key_like_forwarded_traffic() {
        let native = |auth_style| ProviderConfig {
            endpoint: "https://judge.example.test/v1beta/models".into(),
            ..keyed(ProviderFormat::Gemini, auth_style)
        };
        // format_default (and an absent style) is generateContent's own.
        for style in [None, Some(ProviderAuthStyle::FormatDefault)] {
            let headers = sent_headers(&native(style)).await;
            assert_eq!(headers["x-goog-api-key"], "judge-test-key");
            assert!(headers.get(header::AUTHORIZATION).is_none());
            assert!(headers.get("x-api-key").is_none());
            assert!(headers.get("anthropic-version").is_none());
        }
        // An explicit bearer (a gateway in front of generateContent) stays
        // bearer; an explicit x-api-key stays x-api-key.
        let headers = sent_headers(&native(Some(ProviderAuthStyle::Bearer))).await;
        assert_eq!(headers[header::AUTHORIZATION], "Bearer judge-test-key");
        assert!(headers.get("x-goog-api-key").is_none());
        let headers = sent_headers(&native(Some(ProviderAuthStyle::XApiKey))).await;
        assert_eq!(headers["x-api-key"], "judge-test-key");
        assert!(headers.get("x-goog-api-key").is_none());
        // Keyless sends no credential.
        let headers = sent_headers(&native(Some(ProviderAuthStyle::None))).await;
        assert!(headers.get("x-goog-api-key").is_none());
        assert!(headers.get(header::AUTHORIZATION).is_none());
        // Google's OpenAI-compatible endpoint keeps the Chat bearer default.
        let headers = sent_headers(&ProviderConfig {
            endpoint: "https://generativelanguage.googleapis.com/v1beta/openai".into(),
            ..keyed(ProviderFormat::Gemini, None)
        })
        .await;
        assert_eq!(headers[header::AUTHORIZATION], "Bearer judge-test-key");
        assert!(headers.get("x-goog-api-key").is_none());
    }

    #[tokio::test]
    async fn claude_subscription_credentials_are_refused_before_any_request() {
        let client = reqwest::Client::new();
        let config = ModelWardenConfig::default_valid();
        let oauth = ProviderConfig {
            auth: Some(ProviderAuthConfig::OpenAiOAuth {
                credential_ref: format!("missing-anthropic-{}", uuid::Uuid::new_v4()),
            }),
            ..keyed(ProviderFormat::Anthropic, None)
        };
        // The refusal comes before any credential lookup or refresh.
        let error = resolve_judge_auth(&client, &oauth, &config)
            .await
            .expect_err("anthropic OAuth is refused");
        assert!(error.contains("API key only"), "{error}");

        let token = ProviderConfig {
            api_key: "sk-ant-oat01-judge-canary".into(),
            ..keyed(ProviderFormat::Anthropic, None)
        };
        let error = resolve_judge_auth(&client, &token, &config)
            .await
            .expect_err("a Claude.ai OAuth token is refused");
        assert!(error.contains("Claude.ai subscription"), "{error}");
        assert!(!error.contains("judge-canary"));
    }

    #[test]
    fn response_redaction_handles_cutoff_text_and_json_escaped_credentials() {
        let auth = JudgeAuth {
            bearer: Some("BOUNDARY_SECRET".into()),
            api_key: Some("ESCAPED_SECRET".into()),
            auth_style: Some(ProviderAuthStyle::XApiKey),
            ..JudgeAuth::keyless(ProviderFormat::OpenAI)
        };

        let boundary = format!("{}BOUNDARY_SECRET", "x".repeat(495));
        let preview = auth
            .redact_response_text(&boundary)
            .chars()
            .take(500)
            .collect::<String>();
        assert!(!preview.contains("BOUND"));

        let escaped = r#"{"\u0045\u0053\u0043\u0041\u0050\u0045\u0044\u005f\u0053\u0045\u0043\u0052\u0045\u0054":"key","nested":"{\"error\":\"\\u0045\\u0053\\u0043\\u0041\\u0050\\u0045\\u0044\\u005f\\u0053\\u0045\\u0043\\u0052\\u0045\\u0054\"}"}"#;
        let redacted = auth.redact_response_text(escaped);
        assert!(!redacted.contains("ESCAPED_SECRET"));
        assert!(!redacted.contains("\\u0045"));
        let value: serde_json::Value = serde_json::from_str(&redacted).unwrap();
        assert_eq!(value["[REDACTED]"], "key");
        let nested: serde_json::Value =
            serde_json::from_str(value["nested"].as_str().unwrap()).unwrap();
        assert_eq!(nested["error"], "[REDACTED]");
    }

    #[test]
    fn successful_response_redaction_preserves_contract_and_reasoning_salvage() {
        let auth = JudgeAuth {
            bearer: Some("k".into()),
            ..JudgeAuth::keyless(ProviderFormat::OpenAI)
        };
        let verdict = serde_json::json!({
            "action": "deny",
            "confidence": 0.91,
            "risk_level": "high",
            "reasoning": "risky key",
            "concerns": ["keep locked"],
            "suggestions": ["check scope"],
            "tier": "risk-check",
            "judge_model": "risk-judge",
        });

        let ordinary = serde_json::json!({
            "choices": [{
                "message": {"role": "assistant", "content": verdict.to_string()}
            }]
        });
        let ordinary = auth.redact_successful_response(ordinary);
        let mw_core::judge_driver::ExchangeClassification::Verdict {
            verdict: ordinary,
            salvaged,
        } = mw_core::judge_driver::classify_exchange(&ordinary)
        else {
            panic!("redacted ordinary response must remain a verdict")
        };
        assert!(!salvaged);
        assert_eq!(ordinary.action, mw_core::types::JudgeAction::Deny);
        assert_eq!(ordinary.risk_level, mw_core::types::RiskLevel::High);
        assert_eq!(ordinary.confidence, 0.91);
        assert_eq!(ordinary.reasoning, "ris[REDACTED]y [REDACTED]ey");

        let reasoning = serde_json::json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "",
                    "reasoning_content": format!("analysis before {verdict}"),
                }
            }]
        });
        let reasoning = auth.redact_successful_response(reasoning);
        assert_eq!(reasoning["choices"][0]["message"]["content"], "");
        let mw_core::judge_driver::ExchangeClassification::Verdict {
            verdict: reasoning,
            salvaged,
        } = mw_core::judge_driver::classify_exchange(&reasoning)
        else {
            panic!("redacted reasoning response must remain a verdict")
        };
        assert!(salvaged);
        assert_eq!(reasoning.action, mw_core::types::JudgeAction::Deny);
        assert_eq!(reasoning.risk_level, mw_core::types::RiskLevel::High);
        assert_eq!(reasoning.confidence, 0.91);
    }

    #[test]
    fn successful_response_redaction_removes_escaped_and_nested_diagnostic_secrets() {
        let secret = "LONG_SECRET";
        let auth = JudgeAuth {
            bearer: Some(secret.into()),
            ..JudgeAuth::keyless(ProviderFormat::OpenAI)
        };
        let escaped_secret = r"\u004c\u004f\u004e\u0047\u005f\u0053\u0045\u0043\u0052\u0045\u0054";
        let response = serde_json::json!({
            "choices": [{
                "message": {
                    "content": serde_json::json!({
                        "action": "allow",
                        "confidence": 0.75,
                        "risk_level": "low",
                        "reasoning": format!(r#"{{"nested":"{escaped_secret}"}}"#),
                        "concerns": [format!("reflected {secret}")],
                        "suggestions": [format!(r#"{{"{escaped_secret}":"value"}}"#)],
                        "tier": format!("tier-{secret}"),
                        "judge_model": format!("model-{secret}"),
                    })
                    .to_string(),
                }
            }]
        });

        let sanitized = auth.redact_successful_response(response);
        let serialized = sanitized.to_string();
        assert!(!serialized.contains(secret));
        assert!(!serialized.contains("\\u004c"));
        let mw_core::judge_driver::ExchangeClassification::Verdict { verdict, salvaged } =
            mw_core::judge_driver::classify_exchange(&sanitized)
        else {
            panic!("sanitized response must remain a verdict")
        };
        assert!(!salvaged);
        assert_eq!(verdict.action, mw_core::types::JudgeAction::Allow);
        assert_eq!(verdict.risk_level, mw_core::types::RiskLevel::Low);
        assert!(verdict.reasoning.contains("[REDACTED]"));
        assert!(verdict.concerns[0].contains("[REDACTED]"));
        assert!(verdict.suggestions[0].contains("[REDACTED]"));
        assert_eq!(verdict.tier, "tier-[REDACTED]");
        assert_eq!(verdict.judge_model.as_deref(), Some("model-[REDACTED]"));
    }
}
