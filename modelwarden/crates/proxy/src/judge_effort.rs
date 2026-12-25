//! Apply an autonomous Judge slot's selected reasoning effort to its wire body.
//!
//! The selected value belongs to the Judge chain slot, while the resolved
//! provider profile decides the value accepted on that provider's wire. This
//! keeps duplicate slots independent even when they resolve to the same
//! catalog model.

use mw_core::config::{ModelWardenConfig, ProviderConfig};
use mw_core::judge_core::ProviderTransport;
use mw_core::thinking::{self, ThinkingLevel, WireLevel};
use serde_json::{Map, Value};

/// Apply the selected effort for one resolved Judge slot.
///
/// `None` means that the slot has no preference and the provider default must
/// remain in force, so the request body is left byte-for-byte equivalent as a
/// JSON value. A configured preference is resolved against the same built-in,
/// discovered, learned, or binding override profile used by normal provider
/// forwarding. `chatgpt_subscription` selects ChatGPT's subscription-backed
/// vocabulary (`none`, `low`, `medium`, `high`, `xhigh`, `max`).
///
/// The returned level is the canonical effective level after profile
/// adjustment. `None` is returned when there was no slot preference or when a
/// malformed body could not be changed without discarding unrelated fields.
pub(crate) fn apply_judge_reasoning_effort(
    config: &ModelWardenConfig,
    resolved: &ProviderConfig,
    transport: ProviderTransport,
    chatgpt_subscription: bool,
    body: &mut Value,
) -> Option<ThinkingLevel> {
    let desired = resolved.judge_reasoning_effort?;
    if !body.is_object() {
        return None;
    }

    let profile = crate::thinking_profiles::profile_for_provider_scoped(
        &resolved.endpoint,
        resolved.thinking.as_ref(),
        &resolved.model,
        chatgpt_subscription,
        config.model_limits.get(&resolved.model),
        config.proxy.learned_thinking_max_age_days,
    );

    match transport {
        ProviderTransport::AnthropicMessages => {
            let wire = crate::thinking_wire::wire_for(
                resolved.thinking.as_ref(),
                &resolved.model,
                config.model_limits.get(&resolved.model),
                None,
            )?;
            let effective_profile = profile
                .or_else(|| crate::thinking_wire::row_profile(&resolved.model))
                .filter(|p| !p.supported.is_empty())
                .unwrap_or_else(all_canonical_profile);
            let level = if desired == ThinkingLevel::Off {
                ThinkingLevel::Off
            } else {
                thinking::resolve_with(desired, &effective_profile, config.proxy.rounding_policy())
                    .map(|(level, _)| level)?
            };
            let object = body.as_object_mut()?;
            let allowance = object.get("max_tokens").and_then(Value::as_u64);
            if !crate::thinking_wire::emit_messages(
                &wire,
                &effective_profile,
                level,
                allowance,
                object,
            ) {
                return None;
            }
            // Anthropic extended thinking (`thinking: {type: "enabled", ...}`)
            // forbids non-1.0 temperature, `top_k`, and `top_p < 0.95`.
            // Omitting them cleanly uses Anthropic's required defaults without
            // risking a 400. Note: judge bodies never force `tool_choice` to
            // `any` or `tool`.
            if object
                .get("thinking")
                .and_then(|thinking| thinking.get("type"))
                .and_then(Value::as_str)
                == Some("enabled")
            {
                object.remove("temperature");
                object.remove("top_k");
                if object
                    .get("top_p")
                    .and_then(Value::as_f64)
                    .is_some_and(|top_p| top_p < 0.95)
                {
                    object.remove("top_p");
                }
            }
            Some(level)
        }
        ProviderTransport::GeminiGenerateContent => {
            let wire = crate::thinking_wire::wire_for(
                resolved.thinking.as_ref(),
                &resolved.model,
                config.model_limits.get(&resolved.model),
                None,
            )?;
            let effective_profile = profile
                .or_else(|| crate::thinking_wire::row_profile(&resolved.model))
                .filter(|p| !p.supported.is_empty())
                .unwrap_or_else(all_canonical_profile);
            let level = if desired == ThinkingLevel::Off {
                ThinkingLevel::Off
            } else {
                thinking::resolve_with(desired, &effective_profile, config.proxy.rounding_policy())
                    .map(|(level, _)| level)?
            };
            if !crate::thinking_wire::emit_gemini(&wire, &effective_profile, level, body) {
                return None;
            }
            Some(level)
        }
        ProviderTransport::ChatCompletions | ProviderTransport::OpenAiResponses => {
            let object = body.as_object_mut()?;
            let (effective, wire) = match profile.as_ref() {
                Some(profile) => {
                    let (effective, wire) =
                        thinking::resolve_with(desired, profile, config.proxy.rounding_policy())?;
                    let wire = match wire {
                        WireLevel::Str(wire) => Some(wire),
                        WireLevel::RemoveField => None,
                    };
                    (effective, wire)
                }
                // R9-A2-03 applies to incompatible *known* profiles (`Some(profile)`
                // failing `resolve_with` above). When no profile is known (`None`),
                // pass the operator-configured canonical effort through so custom
                // models and the 400 effort learner work as designed.
                None => (desired, Some(desired.as_str().to_owned())),
            };

            match transport {
                ProviderTransport::ChatCompletions => {
                    match wire {
                        Some(wire) => {
                            object.insert("reasoning_effort".into(), Value::String(wire));
                        }
                        None => {
                            object.remove("reasoning_effort");
                        }
                    }
                    // Judge builders currently use snake_case, but remove a stale
                    // client-style alias so a slot preference cannot be contradicted
                    // by an inherited body field.
                    object.remove("reasoningEffort");
                }
                ProviderTransport::OpenAiResponses => {
                    if wire.is_none() && !object.contains_key("reasoning") {
                        // Removing an effort field from an absent reasoning object
                        // must not manufacture an empty object.
                        return Some(effective);
                    }
                    let reasoning = match object.entry("reasoning".to_owned()) {
                        serde_json::map::Entry::Vacant(entry) => {
                            entry.insert(Value::Object(Map::new()))
                        }
                        serde_json::map::Entry::Occupied(entry) => entry.into_mut(),
                    };
                    let Some(reasoning) = reasoning.as_object_mut() else {
                        // Do not replace a non-object reasoning value: it may carry a
                        // provider-specific shape whose unrelated fields we cannot
                        // safely preserve.
                        return None;
                    };
                    match wire {
                        Some(wire) => {
                            reasoning.insert("effort".into(), Value::String(wire));
                        }
                        None => {
                            reasoning.remove("effort");
                        }
                    }
                }
                _ => unreachable!(),
            }

            Some(effective)
        }
    }
}

fn all_canonical_profile() -> thinking::ThinkingProfile {
    let mut supported = std::collections::BTreeMap::new();
    for level in ThinkingLevel::ALL {
        supported.insert(level, WireLevel::Str(level.as_str().to_string()));
    }
    thinking::ThinkingProfile::new(supported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::config::ThinkingOverride;
    use std::collections::BTreeMap;

    fn provider(model: &str, effort: Option<ThinkingLevel>) -> ProviderConfig {
        ProviderConfig {
            model: model.into(),
            judge_reasoning_effort: effort,
            ..ProviderConfig::default()
        }
    }

    fn config() -> ModelWardenConfig {
        serde_json::from_value(serde_json::json!({
            "version": "judge-effort-test",
            "judge": {"provider_chain": []},
            "audit": {
                "log_dir": "/tmp/modelwarden-judge-effort-test",
                "retention_days": 7
            }
        }))
        .expect("minimal Judge effort test config")
    }

    #[test]
    fn absent_slot_preference_leaves_body_unchanged() {
        let mut body = serde_json::json!({
            "model": "provider-default",
            "reasoning": {"summary": "auto"},
            "messages": []
        });
        let before = body.clone();
        assert_eq!(
            apply_judge_reasoning_effort(
                &config(),
                &provider("provider-default", None),
                ProviderTransport::OpenAiResponses,
                false,
                &mut body,
            ),
            None
        );
        assert_eq!(body, before);
    }

    #[test]
    fn chatgpt_subscription_maps_xhigh_and_max_distinctly() {
        for (selected, expected) in [(ThinkingLevel::XHigh, "xhigh"), (ThinkingLevel::Max, "max")] {
            let mut body = serde_json::json!({"model": "luna", "messages": []});
            assert_eq!(
                apply_judge_reasoning_effort(
                    &config(),
                    &provider("luna", Some(selected)),
                    ProviderTransport::ChatCompletions,
                    true,
                    &mut body,
                ),
                Some(selected)
            );
            assert_eq!(body["reasoning_effort"], expected);
            assert!(body.get("reasoningEffort").is_none());
        }
    }

    #[test]
    fn chatgpt_responses_preserves_summary_while_setting_effort() {
        let mut body = serde_json::json!({
            "model": "luna",
            "reasoning": {"summary": "detailed", "custom": true},
            "input": []
        });
        assert_eq!(
            apply_judge_reasoning_effort(
                &config(),
                &provider("luna", Some(ThinkingLevel::XHigh)),
                ProviderTransport::OpenAiResponses,
                true,
                &mut body,
            ),
            Some(ThinkingLevel::XHigh)
        );
        assert_eq!(body["reasoning"]["effort"], "xhigh");
        assert_eq!(body["reasoning"]["summary"], "detailed");
        assert_eq!(body["reasoning"]["custom"], true);
    }

    #[test]
    fn glm_xhigh_rounds_up_to_native_max() {
        let mut body = serde_json::json!({"model": "glm-5.2", "messages": []});
        assert_eq!(
            apply_judge_reasoning_effort(
                &config(),
                &provider("glm-5.2", Some(ThinkingLevel::XHigh)),
                ProviderTransport::ChatCompletions,
                false,
                &mut body,
            ),
            Some(ThinkingLevel::Max)
        );
        assert_eq!(body["reasoning_effort"], "max");
    }

    #[test]
    fn override_can_remove_off_effort_without_losing_other_fields() {
        let mut levels = BTreeMap::new();
        levels.insert("off".into(), "ignored-on-remove".into());
        levels.insert("off_wire".into(), "absent".into());
        let mut resolved = provider("remove-off", Some(ThinkingLevel::Off));
        resolved.thinking = Some(ThinkingOverride { levels });
        let mut body = serde_json::json!({
            "model": "remove-off",
            "reasoning": {"summary": "auto", "effort": "high"},
            "messages": []
        });
        assert_eq!(
            apply_judge_reasoning_effort(
                &config(),
                &resolved,
                ProviderTransport::OpenAiResponses,
                false,
                &mut body,
            ),
            Some(ThinkingLevel::Off)
        );
        assert!(body["reasoning"].get("effort").is_none());
        assert_eq!(body["reasoning"]["summary"], "auto");
    }

    #[test]
    fn removing_off_from_absent_responses_reasoning_does_not_create_object() {
        let mut levels = BTreeMap::new();
        levels.insert("off".into(), "ignored-on-remove".into());
        levels.insert("off_wire".into(), "absent".into());
        let mut resolved = provider("remove-off-empty", Some(ThinkingLevel::Off));
        resolved.thinking = Some(ThinkingOverride { levels });
        let mut body = serde_json::json!({"model": "remove-off-empty", "input": []});
        let before = body.clone();
        assert_eq!(
            apply_judge_reasoning_effort(
                &config(),
                &resolved,
                ProviderTransport::OpenAiResponses,
                false,
                &mut body,
            ),
            Some(ThinkingLevel::Off)
        );
        assert_eq!(body, before);
    }

    #[test]
    fn unknown_model_passes_canonical_effort_through() {
        let mut body = serde_json::json!({"model": "unknown-judge", "messages": []});
        assert_eq!(
            apply_judge_reasoning_effort(
                &config(),
                &provider("unknown-judge", Some(ThinkingLevel::High)),
                ProviderTransport::ChatCompletions,
                false,
                &mut body,
            ),
            Some(ThinkingLevel::High)
        );
        assert_eq!(body["reasoning_effort"], "high");
    }

    #[test]
    fn malformed_responses_reasoning_is_left_untouched() {
        let mut body = serde_json::json!({"model": "luna", "reasoning": "provider-shape"});
        let before = body.clone();
        assert_eq!(
            apply_judge_reasoning_effort(
                &config(),
                &provider("luna", Some(ThinkingLevel::High)),
                ProviderTransport::OpenAiResponses,
                true,
                &mut body,
            ),
            None
        );
        assert_eq!(body, before);
    }

    /// I042.4 (Reviewer condition d): with the catalog effort mapping on and a
    /// catalog entry that would lower a client's effort, the judge still sends
    /// its own configured level.
    #[test]
    fn judge_effort_ignores_the_models_dev_catalog_with_the_mapping_on() {
        use crate::thinking_profiles::tests::{TEST_CATALOG_IMPORT, catalog_with};
        let _guard = crate::handlers::admin::tests::MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let saved = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap()
            .clone();
        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap() = catalog_with("deepseek", "judge-gap-model", &["low"], TEST_CATALOG_IMPORT);
        let mut config = config();
        config.proxy.models_dev_levels = mw_core::models_dev::ModelsDevLevels::All;
        let judge = ProviderConfig {
            endpoint: "https://api.deepseek.com/v1".into(),
            model: "judge-gap-model".into(),
            judge_reasoning_effort: Some(ThinkingLevel::High),
            ..ProviderConfig::default()
        };

        // The same binding as client traffic would be bounded to low...
        let client = crate::thinking_profiles::catalog_profile_for_binding(&config, &judge);
        assert!(client.is_some_and(|profile| profile.catalog.is_some()));
        // ...but the judge keeps its configured high.
        let mut body = serde_json::json!({"model": "judge-gap-model", "messages": []});
        let applied = apply_judge_reasoning_effort(
            &config,
            &judge,
            ProviderTransport::ChatCompletions,
            false,
            &mut body,
        );
        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap() = saved;
        assert_eq!(applied, Some(ThinkingLevel::High));
        assert_eq!(body["reasoning_effort"], "high");
    }

    #[test]
    fn anthropic_opus_4_6_emits_output_config_effort() {
        let mut body = serde_json::json!({
            "model": "claude-opus-4-6",
            "max_tokens": 4096,
            "temperature": 0.1,
            "messages": []
        });
        let applied = apply_judge_reasoning_effort(
            &config(),
            &provider("claude-opus-4-6", Some(ThinkingLevel::High)),
            ProviderTransport::AnthropicMessages,
            false,
            &mut body,
        );
        assert_eq!(applied, Some(ThinkingLevel::High));
        assert_eq!(body["output_config"]["effort"], "high");
        assert!(body.get("thinking").is_none());
        assert_eq!(body["temperature"], 0.1);
    }

    #[test]
    fn anthropic_sonnet_4_5_emits_budget_tokens_below_max_tokens_and_drops_temperature_and_top_k() {
        let mut body = serde_json::json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 4096,
            "temperature": 0.1,
            "top_k": 40,
            "top_p": 0.8,
            "messages": []
        });
        let applied = apply_judge_reasoning_effort(
            &config(),
            &provider("claude-sonnet-4-5", Some(ThinkingLevel::Medium)),
            ProviderTransport::AnthropicMessages,
            false,
            &mut body,
        );
        assert_eq!(applied, Some(ThinkingLevel::Medium));
        assert_eq!(body["thinking"]["type"], "enabled");
        let budget = body["thinking"]["budget_tokens"]
            .as_u64()
            .expect("budget_tokens must be numeric");
        assert!(
            (1024..4096).contains(&budget),
            "budget_tokens ({budget}) must be in [1024, max_tokens)"
        );
        assert!(
            body.get("temperature").is_none(),
            "non-1.0 temperature must be stripped with Anthropic extended thinking: {body}"
        );
        assert!(
            body.get("top_k").is_none(),
            "top_k must be stripped with Anthropic extended thinking: {body}"
        );
        assert!(
            body.get("top_p").is_none(),
            "top_p < 0.95 must be stripped with Anthropic extended thinking: {body}"
        );
    }

    #[test]
    fn gemini_3_flash_and_25_models_emit_generation_config_thinking_config() {
        let mut g3 = serde_json::json!({
            "contents": [],
            "generationConfig": {"temperature": 0.1, "maxOutputTokens": 2048}
        });
        let applied = apply_judge_reasoning_effort(
            &config(),
            &provider("gemini-3-flash", Some(ThinkingLevel::High)),
            ProviderTransport::GeminiGenerateContent,
            false,
            &mut g3,
        );
        assert_eq!(applied, Some(ThinkingLevel::High));
        assert_eq!(
            g3["generationConfig"]["thinkingConfig"]["thinkingLevel"],
            "high"
        );

        let mut g25 = serde_json::json!({
            "contents": [],
            "generationConfig": {"temperature": 0.1, "maxOutputTokens": 2048}
        });
        let applied = apply_judge_reasoning_effort(
            &config(),
            &provider("gemini-2.5-pro", Some(ThinkingLevel::Medium)),
            ProviderTransport::GeminiGenerateContent,
            false,
            &mut g25,
        );
        assert_eq!(applied, Some(ThinkingLevel::Medium));
        assert_eq!(
            g25["generationConfig"]["thinkingConfig"]["thinkingBudget"],
            8192
        );

        let mut g25_flash_off = serde_json::json!({
            "contents": [],
            "generationConfig": {"temperature": 0.1, "maxOutputTokens": 2048}
        });
        let applied = apply_judge_reasoning_effort(
            &config(),
            &provider("gemini-2.5-flash", Some(ThinkingLevel::Off)),
            ProviderTransport::GeminiGenerateContent,
            false,
            &mut g25_flash_off,
        );
        assert_eq!(applied, Some(ThinkingLevel::Off));
        assert_eq!(
            g25_flash_off["generationConfig"]["thinkingConfig"]["thinkingBudget"],
            0
        );
    }

    #[test]
    fn r9_a2_03_known_scoped_profile_clamps_and_omits_wire_field_without_cross_endpoint_leak() {
        // Wave 2 narrowed R9-A2-03 so unknown models pass canonical effort
        // through for custom models / 400 learning while known scoped profiles
        // clamp or drop effort per profile without leaking across endpoints
        // (R8-A2-05). `learn_scoped_at` rejects empty profiles
        // (`profile.is_empty()`), so seed a non-empty bounded profile
        // (`low`/`high` + `off => RemoveField`).
        let mut resolved = provider("known-clamped-model-xyz", Some(ThinkingLevel::Max));
        resolved.endpoint = "https://r9-a2-03.example.test/v1".into();
        let profile = mw_core::thinking::ThinkingProfile::from_pairs([
            ("off", mw_core::thinking::WireLevel::RemoveField),
            ("low", mw_core::thinking::WireLevel::Str("low".into())),
            ("high", mw_core::thinking::WireLevel::Str("high".into())),
        ]);
        assert!(
            mw_core::thinking_learned::global_learned_thinking_store().learn_scoped_at(
                &resolved.endpoint,
                &resolved.model,
                profile,
                chrono::Utc::now().timestamp(),
            )
        );
        let mut body = serde_json::json!({
            "model": "known-clamped-model-xyz",
            "messages": []
        });
        let applied = apply_judge_reasoning_effort(
            &config(),
            &resolved,
            ProviderTransport::ChatCompletions,
            false,
            &mut body,
        );
        assert_eq!(applied, Some(ThinkingLevel::High));
        assert_eq!(body["reasoning_effort"], "high");

        // Requesting `Off` against a `RemoveField` slot strips `reasoning_effort`.
        let mut off_resolved = resolved.clone();
        off_resolved.judge_reasoning_effort = Some(ThinkingLevel::Off);
        let applied_off = apply_judge_reasoning_effort(
            &config(),
            &off_resolved,
            ProviderTransport::ChatCompletions,
            false,
            &mut body,
        );
        assert_eq!(applied_off, Some(ThinkingLevel::Off));
        assert!(body.get("reasoning_effort").is_none());

        // Different endpoint does NOT inherit the scoped profile (R8-A2-05).
        let mut other = resolved;
        other.endpoint = "https://other-r9-a2-03.example.test/v1".into();
        let mut other_body = serde_json::json!({
            "model": "known-clamped-model-xyz",
            "messages": []
        });
        let applied_other = apply_judge_reasoning_effort(
            &config(),
            &other,
            ProviderTransport::ChatCompletions,
            false,
            &mut other_body,
        );
        assert_eq!(applied_other, Some(ThinkingLevel::Max));
        assert_eq!(other_body["reasoning_effort"], "max");
    }
}
