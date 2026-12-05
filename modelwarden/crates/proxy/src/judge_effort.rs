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
    let object = body.as_object_mut()?;

    let profile = crate::thinking_profiles::profile_for_provider(
        resolved.thinking.as_ref(),
        &resolved.model,
        chatgpt_subscription,
        config.model_limits.get(&resolved.model),
        config.proxy.learned_thinking_max_age_days,
    );
    let (effective, wire) = profile
        .as_ref()
        .and_then(|profile| {
            thinking::resolve_with(desired, profile, config.proxy.rounding_policy())
        })
        .map(|(effective, wire)| {
            let wire = match wire {
                WireLevel::Str(wire) => Some(wire),
                WireLevel::RemoveField => None,
            };
            (effective, wire)
        })
        .unwrap_or_else(|| (desired, Some(desired.as_str().to_owned())));

    match transport {
        // Messages takes a level only as `output_config.effort` or a thinking
        // budget, which proxied traffic sends behind
        // `proxy.native_thinking_budgets` with the binding's wire plan
        // (`thinking_wire`). Until the Judge shares that plan, a Messages slot
        // keeps the provider default: nothing is written.
        ProviderTransport::AnthropicMessages => return None,
        // Gemini takes a level only as `generationConfig.thinkingConfig`,
        // which proxied traffic derives from the binding's wire plan as well.
        // Until the Judge shares that plan, a native Gemini slot keeps the
        // provider's default thinking: nothing is written.
        ProviderTransport::GeminiGenerateContent => return None,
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
                serde_json::map::Entry::Vacant(entry) => entry.insert(Value::Object(Map::new())),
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
    }

    Some(effective)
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

    /// I042.4: with the catalog effort mapping on and a catalog entry that
    /// would lower a client's effort, the judge still sends its own configured
    /// level.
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
}
