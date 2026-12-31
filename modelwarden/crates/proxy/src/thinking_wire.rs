//! Wire-level translation of a canonical thinking level (C7, owner decision
//! 2026-10-21).
//!
//! Three kinds of model accept "how hard to think" in three different ways:
//!
//! - [`ThinkingKind::Levels`]: send the provider's own level field. OpenAI-style
//!   bindings already do this through `forward`; this module adds Anthropic
//!   Messages (`output_config.effort`) and native Gemini
//!   (`thinkingConfig.thinkingLevel`).
//! - [`ThinkingKind::BudgetTable`]: send a thinking-token budget from numbers the
//!   provider published (Gemini 2.5: 1,024 / 8,192 / 24,576).
//! - [`ThinkingKind::BudgetRatio`]: send a share of the reply's allowance, using
//!   OpenRouter's published rule (20 % / 50 % / 80 % / 95 %), clamped to
//!   Anthropic's 1,024 minimum, 128,000 ceiling and strictly below
//!   `max_tokens`.
//!
//! # Where the kind comes from (owner precedence)
//!
//! 1. the operator's `thinking.kind` / `thinking.off_form` keys;
//! 2. the provider's own report (discovery naming levels means `levels`);
//! 3. the models.dev catalog (its canonical levels, when it has them);
//! 4. the built-in [`ROWS`] table, each row citing the source above it.
//!
//! Nothing here sends anything unless `proxy.native_thinking_budgets` is on:
//! the tables come from provider documentation, so a shipped default must wait
//! for one recorded real call per format.

use mw_core::config::{ModelLimitConfig, ProviderConfig, ThinkingOverride};
use mw_core::thinking::{
    RoundingPolicy, ThinkingKind, ThinkingLevel, ThinkingOff, ThinkingProfile, ThinkingWire,
    WireLevel, clamp_budget, resolve_with,
};
use serde_json::{Map, Value, json};

/// One built-in row: the model family, the levels it has, how it takes them,
/// and where the claim comes from.
///
/// Sources: `owner-decision-thinking-kinds.md` (2026-10-21), which records
/// Anthropic's and Google's documentation. Rows are the LAST source in the
/// owner's precedence: an operator setting, a provider report or the catalog
/// always wins. `has_xhigh` is false where the model has no `xhigh`: C1 then
/// rounds `xhigh` up to `max`.
pub(crate) struct Row {
    pub id: &'static str,
    /// Model ids matched by this row (exact, lowercase ids).
    pub models: &'static [&'static str],
    pub wire: ThinkingWire,
    /// Levels the model accepts, weakest first, `off` excluded. `None` means
    /// "the same six canonical levels" (used where the source names no gaps).
    pub levels: Option<&'static [ThinkingLevel]>,
    pub source: &'static str,
}

const CLAUDE_EFFORT_WITHOUT_XHIGH: &[ThinkingLevel] = &[
    ThinkingLevel::Low,
    ThinkingLevel::Medium,
    ThinkingLevel::High,
    ThinkingLevel::Max,
];
const CLAUDE_EFFORT: &[ThinkingLevel] = &[
    ThinkingLevel::Low,
    ThinkingLevel::Medium,
    ThinkingLevel::High,
    ThinkingLevel::XHigh,
    ThinkingLevel::Max,
];
const GEMINI_TABLE_LEVELS: &[ThinkingLevel] = &[
    ThinkingLevel::Low,
    ThinkingLevel::Medium,
    ThinkingLevel::High,
];
/// Gemini 3's `thinking_level` vocabulary as recorded in the decision file.
const GEMINI_LEVELS_LEVELS: &[ThinkingLevel] = &[
    ThinkingLevel::Low,
    ThinkingLevel::Medium,
    ThinkingLevel::High,
];

/// Gemini 2.5's published thinking-token table.
const GEMINI_25_TABLE: [u64; 3] = [1_024, 8_192, 24_576];

/// The built-in table. Every row cites the decision record.
pub(crate) const ROWS: &[Row] = &[
    Row {
        id: "claude-effort-no-xhigh",
        models: &["claude-opus-4-6", "claude-sonnet-4-6"],
        wire: ThinkingWire::levels(ThinkingOff::Disabled),
        levels: Some(CLAUDE_EFFORT_WITHOUT_XHIGH),
        source: "owner-decision-thinking-kinds-2026-10-21: Anthropic output_config.effort; no xhigh (xhigh rounds to max)",
    },
    Row {
        id: "claude-effort-off-disabled",
        models: &["claude-opus-4-7", "claude-opus-4-8", "claude-sonnet-5"],
        wire: ThinkingWire::levels(ThinkingOff::Disabled),
        levels: Some(CLAUDE_EFFORT),
        source: "owner-decision-thinking-kinds-2026-10-21: Anthropic output_config.effort; thinking {type: disabled} turns it off",
    },
    Row {
        id: "claude-effort-off-high-or-below",
        models: &["claude-opus-5", "claude-haiku-5-5"],
        wire: ThinkingWire::levels(ThinkingOff::Disabled),
        levels: Some(CLAUDE_EFFORT),
        source: "owner-decision-thinking-kinds-2026-10-21: Anthropic output_config.effort; thinking {type: disabled} only at effort high or below",
    },
    Row {
        id: "claude-effort-between-tools",
        models: &["claude-sonnet-5-5"],
        wire: ThinkingWire::levels(ThinkingOff::BetweenTools),
        levels: Some(CLAUDE_EFFORT),
        source: "owner-decision-thinking-kinds-2026-10-21: Anthropic output_config.effort; off is thinking {type: between_tools}",
    },
    Row {
        id: "claude-effort-cannot-disable",
        models: &["claude-opus-5-5", "claude-fable-5", "claude-fable-5-1"],
        wire: ThinkingWire::levels(ThinkingOff::LowestLevel),
        levels: Some(CLAUDE_EFFORT),
        source: "owner-decision-thinking-kinds-2026-10-21: Anthropic output_config.effort; thinking cannot be disabled, off becomes the lowest level",
    },
    Row {
        id: "claude-legacy-budget",
        models: &["claude-haiku-4-5", "claude-sonnet-4-5"],
        wire: ThinkingWire::budget_ratio(ThinkingOff::Disabled),
        levels: Some(CLAUDE_EFFORT),
        source: "owner-decision-thinking-kinds-2026-10-21: Anthropic thinking.budget_tokens with OpenRouter's published shares",
    },
    Row {
        id: "gemini-2.5-pro",
        models: &["gemini-2.5-pro"],
        wire: ThinkingWire::budget_table(GEMINI_25_TABLE, ThinkingOff::LowestLevel),
        levels: Some(GEMINI_TABLE_LEVELS),
        source: "owner-decision-thinking-kinds-2026-10-21: Gemini 2.5 published table 1024/8192/24576; thinking cannot be disabled",
    },
    Row {
        id: "gemini-2.5-flash",
        models: &["gemini-2.5-flash"],
        wire: ThinkingWire::budget_table(GEMINI_25_TABLE, ThinkingOff::EffortNone),
        levels: Some(GEMINI_TABLE_LEVELS),
        source: "owner-decision-thinking-kinds-2026-10-21: Gemini 2.5 published table; off is reasoning_effort none on the compatibility endpoint",
    },
    Row {
        id: "gemini-3",
        models: &["gemini-3", "gemini-3-pro", "gemini-3-flash"],
        wire: ThinkingWire::levels(ThinkingOff::LowestLevel),
        levels: Some(GEMINI_LEVELS_LEVELS),
        source: "owner-decision-thinking-kinds-2026-10-21: Gemini 3 thinking_level; thinking cannot be disabled, off becomes the lowest level",
    },
];

/// The built-in row for a model id, if one matches exactly.
pub(crate) fn builtin_row(model: &str) -> Option<&'static Row> {
    let model = model.trim().to_ascii_lowercase();
    ROWS.iter().find(|row| row.models.contains(&model.as_str()))
}

/// A profile built from the built-in row for `model`, used only when no other
/// source has one (the last position of the owner's precedence).
pub(crate) fn row_profile(model: &str) -> Option<ThinkingProfile> {
    builtin_row(model).map(profile_from_row)
}

/// A profile built from a built-in row, used only when no other source has one.
pub(crate) fn profile_from_row(row: &Row) -> ThinkingProfile {
    let mut supported = std::collections::BTreeMap::new();
    for level in row.levels.unwrap_or(&ThinkingLevel::ALL) {
        supported.insert(*level, WireLevel::Str(level.as_str().to_string()));
    }
    // A row that cannot turn thinking off has no `off` slot: an `off` request
    // rounds onto its weakest level (C1).
    ThinkingProfile::new(supported)
}

/// The wire plan for one binding, following the owner's precedence.
///
/// `report` is the provider's own discovery limit for this model, `catalog`
/// its models.dev entry. Returns `None` when no source has an opinion, which
/// keeps today's behaviour.
pub(crate) fn wire_for(
    override_: Option<&ThinkingOverride>,
    model: &str,
    report: Option<&ModelLimitConfig>,
    catalog_levels: Option<&[String]>,
) -> Option<ThinkingWire> {
    // 1. The operator's statement.
    if let Some(override_) = override_
        && let Some(kind) = override_.thinking_kind().ok().flatten()
    {
        let off = override_
            .thinking_off_form()
            .ok()
            .flatten()
            .unwrap_or_default();
        let row = builtin_row(model);
        return Some(match kind {
            ThinkingKind::Levels => ThinkingWire::levels(off),
            ThinkingKind::BudgetTable => ThinkingWire {
                kind,
                off,
                budget_table: row.and_then(|row| row.wire.budget_table),
            },
            ThinkingKind::BudgetRatio => ThinkingWire::budget_ratio(off),
        });
    }
    // 2. The provider's own report: naming levels means it takes levels.
    if let Some(report) = report {
        if report
            .variants
            .as_ref()
            .and_then(Value::as_object)
            .is_some_and(|variants| {
                variants
                    .keys()
                    .any(|name| ThinkingLevel::parse(name).is_some())
            })
        {
            return Some(ThinkingWire::levels(ThinkingOff::Disabled));
        }
        // A reasoning model that reports no levels takes a budget it did not
        // publish; the built-in table fills the numbers when it has them.
        if report.reasoning == Some(true) {
            return Some(match builtin_row(model) {
                Some(row) if row.wire.kind == ThinkingKind::BudgetTable => row.wire,
                Some(row) if row.wire.kind == ThinkingKind::Levels => {
                    ThinkingWire::budget_ratio(ThinkingOff::Disabled)
                }
                _ => ThinkingWire::budget_ratio(ThinkingOff::Disabled),
            });
        }
    }
    // 3. The models.dev catalog: its levels mean the model takes levels.
    if let Some(levels) = catalog_levels
        && levels
            .iter()
            .any(|name| ThinkingLevel::parse(name).is_some())
    {
        return Some(ThinkingWire::levels(ThinkingOff::Disabled));
    }
    // 4. The built-in table.
    builtin_row(model).map(|row| {
        tracing::debug!(
            model,
            row = row.id,
            source = row.source,
            "thinking wire chosen from the built-in table"
        );
        row.wire
    })
}

/// Explicit Messages effort when the destination uses a single effort
/// control. A disabled thinking switch takes precedence on these wires.
pub(crate) fn bridged_messages_effort(body: &Value) -> Option<&'static str> {
    let level = body
        .pointer("/output_config/effort")
        .and_then(Value::as_str)
        .and_then(ThinkingLevel::parse)?;
    if body.pointer("/thinking/type").and_then(Value::as_str) == Some("disabled") {
        return Some(ThinkingLevel::Off.as_str());
    }
    Some(level.as_str())
}

/// The level a client asked for, from any of the request spellings.
pub(crate) fn requested_level(object: &Map<String, Value>) -> Option<ThinkingLevel> {
    object
        .get("reasoning_effort")
        .or_else(|| object.get("reasoningEffort"))
        .or_else(|| {
            object
                .get("reasoning")
                .and_then(Value::as_object)
                .and_then(|reasoning| reasoning.get("effort"))
        })
        .or_else(|| {
            object
                .get("output_config")
                .and_then(Value::as_object)
                .and_then(|config| config.get("effort"))
        })
        .and_then(Value::as_str)
        .and_then(ThinkingLevel::parse)
}

/// Resolve a requested level through the binding profile with the operator's
/// policy (C1: nearest, ties up). `None` = send nothing (unknown level, no
/// profile, or a transparent-forward binding).
pub(crate) fn applied_level(
    profile: Option<&ThinkingProfile>,
    policy: RoundingPolicy,
    requested: ThinkingLevel,
) -> Option<ThinkingLevel> {
    resolve_with(requested, profile?, policy).map(|(level, _)| level)
}

/// Emit the thinking fields on a Messages body.
///
/// `level` is the resolved canonical level. Returns `true` when the body was
/// changed. A `levels` model gets `output_config.effort` (or the model's own
/// `off` form); a budget model gets `thinking.budget_tokens` (or its `off`
/// form). When no valid pair exists the thinking fields stay out entirely
/// rather than sending something the provider would reject.
pub(crate) fn emit_messages(
    wire: &ThinkingWire,
    profile: &ThinkingProfile,
    level: ThinkingLevel,
    allowance: Option<u64>,
    object: &mut Map<String, Value>,
) -> bool {
    match wire.kind {
        ThinkingKind::Levels => {
            let level = off_becomes_level(wire, profile, level);
            match level {
                OffOutcome::Off(ThinkingOff::BetweenTools) => {
                    object.insert("thinking".into(), json!({"type": "between_tools"}));
                }
                OffOutcome::Off(_) => {
                    object.insert("thinking".into(), json!({"type": "disabled"}));
                }
                OffOutcome::Level(level) => {
                    object.insert("output_config".into(), json!({"effort": level.as_str()}));
                }
            }
            true
        }
        ThinkingKind::BudgetTable | ThinkingKind::BudgetRatio => {
            if level == ThinkingLevel::Off {
                match wire.off {
                    ThinkingOff::LowestLevel => {
                        let Some(lowest) = lowest_level(profile) else {
                            return false;
                        };
                        return emit_messages(wire, profile, lowest, allowance, object);
                    }
                    ThinkingOff::BetweenTools => {
                        object.insert("thinking".into(), json!({"type": "between_tools"}));
                        return true;
                    }
                    _ => {
                        object.insert("thinking".into(), json!({"type": "disabled"}));
                        return true;
                    }
                }
            }
            let Some(allowance) = allowance else {
                return false;
            };
            let Some(budget) = wire
                .level_budget(level, allowance)
                .and_then(|budget| clamp_budget(budget, allowance))
            else {
                return false;
            };
            object.insert(
                "thinking".into(),
                json!({"type": "enabled", "budget_tokens": budget}),
            );
            true
        }
    }
}

/// What `off` becomes on a `levels` wire.
enum OffOutcome {
    Off(ThinkingOff),
    Level(ThinkingLevel),
}

fn off_becomes_level(
    wire: &ThinkingWire,
    profile: &ThinkingProfile,
    level: ThinkingLevel,
) -> OffOutcome {
    if level != ThinkingLevel::Off {
        return OffOutcome::Level(level);
    }
    match wire.off {
        ThinkingOff::LowestLevel => match lowest_level(profile) {
            Some(lowest) => OffOutcome::Level(lowest),
            None => OffOutcome::Off(ThinkingOff::LowestLevel),
        },
        other => OffOutcome::Off(other),
    }
}

/// The weakest level the profile accepts, which is where an `off` request lands
/// on a model that cannot turn thinking off.
fn lowest_level(profile: &ThinkingProfile) -> Option<ThinkingLevel> {
    profile
        .supported
        .keys()
        .copied()
        .find(|level| *level != ThinkingLevel::Off)
}

/// Emit `generationConfig.thinkingConfig` on a native Gemini body.
pub(crate) fn emit_gemini(
    wire: &ThinkingWire,
    profile: &ThinkingProfile,
    level: ThinkingLevel,
    native: &mut Value,
) -> bool {
    let max_output = native
        .pointer("/generationConfig/maxOutputTokens")
        .and_then(Value::as_u64);
    let Some(object) = native.as_object_mut() else {
        return false;
    };
    let generation = object
        .entry("generationConfig")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(generation) = generation.as_object_mut() else {
        return false;
    };
    match wire.kind {
        ThinkingKind::Levels => {
            let level = match off_becomes_level(wire, profile, level) {
                OffOutcome::Level(level) => level,
                // Gemini's off form for a levels model is its weakest level
                // (`off` cannot be expressed); rows use LowestLevel.
                OffOutcome::Off(_) => match lowest_level(profile) {
                    Some(level) => level,
                    None => return false,
                },
            };
            generation.insert(
                "thinkingConfig".into(),
                json!({"thinkingLevel": level.as_str()}),
            );
            true
        }
        ThinkingKind::BudgetTable | ThinkingKind::BudgetRatio => {
            let budget = if level == ThinkingLevel::Off {
                match wire.off {
                    ThinkingOff::LowestLevel => match lowest_level(profile) {
                        Some(lowest) => wire.level_budget(lowest, max_output.unwrap_or(0)),
                        None => None,
                    },
                    _ => Some(0),
                }
            } else {
                wire.level_budget(level, max_output.unwrap_or(0))
            };
            let Some(budget) = budget else {
                return false;
            };
            generation.insert("thinkingConfig".into(), json!({"thinkingBudget": budget}));
            true
        }
    }
}

/// A resolved native thinking emission, ready to write onto a converted body.
///
/// Built before the protocol conversion (the Messages converter drops the
/// level) and applied afterwards.
pub(crate) struct NativeThinking {
    wire: ThinkingWire,
    profile: ThinkingProfile,
    level: ThinkingLevel,
    strip_effort: bool,
}

/// Resolve the client's level for a wire that has no level field, when
/// `proxy.native_thinking_budgets` is on.
///
/// Returns `None` — today's behaviour, byte for byte — when the switch is off,
/// the target wire already carries a level (OpenAI/Responses), the binding has
/// no wire plan, the client wrote an explicit `thinking`/`output_config`
/// block, or the client sent no level at all.
pub(crate) fn native_thinking(
    entry: &mw_core::types::ProviderEntry,
    protocol: crate::protocol_bridge::WireProtocol,
    body: &Value,
) -> Option<NativeThinking> {
    // A disabled proxy is a byte pipe: never rewrite. Same rule as the
    // profile path and the strip-retry.
    if !entry.native_thinking_budgets || entry.transparent_forward {
        return None;
    }
    if !matches!(
        protocol,
        crate::protocol_bridge::WireProtocol::Messages
            | crate::protocol_bridge::WireProtocol::ChatCompletions
    ) {
        return None;
    }
    let wire = plan_for(entry)?;
    let object = body.as_object()?;
    // A Messages client that already speaks the provider's own language is
    // preserved verbatim: this only translates a canonical level.
    if object.contains_key("thinking") || object.contains_key("output_config") {
        return None;
    }
    let requested = requested_level(object)?;
    let profile = entry.thinking_profile.clone()?;
    // `off` is not rounded here: the owner's rule maps it onto the model's own
    // off form (§4), and only a model that cannot turn thinking off falls back
    // to its weakest level (inside `emit_messages`).
    let level = if requested == ThinkingLevel::Off {
        ThinkingLevel::Off
    } else {
        applied_level(Some(&profile), entry.thinking_rounding, requested)?
    };
    Some(NativeThinking {
        wire,
        profile,
        level,
        strip_effort: protocol == crate::protocol_bridge::WireProtocol::Messages,
    })
}

/// The native Gemini adapter's level plan (Gemini defect 4, review #4934).
///
/// Unlike [`native_thinking`], every client wire counts (Chat
/// `reasoning_effort`, Responses `reasoning.effort`, Messages
/// `output_config.effort`): the adapter translates the whole request, so no
/// client can already be speaking a Gemini form that must be preserved. A
/// level becomes `thinkingLevel` without `proxy.native_thinking_budgets`; a
/// numeric `thinkingBudget` is a value the client never asked for, so a
/// budget-only model still needs the switch. A Messages
/// `thinking: {type: "disabled"}` means off and wins over an
/// `output_config.effort` beside it: on Anthropic the two are independent, on
/// Gemini the level is the only knob, so the explicit off decides (Reviewer
/// #4978). `None` sends no `thinkingConfig`; the caller strips the client's
/// fields either way.
pub(crate) fn gemini_native_thinking(
    entry: &mw_core::types::ProviderEntry,
    body: &Value,
) -> Option<NativeThinking> {
    if entry.transparent_forward {
        return None;
    }
    let wire = plan_for(entry)?;
    if !matches!(wire.kind, ThinkingKind::Levels) && !entry.native_thinking_budgets {
        return None;
    }
    let object = body.as_object()?;
    let disabled = object
        .get("thinking")
        .and_then(|thinking| thinking.get("type"))
        .and_then(Value::as_str)
        == Some("disabled");
    let requested = if disabled {
        ThinkingLevel::Off
    } else {
        requested_level(object)?
    };
    let profile = entry.thinking_profile.clone()?;
    let level = if requested == ThinkingLevel::Off {
        ThinkingLevel::Off
    } else {
        applied_level(Some(&profile), entry.thinking_rounding, requested)?
    };
    Some(NativeThinking {
        wire,
        profile,
        level,
        strip_effort: false,
    })
}

/// Write the resolved emission onto the converted Messages body.
///
/// Only a Messages target consumes this; a chat or responses target keeps the
/// level on its own field, which `forward` already handles.
pub(crate) fn emit_prepared(native: &NativeThinking, converted: &mut Value) {
    let Some(object) = converted.as_object_mut() else {
        return;
    };
    if !object.contains_key("messages") {
        return;
    }
    // Conversion can supply a default max_tokens or fit it to this binding.
    // Only the cap actually sent alongside the budget can constrain it.
    let allowance = object
        .get("max_tokens")
        .or_else(|| object.get("max_completion_tokens"))
        .and_then(Value::as_u64)
        .filter(|value| *value > 0);
    if native.strip_effort {
        crate::thinking_profiles::strip_effort_fields(object);
    }
    emit_messages(
        &native.wire,
        &native.profile,
        native.level,
        allowance,
        object,
    );
}

/// Write the resolved emission onto a native Gemini body.
pub(crate) fn emit_gemini_native(native: &NativeThinking, body: &mut Value) {
    emit_gemini(&native.wire, &native.profile, native.level, body);
}

/// The binding's wire plan, as route resolution stored it.
pub(crate) fn plan_for(entry: &mw_core::types::ProviderEntry) -> Option<ThinkingWire> {
    entry.thinking_wire
}

/// A proved exact level on the binding's effective wire, rather than a
/// level that the forward path would have to round to another setting.
pub(crate) fn natively_supports_level(
    entry: &mw_core::types::ProviderEntry,
    level: ThinkingLevel,
) -> bool {
    if entry.transparent_forward
        || !entry
            .thinking_profile
            .as_ref()
            .is_some_and(|profile| profile.supported.contains_key(&level))
        || entry.parameter_overrides.as_ref().is_some_and(|overrides| {
            overrides.mode == mw_core::config::ParameterOverrideMode::ForceOverride
                && overrides
                    .parameters
                    .reasoning_effort
                    .is_some_and(|forced| forced != level)
        })
    {
        return false;
    }
    let can_emit =
        |wire: ThinkingWire| level != ThinkingLevel::Off || wire.off != ThinkingOff::LowestLevel;
    if crate::native_gemini::native_endpoint(entry) {
        return plan_for(entry).is_some_and(|wire| {
            can_emit(wire) && (wire.kind == ThinkingKind::Levels || entry.native_thinking_budgets)
        });
    }
    if crate::native_ollama::native_endpoint(entry) {
        return matches!(
            level,
            ThinkingLevel::Low | ThinkingLevel::Medium | ThinkingLevel::High | ThinkingLevel::Max
        );
    }
    match crate::protocol_bridge::effective_provider_protocol(entry) {
        crate::protocol_bridge::WireProtocol::Messages => {
            entry.native_thinking_budgets && plan_for(entry).is_some_and(can_emit)
        }
        crate::protocol_bridge::WireProtocol::ChatCompletions
        | crate::protocol_bridge::WireProtocol::Responses => true,
    }
}

/// The operator's kind for a binding, used by route resolution.
pub(crate) fn operator_wire(provider: &ProviderConfig) -> Option<ThinkingWire> {
    let override_ = provider.thinking.as_ref()?;
    override_.thinking_kind().ok().flatten().map(|kind| {
        let off = override_
            .thinking_off_form()
            .ok()
            .flatten()
            .unwrap_or_default();
        match kind {
            ThinkingKind::Levels => ThinkingWire::levels(off),
            ThinkingKind::BudgetTable => ThinkingWire {
                kind,
                off,
                budget_table: builtin_row(&provider.model).and_then(|row| row.wire.budget_table),
            },
            ThinkingKind::BudgetRatio => ThinkingWire::budget_ratio(off),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(levels: &[ThinkingLevel]) -> ThinkingProfile {
        let mut supported = std::collections::BTreeMap::new();
        for level in levels {
            supported.insert(*level, WireLevel::Str(level.as_str().to_string()));
        }
        ThinkingProfile::new(supported)
    }

    fn claude_legacy() -> ThinkingProfile {
        profile(CLAUDE_EFFORT)
    }

    #[test]
    fn every_builtin_row_cites_a_source() {
        for row in ROWS {
            assert!(!row.models.is_empty(), "{} has no models", row.id);
            assert!(
                row.source.contains("2026-10-21"),
                "{} must cite the decision record",
                row.id
            );
            for model in row.models {
                assert_eq!(
                    *model,
                    model.to_ascii_lowercase(),
                    "row ids are matched lowercase"
                );
            }
        }
    }

    #[test]
    fn operator_kind_wins_over_report_and_table() {
        use mw_core::config::ThinkingOverride;

        let override_: ThinkingOverride = serde_json::from_value(serde_json::json!({
            "kind": "budget_ratio",
            "off_form": "between_tools"
        }))
        .unwrap();
        let report = ModelLimitConfig {
            reasoning: Some(true),
            variants: Some(json!({"low": {}, "high": {}})),
            ..Default::default()
        };
        let wire = wire_for(Some(&override_), "claude-haiku-4-5", Some(&report), None)
            .expect("operator kind");
        assert_eq!(wire.kind, ThinkingKind::BudgetRatio);
        assert_eq!(wire.off, ThinkingOff::BetweenTools);
    }

    #[test]
    fn provider_report_levels_win_over_the_table() {
        let report = ModelLimitConfig {
            reasoning: Some(true),
            variants: Some(json!({"low": {}, "high": {}})),
            ..Default::default()
        };
        // The table would say budget for this legacy Claude; the provider's own
        // report takes precedence over it.
        let wire = wire_for(None, "claude-haiku-4-5", Some(&report), None).expect("report");
        assert_eq!(wire.kind, ThinkingKind::Levels);
    }

    #[test]
    fn report_without_levels_is_a_budget_and_the_table_supplies_numbers() {
        let report = ModelLimitConfig {
            reasoning: Some(true),
            ..Default::default()
        };
        let wire = wire_for(None, "gemini-2.5-pro", Some(&report), None).expect("wire");
        assert_eq!(wire.kind, ThinkingKind::BudgetTable);
        assert_eq!(wire.budget_table, Some(GEMINI_25_TABLE));
        assert_eq!(wire.off, ThinkingOff::LowestLevel);

        let legacy = wire_for(None, "claude-haiku-4-5", Some(&report), None).expect("wire");
        assert_eq!(legacy.kind, ThinkingKind::BudgetRatio);
        assert_eq!(legacy.budget_table, None);
    }

    #[test]
    fn catalog_levels_classify_a_model_with_no_report() {
        let catalog = vec!["low".to_string(), "high".to_string()];
        let wire = wire_for(None, "some-model", None, Some(&catalog)).expect("catalog");
        assert_eq!(wire.kind, ThinkingKind::Levels);
        // An empty catalog level list has no opinion; the table decides.
        let table = wire_for(None, "claude-opus-4-6", None, Some(&[])).expect("table");
        assert_eq!(table.kind, ThinkingKind::Levels);
        assert_eq!(table.off, ThinkingOff::Disabled);
        // Nothing at all: no opinion.
        assert!(wire_for(None, "unknown-model", None, None).is_none());
    }

    #[test]
    fn messages_levels_emit_output_config_effort() {
        let profile = profile(CLAUDE_EFFORT);
        let wire = ThinkingWire::levels(ThinkingOff::Disabled);
        let mut object = Map::new();
        assert!(emit_messages(
            &wire,
            &profile,
            ThinkingLevel::High,
            None,
            &mut object
        ));
        assert_eq!(object["output_config"], json!({"effort": "high"}));
    }

    /// C1: a level the model lacks rounds to the nearest one it has, ties up.
    #[test]
    fn messages_levels_round_like_the_resolver() {
        let profile = profile(CLAUDE_EFFORT_WITHOUT_XHIGH);
        let wire = ThinkingWire::levels(ThinkingOff::Disabled);
        let emit = |level| {
            let resolved =
                applied_level(Some(&profile), RoundingPolicy::NEAREST, level).expect("resolves");
            let mut object = Map::new();
            assert!(emit_messages(&wire, &profile, resolved, None, &mut object));
            object["output_config"]["effort"].clone()
        };
        // Opus 4.6 has no xhigh: xhigh rounds to max.
        assert_eq!(emit(ThinkingLevel::XHigh), json!("max"));
        assert_eq!(emit(ThinkingLevel::Max), json!("max"));
        assert_eq!(emit(ThinkingLevel::Low), json!("low"));
    }

    #[test]
    fn messages_off_uses_the_models_own_form() {
        let profile = profile(CLAUDE_EFFORT);
        let mut cases = Vec::new();
        for (off, expected) in [
            (ThinkingOff::Disabled, json!({"type": "disabled"})),
            (ThinkingOff::BetweenTools, json!({"type": "between_tools"})),
        ] {
            let wire = ThinkingWire::levels(off);
            let mut object = Map::new();
            assert!(emit_messages(
                &wire,
                &profile,
                ThinkingLevel::Off,
                None,
                &mut object
            ));
            cases.push((object["thinking"].clone(), expected));
        }
        for (actual, expected) in cases {
            assert_eq!(actual, expected);
        }

        // A model that cannot turn thinking off sends its weakest level.
        let cannot = ThinkingWire::levels(ThinkingOff::LowestLevel);
        let mut object = Map::new();
        assert!(emit_messages(
            &cannot,
            &profile,
            ThinkingLevel::Off,
            None,
            &mut object
        ));
        assert_eq!(object["output_config"], json!({"effort": "low"}));
        assert!(object.get("thinking").is_none());

        // A budget model turns off with the disabled form.
        let budget = ThinkingWire::budget_ratio(ThinkingOff::Disabled);
        let mut object = Map::new();
        assert!(emit_messages(
            &budget,
            &profile,
            ThinkingLevel::Off,
            Some(64_000),
            &mut object
        ));
        assert_eq!(object["thinking"], json!({"type": "disabled"}));
    }

    #[test]
    fn messages_legacy_budget_uses_the_ratio_rule_for_every_level() {
        let profile = claude_legacy();
        let wire = ThinkingWire::budget_ratio(ThinkingOff::Disabled);
        let budget = |level, max_tokens| {
            let resolved =
                applied_level(Some(&profile), RoundingPolicy::NEAREST, level).expect("resolves");
            let mut object = Map::new();
            assert!(emit_messages(
                &wire,
                &profile,
                resolved,
                Some(max_tokens),
                &mut object
            ));
            object["thinking"]["budget_tokens"]
                .as_u64()
                .expect("budget")
        };
        let max_tokens = 64_000;
        for (level, share) in [
            (ThinkingLevel::Low, 0.20),
            (ThinkingLevel::Medium, 0.50),
            (ThinkingLevel::High, 0.80),
            (ThinkingLevel::XHigh, 0.95),
            (ThinkingLevel::Max, 0.95),
        ] {
            let expected = (max_tokens as f64 * share) as u64;
            assert_eq!(budget(level, max_tokens), expected, "{level:?}");
        }
        // The clamps: never below 1,024, never above 128,000, always strictly
        // below max_tokens.
        assert_eq!(budget(ThinkingLevel::Low, 4_096), 1_024);
        assert_eq!(budget(ThinkingLevel::Max, 1_000_000), 128_000);
        assert_eq!(budget(ThinkingLevel::Max, 100_000), 95_000);
        assert_eq!(budget(ThinkingLevel::Medium, 4_096), 2_048);
        // A reply allowance that cannot hold a valid pair emits nothing.
        let mut object = Map::new();
        assert!(!emit_messages(
            &wire,
            &profile,
            ThinkingLevel::High,
            Some(1_024),
            &mut object
        ));
        assert!(object.is_empty());
        // No allowance at all: nothing is sent.
        let mut object = Map::new();
        assert!(!emit_messages(
            &wire,
            &profile,
            ThinkingLevel::High,
            None,
            &mut object
        ));
        assert!(object.is_empty());
    }

    #[test]
    fn messages_table_budget_uses_the_providers_numbers() {
        let profile = profile(GEMINI_TABLE_LEVELS);
        let wire = ThinkingWire::budget_table(GEMINI_25_TABLE, ThinkingOff::LowestLevel);
        for (level, expected) in [
            (ThinkingLevel::Low, 1_024),
            (ThinkingLevel::Medium, 8_192),
            (ThinkingLevel::High, 24_576),
            // xhigh and max take the highest number known.
            (ThinkingLevel::XHigh, 24_576),
            (ThinkingLevel::Max, 24_576),
        ] {
            let resolved =
                applied_level(Some(&profile), RoundingPolicy::NEAREST, level).expect("resolves");
            let mut object = Map::new();
            assert!(emit_messages(
                &wire,
                &profile,
                resolved,
                Some(1_000_000),
                &mut object
            ));
            assert_eq!(
                object["thinking"]["budget_tokens"],
                json!(expected),
                "{level:?}"
            );
        }
        // Off on a model that cannot turn it off lands on its weakest level.
        let mut object = Map::new();
        assert!(emit_messages(
            &wire,
            &profile,
            ThinkingLevel::Off,
            Some(1_000_000),
            &mut object
        ));
        assert_eq!(object["thinking"]["budget_tokens"], json!(1_024));

        // The budget always stays strictly below max_tokens: a 24,576-token
        // table step in a 20,000-token reply is sent as 19,999.
        let mut object = Map::new();
        assert!(emit_messages(
            &wire,
            &profile,
            ThinkingLevel::High,
            Some(20_000),
            &mut object
        ));
        assert_eq!(object["thinking"]["budget_tokens"], json!(19_999));
    }

    #[test]
    fn gemini_emits_thinking_config() {
        let profile = profile(GEMINI_TABLE_LEVELS);
        let table = ThinkingWire::budget_table(GEMINI_25_TABLE, ThinkingOff::LowestLevel);
        let mut native = json!({"generationConfig": {"maxOutputTokens": 64_000}});
        assert!(emit_gemini(
            &table,
            &profile,
            ThinkingLevel::High,
            &mut native
        ));
        assert_eq!(
            native["generationConfig"]["thinkingConfig"],
            json!({"thinkingBudget": 24_576})
        );

        // Gemini 3 takes a level.
        let levels = ThinkingWire::levels(ThinkingOff::LowestLevel);
        let mut native = json!({"generationConfig": {}});
        assert!(emit_gemini(
            &levels,
            &profile,
            ThinkingLevel::Medium,
            &mut native
        ));
        assert_eq!(
            native["generationConfig"]["thinkingConfig"],
            json!({"thinkingLevel": "medium"})
        );

        // Off on Gemini 2.5 Flash is a zero budget (its "off" form); on a
        // model that cannot turn off it is the weakest table step.
        let flash = ThinkingWire::budget_table(GEMINI_25_TABLE, ThinkingOff::EffortNone);
        let mut native = json!({"generationConfig": {"maxOutputTokens": 4_096}});
        assert!(emit_gemini(
            &flash,
            &profile,
            ThinkingLevel::Off,
            &mut native
        ));
        assert_eq!(
            native["generationConfig"]["thinkingConfig"],
            json!({"thinkingBudget": 0})
        );
        let mut native = json!({"generationConfig": {"maxOutputTokens": 4_096}});
        assert!(emit_gemini(
            &table,
            &profile,
            ThinkingLevel::Off,
            &mut native
        ));
        assert_eq!(
            native["generationConfig"]["thinkingConfig"],
            json!({"thinkingBudget": 1_024})
        );
    }
}
