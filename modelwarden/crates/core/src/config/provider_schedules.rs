//! Time-window provider schedules.
//!
//! Two configuration surfaces share these rule types:
//!
//! - **Global layer** — `ModelWardenConfig.provider_schedules`, keyed
//!   `account_ref → model → ScheduleRuleSet`. The ruleset wraps its rules in a
//!   `rules` vec.
//! - **Binding layer** — `ProviderConfig.time_schedule`, a `BindingSchedule`
//!   that embeds `rules` directly because mode + enabled already wrap them.
//!   This asymmetry is intentional: the binding carries per-binding controls
//!   alongside its rules, while global combos are pure rule sets.
//!
//! Structural violations (unparseable cron expressions, invalid timezone) are
//! hard-failed by [`validate_provider_schedules`] during config
//! load/validation. Dangling combos (account/model no longer routed) are
//! handled tolerantly at runtime by the warn-drop sanitizer (evaluator task).
//!
//! Cron dialect is pinned to standard 5-field (`min hour dom month dow`);
//! see [`validate_cron_expression`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Duration};
use serde::de::{self, DeserializeSeed, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use super::ModelWardenConfig;
use crate::types::ProviderEntry;

/// Number of fields required by the pinned standard cron dialect:
/// minute, hour, day-of-month, month, day-of-week.
const CRON_FIELD_COUNT: usize = 5;

/// Kind of a schedule rule. Serialized lowercase snake_case
/// (`allow_only`, `deny`, `pin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleRuleKind {
    /// Provider is eligible only inside the window.
    AllowOnly,
    /// Provider is ineligible inside the window.
    Deny,
    /// Provider is promoted to the front of the candidate list during the
    /// window; failover continues as normal.
    Pin,
}

/// A single time-window rule: the window runs from the most recent match of
/// [`ScheduleRule::cron_start`] to the next match of
/// [`ScheduleRule::cron_end`] after that start. Midnight-crossing windows
/// fall out naturally from those semantics.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ScheduleRule {
    pub kind: ScheduleRuleKind,
    pub cron_start: String,
    pub cron_end: String,
}

/// A set of schedule rules for one (account_ref × model) combo.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleRuleSet {
    #[serde(default)]
    pub rules: Vec<ScheduleRule>,
}

/// How a route binding combines its own rules with the global layer.
/// Serialized lowercase snake_case (`inherit`, `override`, `ignore_global`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingScheduleMode {
    #[default]
    Inherit,
    Override,
    IgnoreGlobal,
}

fn default_binding_enabled() -> bool {
    true
}

/// Per-route-binding schedule controls. `enabled = false` switches off this
/// binding's OWN rules only; global schedules still apply unless
/// [`BindingScheduleMode::IgnoreGlobal`] is set.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BindingSchedule {
    #[serde(default)]
    pub mode: BindingScheduleMode,
    #[serde(default)]
    pub rules: Vec<ScheduleRule>,
    #[serde(default = "default_binding_enabled")]
    pub enabled: bool,
}

/// Custom map deserializer for `config.provider_schedules` that rejects
/// duplicate JSON keys at BOTH levels instead of letting serde silently
/// collapse them (last value wins).
///
/// On a repeated outer key this fails deserialization with the contractual
/// message `duplicate key "<account_ref>" in provider_schedules`; on a
/// repeated inner key with `duplicate key "<model>" in
/// provider_schedules[<account_ref>]`. Startup load, hot-reload, and
/// dashboard config writes all hard-fail uniformly at the serde layer.
pub fn deny_duplicate_schedule_keys<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, BTreeMap<String, ScheduleRuleSet>>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_map(OuterSchedulesVisitor)
}

struct OuterSchedulesVisitor;

impl<'de> Visitor<'de> for OuterSchedulesVisitor {
    type Value = BTreeMap<String, BTreeMap<String, ScheduleRuleSet>>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a map of account refs to model schedule maps")
    }

    fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut map = BTreeMap::new();
        while let Some(account_ref) = access.next_key::<String>()? {
            if map.contains_key(&account_ref) {
                return Err(de::Error::custom(format!(
                    "duplicate key \"{account_ref}\" in provider_schedules"
                )));
            }
            let models = access.next_value_seed(InnerSchedulesSeed {
                account_ref: &account_ref,
            })?;
            map.insert(account_ref, models);
        }
        Ok(map)
    }
}

struct InnerSchedulesSeed<'a> {
    account_ref: &'a str,
}

impl<'de> DeserializeSeed<'de> for InnerSchedulesSeed<'_> {
    type Value = BTreeMap<String, ScheduleRuleSet>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(InnerSchedulesVisitor {
            account_ref: self.account_ref,
        })
    }
}

struct InnerSchedulesVisitor<'a> {
    account_ref: &'a str,
}

impl<'de> Visitor<'de> for InnerSchedulesVisitor<'_> {
    type Value = BTreeMap<String, ScheduleRuleSet>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a map of model names to schedule rule sets")
    }

    fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut map = BTreeMap::new();
        while let Some(model) = access.next_key::<String>()? {
            if map.contains_key(&model) {
                return Err(de::Error::custom(format!(
                    "duplicate key \"{model}\" in provider_schedules[{}]",
                    self.account_ref
                )));
            }
            let ruleset = access.next_value::<ScheduleRuleSet>()?;
            map.insert(model, ruleset);
        }
        Ok(map)
    }
}

/// Maps one standard-cron day-of-week number to the `cron` crate's numbering.
///
/// Contract (standard cron): 0 = Sunday, 1..6 = Monday..Saturday, and 7 is an
/// alias for Sunday. The `cron` crate instead numbers 1 = Sunday..7 =
/// Saturday, so Sunday maps to 1 and everything else shifts up by one.
fn remap_dow_number(token: &str) -> String {
    match token.parse::<u8>() {
        Ok(0 | 7) => "1".to_string(),
        Ok(n @ 1..=6) => (n + 1).to_string(),
        // Not a day-of-week number; pass through verbatim so the crate
        // produces its own (clearer) parse error downstream.
        _ => token.to_string(),
    }
}

fn remap_dow_range(lo: u8, hi: u8, step: Option<&str>) -> String {
    if lo > hi {
        return match step {
            Some(step) => format!("{lo}-{hi}/{step}"),
            None => format!("{lo}-{hi}"),
        };
    }
    if hi == 7 {
        if lo == 0 {
            return match step {
                Some(step) => format!("1-7/{step}"),
                None => "1-7".to_string(),
            };
        }
        if lo == 7 {
            return match step {
                Some(step) => format!("1/{step}"),
                None => "1".to_string(),
            };
        }
        let range_part = if lo == 6 {
            "7".to_string()
        } else {
            format!("{}-7", lo + 1)
        };
        return match step {
            None => format!("{range_part},1"),
            Some(step) => match step.parse::<u32>() {
                Ok(step_num) if step_num > 0 => {
                    let hits_sunday = u32::from(7 - lo).is_multiple_of(step_num);
                    let stepped = format!("{}-7/{step}", lo + 1);
                    if hits_sunday {
                        format!("{stepped},1")
                    } else {
                        stepped
                    }
                }
                _ => format!("{range_part}/{step}"),
            },
        };
    }
    let remapped = format!("{}-{}", lo + 1, hi + 1);
    match step {
        Some(step) => format!("{remapped}/{step}"),
        None => remapped,
    }
}

/// Rewrites every numeric token in the range/list portion of a day-of-week
/// field to crate numbering (`0`/`7` -> `1`, `1..=6` -> `2..=7`), remapping
/// ranges ending in `7` (`0-7` -> `1-7`, `1-7` -> `2-7,1`, `5-7` -> `6-7,1`,
/// `7-7` -> `1`) instead of collapsing `7` inside a range to `1`, while
/// preserving step denominators after `/` verbatim (so `*/2` stays `*/2` and
/// `*/0` stays `*/0` and is rejected).
fn remap_dow_field_to_crate(field: &str) -> String {
    field
        .split(',')
        .map(|item| {
            let (base, step) = match item.split_once('/') {
                Some((base, step)) => (base, Some(step)),
                None => (item, None),
            };
            if let Some((lo_tok, hi_tok)) = base.split_once('-')
                && !hi_tok.contains('-')
                && let (Ok(lo), Ok(hi)) = (lo_tok.parse::<u8>(), hi_tok.parse::<u8>())
                && lo <= 7
                && hi <= 7
            {
                return remap_dow_range(lo, hi, step);
            }
            let mut out = String::with_capacity(item.len());
            let mut token = String::new();
            for character in base.chars() {
                if character.is_ascii_digit() {
                    token.push(character);
                    continue;
                }
                if !token.is_empty() {
                    out.push_str(&remap_dow_number(&token));
                    token.clear();
                }
                out.push(character);
            }
            if !token.is_empty() {
                out.push_str(&remap_dow_number(&token));
            }
            if let Some(step) = step {
                out.push('/');
                out.push_str(step);
            }
            out
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_cron_month_value(token: &str) -> Option<u32> {
    if let Ok(n) = token.parse::<u32>() {
        return (1..=12).contains(&n).then_some(n);
    }
    match token.to_ascii_uppercase().as_str() {
        "JAN" => Some(1),
        "FEB" => Some(2),
        "MAR" => Some(3),
        "APR" => Some(4),
        "MAY" => Some(5),
        "JUN" => Some(6),
        "JUL" => Some(7),
        "AUG" => Some(8),
        "SEP" => Some(9),
        "OCT" => Some(10),
        "NOV" => Some(11),
        "DEC" => Some(12),
        _ => None,
    }
}

fn parse_cron_field_values(
    field: &str,
    min: u32,
    max: u32,
    parse_token: fn(&str) -> Option<u32>,
) -> Option<Vec<u32>> {
    let mut values = BTreeSet::new();
    for item in field.split(',') {
        let (base, step) = match item.split_once('/') {
            Some((b, s)) => {
                let step = s.parse::<u32>().ok()?;
                if step == 0 {
                    return None;
                }
                (b, step)
            }
            None => (item, 1),
        };
        let (start, end) = if base == "*" || base == "?" {
            (min, max)
        } else if let Some((lo, hi)) = base.split_once('-') {
            let lo = parse_token(lo)?;
            let hi = parse_token(hi)?;
            if lo > hi {
                return None;
            }
            (lo, hi)
        } else {
            let single = parse_token(base)?;
            if step == 1 {
                values.insert(single);
                continue;
            }
            (single, max)
        };
        let mut current = start;
        while current <= end {
            values.insert(current);
            current = match current.checked_add(step) {
                Some(next) => next,
                None => break,
            };
        }
    }
    (!values.is_empty()).then(|| values.into_iter().collect())
}

fn max_days_in_month_any_year(month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 29, // allow Feb 29 (leap years)
        _ => 0,
    }
}

/// Reject cron expressions whose day-of-month and month fields can never match
/// any calendar date in any year (e.g. Feb 30, Feb 31, Apr 31).
fn validate_dom_month_satisfiability(dom_field: &str, month_field: &str) -> Result<(), String> {
    let parse_dom = |tok: &str| tok.parse::<u32>().ok().filter(|n| (1..=31).contains(n));
    let Some(doms) = parse_cron_field_values(dom_field, 1, 31, parse_dom) else {
        return Ok(());
    };
    let Some(months) = parse_cron_field_values(month_field, 1, 12, parse_cron_month_value) else {
        return Ok(());
    };
    let possible = months
        .iter()
        .any(|m| doms.iter().any(|d| *d <= max_days_in_month_any_year(*m)));
    if !possible {
        return Err(format!(
            "day-of-month \"{dom_field}\" and month \"{month_field}\" never form a valid calendar date"
        ));
    }
    Ok(())
}

fn has_zero_cron_step(field: &str) -> bool {
    field.split(',').any(|item| {
        item.split_once('/')
            .is_some_and(|(_, step)| step.parse::<u32>().is_ok_and(|n| n == 0))
    })
}

/// Compiles one standard 5-field cron expression into the `cron` crate's
/// schedule format (seconds-first) with day-of-week semantics normalized so
/// that persisted configs always mean standard cron (0 = Sunday, 7 = Sunday
/// alias). This is the SINGLE compile path: validation and the evaluator both
/// go through it, so what validates is exactly what runs.
pub fn compile_standard_cron(expr: &str) -> Result<cron::Schedule, String> {
    let trimmed = expr.trim();
    let field_count = trimmed.split_whitespace().count();
    if field_count != CRON_FIELD_COUNT {
        return Err(format!(
            "cron expression \"{expr}\" must use the standard 5-field dialect \
             (minute hour day-of-month month day-of-week); found {field_count} field(s)"
        ));
    }
    let mut fields: Vec<String> = trimmed.split_whitespace().map(str::to_string).collect();
    for field in &fields {
        if has_zero_cron_step(field) {
            return Err(format!(
                "cron expression \"{expr}\" contains an invalid /0 step"
            ));
        }
    }
    validate_dom_month_satisfiability(&fields[2], &fields[3])
        .map_err(|reason| format!("cron expression \"{expr}\" is invalid: {reason}"))?;
    let dow_field = fields.pop().unwrap_or_default();
    fields.push(remap_dow_field_to_crate(&dow_field));
    let compiled = format!("0 {}", fields.join(" "));
    cron::Schedule::from_str(&compiled)
        .map_err(|error| format!("cron expression \"{expr}\" is invalid: {error}"))
}

/// Validates one cron expression against the pinned standard 5-field dialect.
///
/// Expressions with more than five fields (e.g. a leading seconds field) or
/// fewer are rejected with a clear message; otherwise the expression is
/// compiled through [`compile_standard_cron`].
pub fn validate_cron_expression(expr: &str) -> Result<(), String> {
    compile_standard_cron(expr).map(|_| ())
}

fn validate_rule(prefix: &str, rule: &ScheduleRule, errors: &mut Vec<String>) {
    if let Err(error) = validate_cron_expression(&rule.cron_start) {
        errors.push(format!("{prefix}.cron_start: {error}"));
    }
    if let Err(error) = validate_cron_expression(&rule.cron_end) {
        errors.push(format!("{prefix}.cron_end: {error}"));
    }
}

/// Validation wiring for all schedule state: optional IANA `timezone`,
/// global `provider_schedules`, and every route binding's `time_schedule`.
/// Returns one error string per violation; structural only.
pub(crate) fn validate_provider_schedules(config: &ModelWardenConfig) -> Vec<String> {
    let mut errors = Vec::new();

    if let Some(timezone) = &config.timezone
        && chrono_tz::Tz::from_str(timezone.trim()).is_err()
    {
        errors.push(format!(
            "timezone '{timezone}' is not a valid IANA time zone name"
        ));
    }

    for (account_ref, models) in &config.provider_schedules {
        for (model, ruleset) in models {
            for (index, rule) in ruleset.rules.iter().enumerate() {
                validate_rule(
                    &format!("provider_schedules.{account_ref}.{model}.rules[{index}]"),
                    rule,
                    &mut errors,
                );
            }
        }
    }

    for (route_name, providers) in &config.route {
        for (index, provider) in providers.iter().enumerate() {
            let Some(schedule) = &provider.time_schedule else {
                continue;
            };
            for (rule_index, rule) in schedule.rules.iter().enumerate() {
                validate_rule(
                    &format!("route.{route_name}[{index}].time_schedule.rules[{rule_index}]"),
                    rule,
                    &mut errors,
                );
            }
        }
    }

    errors
}

impl ModelWardenConfig {
    /// Tolerant runtime view of the global provider-schedule layer: keeps
    /// only `(account_ref × model)` combos that can still match a routed
    /// binding — some route binding whose RESOLVED account ref equals the
    /// combo's account ref and whose resolved model either matches the combo
    /// model or is empty (empty-model entries resolve their lookup key from
    /// the canonical/raw requested model at evaluation time, so any model
    /// may match them). Dangling combos are dropped with one warning each.
    ///
    /// Structural errors (unparseable crons, invalid timezone) are NOT
    /// checked here — validation owns those; this function never fails.
    /// Heartbeat-driven config applies bypass full validation, so the
    /// compiled snapshot must sanitize tolerantly instead (mirrors
    /// [`ModelWardenConfig::effective_model_aliases`]).
    pub fn effective_provider_schedules(
        &self,
    ) -> BTreeMap<String, BTreeMap<String, ScheduleRuleSet>> {
        let mut effective: BTreeMap<String, BTreeMap<String, ScheduleRuleSet>> = BTreeMap::new();
        // Resolved view of every routed binding: (account_ref, model key or
        // None for wildcard-empty). Reference-style bindings contribute their
        // RESOLVED account/model; unresolvable refs can never route traffic
        // so they match nothing.
        let mut routed_keys: Vec<(String, Option<String>)> = Vec::new();
        for providers in self.route.values() {
            for provider in providers {
                let Some(account_ref) = self.provider_account_ref(provider) else {
                    continue;
                };
                let model_key = self
                    .resolve_provider_config(provider)
                    .ok()
                    .map(|resolved| resolved.model)
                    .filter(|model| !model.is_empty());
                routed_keys.push((account_ref.to_string(), model_key));
            }
        }
        let matches_routed = |account_ref: &str, model: &str| {
            routed_keys.iter().any(|(routed_account, routed_model)| {
                routed_account == account_ref
                    && routed_model
                        .as_ref()
                        .is_none_or(|routed_model| routed_model == model)
            })
        };
        for (account_ref, models) in &self.provider_schedules {
            for (model, ruleset) in models {
                if !matches_routed(account_ref, model) {
                    tracing::warn!(
                        "dropping provider schedule combo {account_ref}/{model}: \
                         no matching routed binding"
                    );
                    continue;
                }
                effective
                    .entry(account_ref.clone())
                    .or_default()
                    .insert(model.clone(), ruleset.clone());
            }
        }
        effective
    }
}

// ============================================================================
// Evaluator
// ============================================================================

/// Backward search horizon for the most recent start-match and forward search
/// horizon for the window's end-match, in days. Normative bound from the plan.
const SEARCH_BOUND_DAYS: i64 = 366;

/// Timezone seam: the ONLY place evaluation-adjacent code resolves "server
/// local time". Resolution order: `TZ` env (IANA name) → `/etc/localtime`
/// symlink target (e.g. `../usr/share/zoneinfo/Europe/Athens`) → UTC with a
/// warning. Best-effort by design: deployments wanting a deterministic
/// timezone should set `config.timezone` explicitly.
///
/// Tested only in `crates/core/tests/local_timezone_env_test.rs` (dedicated
/// single-threaded binary under pinned `TZ`) plus pure unit tests for the
/// symlink-path parser, to avoid parallel-test env races.
pub fn local_timezone() -> chrono_tz::Tz {
    if let Ok(tz) = std::env::var("TZ")
        && let Some(parsed) = parse_iana_name(tz.trim())
    {
        return parsed;
    }
    if let Some(parsed) = parse_localtime_symlink() {
        return parsed;
    }
    tracing::warn!(
        "no TZ env and no resolvable /etc/localtime symlink; provider \
         schedule windows default to UTC — set config.timezone for \
         deterministic behavior"
    );
    chrono_tz::UTC
}

/// Resolve the timezone used by schedule evaluation and dashboard displays.
pub fn effective_timezone(config: &ModelWardenConfig) -> chrono_tz::Tz {
    if let Some(raw) = config.timezone.as_deref() {
        if let Ok(tz) = chrono_tz::Tz::from_str(raw.trim()) {
            return tz;
        }
        tracing::error!(
            timezone = %raw,
            "configured provider schedule timezone is invalid; falling back to local timezone"
        );
    }
    local_timezone()
}

/// Parses an IANA timezone name, rejecting empty input.
fn parse_iana_name(name: &str) -> Option<chrono_tz::Tz> {
    if name.is_empty() {
        return None;
    }
    chrono_tz::Tz::from_str(name).ok()
}

/// Reads `/etc/localtime` and derives the IANA name from its symlink target
/// when it points into a zoneinfo database.
fn parse_localtime_symlink() -> Option<chrono_tz::Tz> {
    let target = std::fs::read_link("/etc/localtime").ok()?;
    parse_localtime_from_target(&target.to_string_lossy())
}

/// Extracts `Area/Location` after the LAST `zoneinfo/` marker of a symlink
/// target and parses it as an IANA name.
fn parse_localtime_from_target(target: &str) -> Option<chrono_tz::Tz> {
    let marker = "zoneinfo/";
    let idx = target.rfind(marker)?;
    let name = target[idx + marker.len()..].trim_start_matches('/');
    parse_iana_name(name)
}

/// One schedule rule with its two cron expressions parsed once.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub kind: ScheduleRuleKind,
    /// Original standard-cron expression; identity key for per-request
    /// window dedup across entries/rules sharing the same window.
    pub cron_start: String,
    pub cron_end: String,
    /// `None` indicates compilation failed on a gating rule (`Deny` /
    /// `AllowOnly`); evaluation fails closed instead of dropping the rule and
    /// widening access (`r33-sched-2`).
    start: Option<cron::Schedule>,
    end: Option<cron::Schedule>,
}

impl CompiledRule {
    /// Parses both crons. Returns `None` for invalid `Pin` rules (reordering
    /// cannot widen access), and retains invalid `Deny` / `AllowOnly` rules
    /// with `start`/`end = None` so evaluation fails closed instead of
    /// widening access.
    fn compile(rule: &ScheduleRule) -> Option<CompiledRule> {
        let start = compile_standard_cron(&rule.cron_start).ok();
        let end = compile_standard_cron(&rule.cron_end).ok();
        match (start, end) {
            (Some(start), Some(end)) => Some(CompiledRule {
                kind: rule.kind,
                cron_start: rule.cron_start.clone(),
                cron_end: rule.cron_end.clone(),
                start: Some(start),
                end: Some(end),
            }),
            _ => match rule.kind {
                ScheduleRuleKind::Deny | ScheduleRuleKind::AllowOnly => {
                    tracing::error!(
                        kind = ?rule.kind,
                        cron_start = %rule.cron_start,
                        cron_end = %rule.cron_end,
                        "retaining invalid provider schedule gating rule in fail-closed state"
                    );
                    Some(CompiledRule {
                        kind: rule.kind,
                        cron_start: rule.cron_start.clone(),
                        cron_end: rule.cron_end.clone(),
                        start: None,
                        end: None,
                    })
                }
                ScheduleRuleKind::Pin => {
                    tracing::warn!(
                        kind = ?rule.kind,
                        cron_start = %rule.cron_start,
                        cron_end = %rule.cron_end,
                        "dropping invalid provider schedule pin rule during compilation"
                    );
                    None
                }
            },
        }
    }

    fn compile_all(rules: &[ScheduleRule]) -> Vec<CompiledRule> {
        let mut compiled = Vec::with_capacity(rules.len());
        for rule in rules {
            if let Some(entry) = CompiledRule::compile(rule) {
                compiled.push(entry);
            }
        }
        compiled
    }
}

/// A route binding's compiled schedule controls + rules.
#[derive(Debug, Clone)]
pub struct CompiledBinding {
    pub mode: BindingScheduleMode,
    pub enabled: bool,
    pub rules: Vec<CompiledRule>,
}

impl CompiledBinding {
    fn compile(schedule: &BindingSchedule) -> Self {
        Self {
            mode: schedule.mode,
            enabled: schedule.enabled,
            rules: CompiledRule::compile_all(&schedule.rules),
        }
    }
}

/// Immutable snapshot of every time-window rule in the config, parsed once at
/// config apply. Construction is infallible from VALIDATED input: validation
/// guarantees every cron parses and the timezone resolves, so invalid rules
/// are silently dropped here as a defensive measure ("rule inactive") rather
/// than panicking — the invariant is documented, not enforced by type.
#[derive(Debug, Clone, Default)]
pub struct CompiledSchedules {
    /// Resolved IANA timezone: config value, else [`local_timezone`].
    pub timezone: chrono_tz::Tz,
    /// True when `config.timezone` was configured to an unparseable value;
    /// gating rules (`Deny` / `AllowOnly`) fail closed without dropping
    /// unscheduled providers (`r33-sched-2`).
    invalid_timezone: bool,
    /// Global layer: account_ref → model → compiled rules.
    global: BTreeMap<String, BTreeMap<String, Vec<CompiledRule>>>,
    /// Binding layer keyed by the exact value carried on a resolved route
    /// entry. Equal schedules share their parsed cron state; bindings with the
    /// same provider identity but different schedules remain independent.
    bindings: BTreeMap<BindingSchedule, CompiledBinding>,
}

impl CompiledSchedules {
    pub fn from_config(config: &ModelWardenConfig) -> Self {
        let invalid_timezone = config
            .timezone
            .as_deref()
            .is_some_and(|raw| chrono_tz::Tz::from_str(raw.trim()).is_err());
        let timezone = effective_timezone(config);

        let mut global = BTreeMap::new();
        // Tolerant sanitize: dangling combos (no routed binding can ever
        // match them) are warn-dropped instead of failing the apply —
        // heartbeat-driven applies bypass full validation.
        for (account_ref, models) in &config.effective_provider_schedules() {
            let mut entry = BTreeMap::new();
            for (model, ruleset) in models {
                let compiled = CompiledRule::compile_all(&ruleset.rules);
                if !compiled.is_empty() {
                    entry.insert(model.clone(), compiled);
                }
            }
            if !entry.is_empty() {
                global.insert(account_ref.clone(), entry);
            }
        }

        let mut bindings = BTreeMap::new();
        for providers in config.route.values() {
            for provider in providers {
                let Some(schedule) = &provider.time_schedule else {
                    continue;
                };
                bindings
                    .entry(schedule.clone())
                    .or_insert_with(|| CompiledBinding::compile(schedule));
            }
        }

        CompiledSchedules {
            timezone,
            invalid_timezone,
            global,
            bindings,
        }
    }
}

/// Half-open `[start, end)` window for one rule at evaluation time.
/// `end = None` means the end cron never fired within the forward search
/// bound — the window remains open.
#[derive(Debug, Clone, Copy)]
struct RuleWindow {
    start: DateTime<chrono_tz::Tz>,
    end: Option<DateTime<chrono_tz::Tz>>,
}

impl RuleWindow {
    fn is_active(&self, now: DateTime<chrono_tz::Tz>) -> bool {
        self.start <= now && self.end.is_none_or(|end| now < end)
    }
}

/// Computes the window containing `now` for one rule: active iff
/// `now ∈ [most recent start-match, next end-match after that start)`.
///
/// Backward search for the start-match is bounded to
/// [`SEARCH_BOUND_DAYS`] before `now`; none found → `None` (rule inactive).
/// Forward search for the end-match is bounded to [`SEARCH_BOUND_DAYS`]
/// after that start; none found → open-ended window.
///
/// Cost note: this ordinary path uses forward iteration to locate the most
/// recent start-match and is amortized by evaluating each DISTINCT window
/// once per request (see [`evaluate`]). The pinned `cron` crate also exposes
/// reverse iteration, but the narrow optimization below is restricted to
/// identical UTC start/end expressions; all other windows retain this path.
/// Hard iteration cap per forward cron search in [`compute_window`].
/// A `* * * * *` expression across 366 days + DST margin produces ~527,400
/// instants; 600,000 keeps every valid schedule exact while bounding CPU.
const MAX_WINDOW_ITERATIONS: usize = 600_000;

#[derive(Debug, Clone, Copy)]
enum WindowLookup {
    Found(RuleWindow),
    Inactive,
    Exhausted,
}

fn compute_window(
    rule: &CompiledRule,
    start_sched: &cron::Schedule,
    end_sched: &cron::Schedule,
    now_local: DateTime<chrono_tz::Tz>,
) -> WindowLookup {
    // The cron iterator walks local wall time. Inside a repeated (fall-back)
    // hour it yields both offsets of each wall time before the next one
    // (02:00 CEST, 02:00 CET, 02:01 CEST, …), so its candidates are out of
    // order in absolute time by up to one clock change. Both searches pick by
    // instant and look one clock change past their bound (2026-10-25: a
    // deny-every-minute rule stopped excluding during the repeated hour).
    let shift = max_wall_clock_shift();
    let lower = now_local - Duration::days(SEARCH_BOUND_DAYS);
    let mut latest_start: Option<DateTime<chrono_tz::Tz>> = None;
    for (iterations, candidate) in start_sched.after(&lower).enumerate() {
        if iterations >= MAX_WINDOW_ITERATIONS {
            tracing::warn!(
                cron_start = %rule.cron_start,
                "provider schedule start search reached iteration cap; failing closed"
            );
            return WindowLookup::Exhausted;
        }
        if candidate > now_local + shift {
            break;
        }
        if candidate <= now_local && latest_start.is_none_or(|latest| candidate > latest) {
            latest_start = Some(candidate);
        }
    }
    let Some(start) = latest_start else {
        return WindowLookup::Inactive;
    };
    let upper = start + Duration::days(SEARCH_BOUND_DAYS);
    // `after(start)` skips wall times before the start's own, which for a
    // start in the first offset can still lie after it in the second offset;
    // begin one clock change earlier and keep only later instants.
    let mut end: Option<DateTime<chrono_tz::Tz>> = None;
    for (iterations, candidate) in end_sched.after(&(start - shift)).enumerate() {
        if iterations >= MAX_WINDOW_ITERATIONS {
            tracing::warn!(
                cron_end = %rule.cron_end,
                "provider schedule end search reached iteration cap; failing closed"
            );
            return WindowLookup::Exhausted;
        }
        if candidate > end.unwrap_or(upper) + shift {
            break;
        }
        if candidate > start
            && candidate <= upper
            && end.is_none_or(|earliest| candidate < earliest)
        {
            end = Some(candidate);
        }
    }
    WindowLookup::Found(RuleWindow { start, end })
}

/// The largest jump any zone's wall clock makes at once (Antarctica/Troll
/// changes by two hours), with a margin.
fn max_wall_clock_shift() -> Duration {
    Duration::hours(3)
}

/// Computes only the active/inactive result for an identical UTC start/end
/// schedule. The next matching end after the latest matching start is
/// necessarily in the future, so the window is active exactly when at least
/// one matching start exists strictly inside the existing backward search
/// bound. Keeping this as a boolean avoids fabricating a `RuleWindow` whose
/// `start` is not the latest match. Non-UTC callers stay on `compute_window`
/// because ambiguous local times require the existing iterator behavior.
fn compute_identical_window_active(
    rule: &CompiledRule,
    start_sched: &cron::Schedule,
    now_local: DateTime<chrono_tz::Tz>,
) -> bool {
    debug_assert_eq!(rule.cron_start, rule.cron_end);
    debug_assert_eq!(now_local.timezone(), chrono_tz::UTC);
    let lower = now_local - Duration::days(SEARCH_BOUND_DAYS);
    start_sched
        .after(&lower)
        .next()
        .is_some_and(|candidate| candidate <= now_local)
}

/// Result of one evaluation pass.
#[derive(Debug, Clone, Default)]
pub struct EvaluationOutcome {
    /// Eligible entries: active-pin entries first, then the rest — a stable
    /// partition preserving the input (priority) order within each group.
    pub ordered_eligible: Vec<ProviderEntry>,
    /// Exact excluded candidates in input order, retaining each binding's
    /// priority, model, capabilities and schedule for downstream decisions.
    pub time_excluded_entries: Vec<ProviderEntry>,
    /// Coarse excluded identities for summary logging and empty-route checks.
    /// Use `time_excluded_entries` when individual bindings matter.
    pub time_excluded_names: BTreeSet<(String, Option<String>)>,
}

/// Pure time-window evaluator over provider candidates.
///
/// - `now_local` MUST be injected by the caller (no wall-clock reads here).
///   Use `schedules.timezone` on the caller side to compute it.
/// - Each DISTINCT rule window is computed once per call regardless of how
///   many entries share it (memoized in a request-local cache invalidated by
///   construction — windows are recomputed fresh next call since `now` may
///   have advanced past a previous `end`).
/// - A binding schedule belongs to the exact entry carrying it. `route_name`
///   remains in the interface for callers that also track route identity, but
///   does not gate an entry's own rules.
/// - Combination algorithm: any matching deny → ineligible; any allow_only
///   present with no match → ineligible; same-kind rules OR together; pin
///   matches affect ordering only, never eligibility.
pub fn evaluate(
    entries: &[ProviderEntry],
    schedules: &CompiledSchedules,
    _route_name: Option<&str>,
    canonical_model: Option<&str>,
    raw_model: &str,
    now_local: DateTime<chrono_tz::Tz>,
) -> EvaluationOutcome {
    // Request-local window memoization keyed by rule identity (start, end).
    let mut windows: HashMap<(String, String), WindowLookup> = HashMap::new();
    // Identical UTC start/end expressions need only establish whether one
    // match exists in the bounded past; cache that boolean separately rather
    // than constructing a synthetic latest-match RuleWindow. Non-UTC
    // identical expressions use the ordinary RuleWindow path below.
    let mut identical_active: HashMap<String, bool> = HashMap::new();

    fn window_for(
        windows: &mut HashMap<(String, String), WindowLookup>,
        rule: &CompiledRule,
        start_sched: &cron::Schedule,
        end_sched: &cron::Schedule,
        now_local: DateTime<chrono_tz::Tz>,
    ) -> WindowLookup {
        let key = (rule.cron_start.clone(), rule.cron_end.clone());
        if let Some(cached) = windows.get(&key) {
            return *cached;
        }
        let computed = compute_window(rule, start_sched, end_sched, now_local);
        windows.insert(key, computed);
        computed
    }

    fn identical_window_for(
        active: &mut HashMap<String, bool>,
        rule: &CompiledRule,
        start_sched: &cron::Schedule,
        now_local: DateTime<chrono_tz::Tz>,
    ) -> bool {
        let key = rule.cron_start.clone();
        if let Some(cached) = active.get(&key) {
            return *cached;
        }
        let computed = compute_identical_window_active(rule, start_sched, now_local);
        active.insert(key, computed);
        computed
    }

    let mut pinned: Vec<&ProviderEntry> = Vec::new();
    let mut rest: Vec<&ProviderEntry> = Vec::new();
    let mut outcome = EvaluationOutcome::default();

    for entry in entries {
        let model_key: &str = if entry.model.is_empty() {
            canonical_model.unwrap_or(raw_model)
        } else {
            &entry.model
        };

        let mut effective: Vec<&CompiledRule> = Vec::new();

        // Each entry carries the schedule of its exact route binding. The
        // compiled snapshot normally contains the same value. A route-cache /
        // snapshot transition can briefly expose an older value, so compile
        // that value locally rather than silently weakening its rules.
        let fallback_binding = entry.time_schedule.as_ref().and_then(|schedule| {
            (!schedules.bindings.contains_key(schedule)).then(|| CompiledBinding::compile(schedule))
        });
        let matching_binding = entry.time_schedule.as_ref().and_then(|schedule| {
            schedules
                .bindings
                .get(schedule)
                .or(fallback_binding.as_ref())
        });
        // A binding exists for this exact candidate; collect its gating decisions.
        // `override` suppresses the global layer ONLY while the binding's own
        // rules are enabled — a disabled binding defers back to global (the
        // `enabled` checkbox governs own rules exclusively; only
        // `ignore_global` unconditionally suppresses global).
        let global_suppressed = matching_binding.is_some_and(|binding| {
            binding.mode == BindingScheduleMode::Override && binding.enabled
        });
        let ignore_global = matching_binding
            .is_some_and(|binding| binding.mode == BindingScheduleMode::IgnoreGlobal);

        if !ignore_global
            && !global_suppressed
            && let Some(account_ref) = &entry.account_ref
            && let Some(models) = schedules.global.get(account_ref)
            && let Some(rules) = models.get(model_key)
        {
            effective.extend(rules.iter());
        }

        // Binding layer: own rules require `enabled`.
        if let Some(binding) = matching_binding
            && binding.enabled
        {
            effective.extend(binding.rules.iter());
        }

        if effective.is_empty() {
            rest.push(entry);
            continue;
        }

        let mut denied = false;
        let mut has_allow_only = false;
        let mut allow_match = false;
        let mut pin_match = false;
        for rule in effective {
            let active = match (&rule.start, &rule.end) {
                (Some(start_sched), Some(end_sched)) if !schedules.invalid_timezone => {
                    if rule.cron_start == rule.cron_end && now_local.timezone() == chrono_tz::UTC {
                        identical_window_for(&mut identical_active, rule, start_sched, now_local)
                    } else {
                        match window_for(&mut windows, rule, start_sched, end_sched, now_local) {
                            WindowLookup::Found(window) => window.is_active(now_local),
                            WindowLookup::Inactive => false,
                            WindowLookup::Exhausted => match rule.kind {
                                ScheduleRuleKind::Deny => true,
                                ScheduleRuleKind::AllowOnly | ScheduleRuleKind::Pin => false,
                            },
                        }
                    }
                }
                _ => match rule.kind {
                    ScheduleRuleKind::Deny => true,
                    ScheduleRuleKind::AllowOnly | ScheduleRuleKind::Pin => false,
                },
            };
            match rule.kind {
                ScheduleRuleKind::Deny => denied |= active,
                ScheduleRuleKind::AllowOnly => {
                    has_allow_only = true;
                    allow_match |= active;
                }
                ScheduleRuleKind::Pin => pin_match |= active,
            }
        }

        let ineligible = denied || (has_allow_only && !allow_match);
        if ineligible {
            outcome.time_excluded_entries.push(entry.clone());
            outcome
                .time_excluded_names
                .insert((entry.name.clone(), entry.account_ref.clone()));
        } else if pin_match {
            pinned.push(entry);
        } else {
            rest.push(entry);
        }
    }

    outcome.ordered_eligible.reserve(pinned.len() + rest.len());
    for entry in pinned.into_iter().chain(rest) {
        outcome.ordered_eligible.push(entry.clone());
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ConfigError, ModelWardenConfig};

    #[test]
    fn localtime_symlink_parser_extracts_iana_name() {
        assert_eq!(
            parse_localtime_from_target("../usr/share/zoneinfo/Europe/Athens"),
            Some(chrono_tz::Europe::Athens)
        );
        assert_eq!(
            parse_localtime_from_target("/usr/share/zoneinfo/America/New_York"),
            Some(chrono_tz::America::New_York)
        );
        // Nested region with its own slash (e.g. Argentina/Buenos_Aires) and
        // repeated "zoneinfo/" segments resolve to the LAST marker.
        assert_eq!(
            parse_localtime_from_target("usr/share/zoneinfo/America/Argentina/Buenos_Aires"),
            Some(chrono_tz::America::Argentina::Buenos_Aires)
        );
        assert_eq!(parse_localtime_from_target(""), None);
        assert_eq!(
            parse_localtime_from_target("../usr/share/zoneinfo/Not/AZone"),
            None
        );
        assert_eq!(
            parse_localtime_from_target("/etc/localtime-hardlink-no-zoneinfo"),
            None
        );
    }

    fn base_config_json(extra: &str) -> String {
        format!(
            r#"{{
                "version": "schedules-test",
                "judge": {{}},
                "audit": {{"log_dir": "/tmp/mw-schedules-test", "retention_days": 7}}{extra}
            }}"#
        )
    }

    // --- Rule / mode serde ---

    #[test]
    fn schedule_rule_kind_serializes_snake_case_and_round_trips() {
        for (kind, wire) in [
            (ScheduleRuleKind::AllowOnly, "\"allow_only\""),
            (ScheduleRuleKind::Deny, "\"deny\""),
            (ScheduleRuleKind::Pin, "\"pin\""),
        ] {
            assert_eq!(serde_json::to_string(&kind).unwrap(), wire);
            let parsed: ScheduleRuleKind = serde_json::from_str(wire).unwrap();
            assert_eq!(parsed, kind);
        }
    }

    #[test]
    fn binding_schedule_mode_defaults_to_inherit_and_round_trips() {
        let schedule: BindingSchedule =
            serde_json::from_str(r#"{"rules": []}"#).expect("empty object uses defaults");
        assert_eq!(schedule.mode, BindingScheduleMode::Inherit);
        assert!(schedule.enabled);

        for (mode, wire) in [
            (BindingScheduleMode::Inherit, "\"inherit\""),
            (BindingScheduleMode::Override, "\"override\""),
            (BindingScheduleMode::IgnoreGlobal, "\"ignore_global\""),
        ] {
            assert_eq!(serde_json::to_string(&mode).unwrap(), wire);
            let parsed: BindingScheduleMode = serde_json::from_str(wire).unwrap();
            assert_eq!(parsed, mode);
        }
    }

    // --- Legacy compatibility / serialization shape ---

    #[test]
    fn legacy_config_without_schedule_fields_parses_unchanged() {
        let json = r#"{
            "version": "legacy-no-schedules",
            "route": {
                "surveyor": [{"name": "anthropic-direct", "endpoint": "https://api.anthropic.com/v1", "api_key": "sk-test", "format": "anthropic", "priority": 1}]
            },
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }"#;
        let config: ModelWardenConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.timezone, None);
        assert!(config.provider_schedules.is_empty());
        assert!(config.route["surveyor"][0].time_schedule.is_none());
        crate::config::validate_config(&config).unwrap();
    }

    #[test]
    fn serialized_output_omits_empty_schedule_state() {
        let config = ModelWardenConfig::default_valid();
        let serialized = serde_json::to_string(&config).unwrap();
        assert!(
            !serialized.contains("\"timezone\""),
            "timezone=None must be omitted: {serialized}"
        );
        assert!(
            !serialized.contains("\"provider_schedules\""),
            "empty provider_schedules must be omitted: {serialized}"
        );
        assert!(
            !serialized.contains("\"time_schedule\""),
            "None time_schedule must be omitted: {serialized}"
        );
    }

    // --- Round trip incl. resolve_provider_config propagation ---

    #[test]
    fn populated_schedules_round_trip_and_survive_resolve_provider_config() {
        let json = r#"{
            "version": "schedules-roundtrip",
            "timezone": "America/New_York",
            "provider_config_version": 2,
            "provider_accounts": {
                "acct": {
                    "display_name": "Account",
                    "api_key": "sk-test",
                    "transports": {
                        "chat": {"endpoint": "https://example.com/v1", "format": "openai", "auth_style": "bearer"}
                    }
                }
            },
            "provider_models": {
                "model-a": {"account_ref": "acct", "transport_ref": "chat", "model": "gpt-x"}
            },
            "route": {
                "surveyor": [
                    {"provider_ref": "model-a", "priority": 1, "time_schedule": {"mode": "override", "enabled": false, "rules": [{"kind": "allow_only", "cron_start": "0 22 * * *", "cron_end": "0 6 * * *"}]}}
                ]
            },
            "provider_schedules": {
                "acct": {
                    "gpt-x": {"rules": [{"kind": "deny", "cron_start": "30 8 * * 1-5", "cron_end": "0 12 * * 1-5"}]}
                }
            },
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }"#;
        let config: ModelWardenConfig = serde_json::from_str(json).unwrap();
        crate::config::validate_config(&config).unwrap();
        assert_eq!(config.timezone.as_deref(), Some("America/New_York"));

        let binding = &config.route["surveyor"][0];
        assert!(!binding.time_schedule.as_ref().unwrap().enabled);
        assert_eq!(
            binding.time_schedule.as_ref().unwrap().mode,
            BindingScheduleMode::Override
        );

        // Reference-style bindings must keep their schedule after resolution.
        let resolved = config.resolve_provider_config(binding).unwrap();
        assert_eq!(resolved.time_schedule, binding.time_schedule);

        // Full serialize → deserialize preserves everything.
        let round_tripped: ModelWardenConfig =
            serde_json::from_str(&serde_json::to_string_pretty(&config).unwrap()).unwrap();
        assert_eq!(round_tripped.timezone, config.timezone);
        assert_eq!(round_tripped.provider_schedules, config.provider_schedules);
        assert_eq!(
            round_tripped.route["surveyor"][0].time_schedule,
            binding.time_schedule
        );
    }

    // --- Cron / TZ validation ---

    #[test]
    fn invalid_hour_cron_rejected_at_full_config_parse() {
        let raw = base_config_json(
            r#",
            "provider_schedules": {
                "acct": {
                    "m": {"rules": [{"kind": "deny", "cron_start": "0 25 * * *", "cron_end": "0 6 * * *"}]}
                }
            }"#,
        );
        let config: ModelWardenConfig = serde_json::from_str(&raw).unwrap();
        let err = crate::config::validate_config(&config).unwrap_err();
        let ConfigError::Validation(errors) = err else {
            panic!("expected validation errors");
        };
        assert!(
            errors.iter().any(|e| e.contains("0 25 * * *")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn six_field_cron_rejected_with_clear_message() {
        let error = validate_cron_expression("0 30 8 * * 1-5").unwrap_err();
        assert!(
            error.contains("standard 5-field dialect") && error.contains("6 field"),
            "unexpected message: {error}"
        );

        let raw = base_config_json(
            r#",
            "route": {
                "r": [{"name": "p", "endpoint": "https://example.com/v1", "api_key": "k", "format": "openai", "priority": 1, "time_schedule": {"rules": [{"kind": "pin", "cron_start": "0 0 9 * * *", "cron_end": "0 0 17 * * *"}]}}]
            }"#,
        );
        let config: ModelWardenConfig = serde_json::from_str(&raw).unwrap();
        let err = crate::config::validate_config(&config).unwrap_err();
        let ConfigError::Validation(errors) = err else {
            panic!("expected validation errors");
        };
        assert!(
            errors
                .iter()
                .any(|e| e.contains("time_schedule") && e.contains("6 field")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn invalid_timezone_rejected() {
        let raw = base_config_json(r#", "timezone": "Not/AZone""#);
        let config: ModelWardenConfig = serde_json::from_str(&raw).unwrap();
        let err = crate::config::validate_config(&config).unwrap_err();
        let ConfigError::Validation(errors) = err else {
            panic!("expected validation errors");
        };
        assert!(
            errors
                .iter()
                .any(|e| e.contains("Not/AZone") && e.contains("IANA")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn valid_timezone_and_crons_pass_validation() {
        let raw = base_config_json(
            r#",
            "timezone": "Europe/Berlin",
            "provider_schedules": {
                "acct": {
                    "m": {"rules": [{"kind": "allow_only", "cron_start": "0 1 * * *", "cron_end": "0 5 * * *"}]}
                }
            }"#,
        );
        let config: ModelWardenConfig = serde_json::from_str(&raw).unwrap();
        assert!(crate::config::validate_config(&config).is_ok());
    }

    // --- Duplicate-key rejection at both levels ---

    #[test]
    fn duplicate_outer_key_fails_full_config_parse_with_exact_message() {
        let raw = base_config_json(
            r#",
            "provider_schedules": {
                "acct": {"m": {"rules": []}},
                "acct": {"other": {"rules": []}}
            }"#,
        );
        let err = serde_json::from_str::<ModelWardenConfig>(&raw)
            .expect_err("duplicate account key must fail full config parse");
        assert!(
            err.to_string()
                .contains("duplicate key \"acct\" in provider_schedules"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn duplicate_inner_key_fails_full_config_parse_with_exact_message() {
        let raw = base_config_json(
            r#",
            "provider_schedules": {
                "acct": {
                    "gpt-x": {"rules": []},
                    "gpt-x": {"rules": [{"kind": "deny", "cron_start": "0 1 * * *", "cron_end": "0 2 * * *"}]}
                }
            }"#,
        );
        let err = serde_json::from_str::<ModelWardenConfig>(&raw)
            .expect_err("duplicate model key must fail full config parse");
        assert!(
            err.to_string()
                .contains("duplicate key \"gpt-x\" in provider_schedules[acct]"),
            "unexpected message: {err}"
        );
    }

    // ========================================================================
    // Evaluator
    // ========================================================================

    use chrono::TimeZone;
    use chrono_tz::Tz;

    type TestInstant = DateTime<Tz>;

    fn at(tz: Tz, year: i32, month: u32, day: u32, hour: u32, minute: u32) -> TestInstant {
        let naive = chrono::NaiveDate::from_ymd_opt(year, month, day)
            .expect("valid test date")
            .and_hms_opt(hour, minute, 0)
            .expect("valid test time");
        tz.from_local_datetime(&naive)
            .single()
            .or_else(|| tz.from_local_datetime(&naive).earliest())
            .expect("test instant must exist in the given timezone")
    }

    fn utc_at(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> TestInstant {
        at(chrono_tz::UTC, year, month, day, hour, minute)
    }

    fn new_york_at(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> TestInstant {
        at(chrono_tz::America::New_York, year, month, day, hour, minute)
    }

    fn new_york_latest_at(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> TestInstant {
        let naive = chrono::NaiveDate::from_ymd_opt(year, month, day)
            .expect("valid test date")
            .and_hms_opt(hour, minute, 0)
            .expect("valid test time");
        chrono_tz::America::New_York
            .from_local_datetime(&naive)
            .latest()
            .expect("test instant must exist in the given timezone")
    }

    /// A UTC instant seen in `tz`: unambiguous inside a repeated hour.
    fn utc_in(tz: Tz, year: i32, month: u32, day: u32, hour: u32, minute: u32) -> TestInstant {
        utc_at(year, month, day, hour, minute).with_timezone(&tz)
    }

    fn rule(kind: ScheduleRuleKind, cron_start: &str, cron_end: &str) -> ScheduleRule {
        ScheduleRule {
            kind,
            cron_start: cron_start.to_string(),
            cron_end: cron_end.to_string(),
        }
    }

    fn binding_schedule(
        mode: BindingScheduleMode,
        enabled: bool,
        rules: Vec<ScheduleRule>,
    ) -> BindingSchedule {
        BindingSchedule {
            mode,
            enabled,
            rules,
        }
    }

    fn entry(
        name: &str,
        account_ref: Option<&str>,
        model: &str,
        priority: u32,
    ) -> crate::types::ProviderEntry {
        crate::types::ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: name.to_string(),
            endpoint: "https://example.com/v1".to_string(),
            api_key: "k".to_string(),
            auth: None,
            format: crate::types::ProviderFormat::OpenAI,
            priority,
            model: model.to_string(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: account_ref.map(str::to_string),
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        }
    }

    fn with_schedule(
        mut entry: crate::types::ProviderEntry,
        schedule: BindingSchedule,
    ) -> crate::types::ProviderEntry {
        entry.time_schedule = Some(schedule);
        entry
    }

    /// Builds a snapshot directly from raw layers (same-module access to the
    /// private fields keeps table-driven tests compact).
    fn compiled_with(
        timezone: Tz,
        global: &[(&str, &str, Vec<ScheduleRule>)],
        bindings: &[BindingSchedule],
    ) -> CompiledSchedules {
        let mut schedules = CompiledSchedules {
            timezone,
            invalid_timezone: false,
            global: BTreeMap::new(),
            bindings: BTreeMap::new(),
        };
        for (account_ref, model, rules) in global {
            let compiled = CompiledRule::compile_all(rules);
            assert!(!compiled.is_empty(), "test global rules must compile");
            schedules
                .global
                .entry((*account_ref).to_string())
                .or_default()
                .insert((*model).to_string(), compiled);
        }
        for schedule in bindings {
            schedules
                .bindings
                .entry(schedule.clone())
                .or_insert_with(|| CompiledBinding::compile(schedule));
        }
        schedules
    }

    fn eligible_names(outcome: &EvaluationOutcome) -> Vec<&str> {
        outcome
            .ordered_eligible
            .iter()
            .map(|e| e.name.as_str())
            .collect()
    }

    fn eligible_priorities(outcome: &EvaluationOutcome) -> Vec<u32> {
        outcome
            .ordered_eligible
            .iter()
            .map(|entry| entry.priority)
            .collect()
    }

    fn excluded_priorities(outcome: &EvaluationOutcome) -> Vec<u32> {
        outcome
            .time_excluded_entries
            .iter()
            .map(|entry| entry.priority)
            .collect()
    }

    // Reference implementation for sparse regression cases.  These dates
    // deliberately produce only a handful of iterator candidates; the
    // every-minute performance test above remains the preserved native gate.
    fn legacy_active(rule: &CompiledRule, now_local: TestInstant) -> bool {
        let (Some(start), Some(end)) = (&rule.start, &rule.end) else {
            return rule.kind == ScheduleRuleKind::Deny;
        };
        matches!(
            compute_window(rule, start, end, now_local),
            WindowLookup::Found(window) if window.is_active(now_local)
        )
    }

    #[test]
    fn identical_window_shortcut_matches_legacy_inside_and_at_now() {
        let now = utc_at(2026, 8, 20, 12, 0);
        for expression in ["0 12 20 8 *", "0 12 19 8 *"] {
            let compiled =
                CompiledRule::compile(&rule(ScheduleRuleKind::Deny, expression, expression))
                    .expect("identical sparse rule compiles");
            let start = compiled.start.as_ref().unwrap();
            assert_eq!(
                compute_identical_window_active(&compiled, start, now),
                legacy_active(&compiled, now),
                "shortcut differs for {expression}"
            );
            assert!(compute_identical_window_active(&compiled, start, now));
        }
    }

    #[test]
    fn identical_window_shortcut_preserves_strict_lower_bound_and_sparse_miss() {
        // 2024-02-29 12:00 is exactly 366 days before this instant.  The
        // existing `after(lower)` contract excludes a match exactly at lower.
        let at_lower = utc_at(2025, 3, 1, 12, 0);
        let lower_rule =
            CompiledRule::compile(&rule(ScheduleRuleKind::Deny, "0 12 29 2 *", "0 12 29 2 *"))
                .expect("leap-day rule compiles");
        let start = lower_rule.start.as_ref().unwrap();
        assert!(!compute_identical_window_active(
            &lower_rule,
            start,
            at_lower
        ));
        assert_eq!(
            compute_identical_window_active(&lower_rule, start, at_lower),
            legacy_active(&lower_rule, at_lower)
        );

        let outside_bound = utc_at(2026, 8, 20, 12, 0);
        assert!(!compute_identical_window_active(
            &lower_rule,
            start,
            outside_bound
        ));
        assert_eq!(
            compute_identical_window_active(&lower_rule, start, outside_bound),
            legacy_active(&lower_rule, outside_bound)
        );
    }

    #[test]
    fn non_utc_identical_windows_keep_legacy_dst_semantics() {
        let expression = "*/15 1 1 11 *";
        let compiled_rule =
            CompiledRule::compile(&rule(ScheduleRuleKind::Deny, expression, expression))
                .expect("ambiguous-hour rule compiles");
        let schedules = compiled_with(
            chrono_tz::America::New_York,
            &[(
                "acct",
                "m",
                vec![rule(ScheduleRuleKind::Deny, expression, expression)],
            )],
            &[],
        );
        let entries = [entry("p", Some("acct"), "m", 1)];
        let first_0130 = new_york_at(2026, 11, 1, 1, 30);
        let second_0130 = new_york_latest_at(2026, 11, 1, 1, 30);
        // Both passes of the repeated hour sit inside a 15-minute window. The
        // first pass read as inactive until the 2026-10-25 fix: the window
        // search took candidates in wall-clock order, not by instant.
        assert!(legacy_active(&compiled_rule, first_0130));
        assert!(legacy_active(&compiled_rule, second_0130));
        for instant in [
            new_york_at(2026, 11, 1, 1, 0),
            new_york_latest_at(2026, 11, 1, 1, 0),
            new_york_at(2026, 11, 1, 1, 30),
            new_york_latest_at(2026, 11, 1, 1, 30),
        ] {
            let expected = legacy_active(&compiled_rule, instant);
            let outcome = evaluate(&entries, &schedules, Some("route"), None, "m", instant);
            assert_eq!(
                !outcome.time_excluded_entries.is_empty(),
                expected,
                "ambiguous-hour behavior changed at {instant}"
            );
        }

        let spring_expression = "30 2 * * *";
        let spring_rule = CompiledRule::compile(&rule(
            ScheduleRuleKind::Deny,
            spring_expression,
            spring_expression,
        ))
        .expect("spring-forward rule compiles");
        let spring_schedules = compiled_with(
            chrono_tz::America::New_York,
            &[(
                "acct",
                "m",
                vec![rule(
                    ScheduleRuleKind::Deny,
                    spring_expression,
                    spring_expression,
                )],
            )],
            &[],
        );
        let spring_instant = new_york_at(2026, 3, 8, 3, 30);
        let expected = legacy_active(&spring_rule, spring_instant);
        let outcome = evaluate(
            &entries,
            &spring_schedules,
            Some("route"),
            None,
            "m",
            spring_instant,
        );
        assert_eq!(!outcome.time_excluded_entries.is_empty(), expected);
    }

    #[test]
    fn different_window_keeps_nonidentical_legacy_semantics() {
        let schedules = compiled_with(
            chrono_tz::UTC,
            &[(
                "acct",
                "m",
                vec![rule(ScheduleRuleKind::Deny, "0 1 * * *", "0 5 * * *")],
            )],
            &[],
        );
        let entries = [entry("p", Some("acct"), "m", 1)];
        let outcome = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2026, 8, 20, 3, 0),
        );
        assert!(outcome.ordered_eligible.is_empty());
        assert_eq!(outcome.time_excluded_entries.len(), 1);
    }

    // --- DOW reconciliation (standard 0=Sunday contract vs crate numbering) ---

    #[test]
    fn standard_dow_range_1_to_5_means_monday_through_friday() {
        let schedule = compile_standard_cron("0 12 * * 1-5").expect("valid dow range");
        // Wed 2026-08-19 and Fri 2026-08-21 match; Sat/Sun do not.
        assert!(schedule.includes(utc_at(2026, 8, 19, 12, 0)));
        assert!(schedule.includes(utc_at(2026, 8, 21, 12, 0)));
        assert!(!schedule.includes(utc_at(2026, 8, 22, 12, 0)));
        assert!(!schedule.includes(utc_at(2026, 8, 23, 12, 0)));
    }

    #[test]
    fn standard_dow_zero_and_seven_both_mean_sunday() {
        for expr in ["30 2 * * 0", "30 2 * * 7"] {
            let schedule = compile_standard_cron(expr).expect("sunday alias must compile");
            assert!(
                schedule.includes(at(chrono_tz::America::New_York, 2026, 8, 23, 2, 30)),
                "{expr} must match Sunday 2026-08-23"
            );
            assert!(
                !schedule.includes(at(chrono_tz::America::New_York, 2026, 8, 24, 2, 30)),
                "{expr} must NOT match Monday 2026-08-24"
            );
        }
    }

    #[test]
    fn standard_dow_list_and_step_tokens_are_renumbered() {
        // Standard `0,3` = Sun + Wed → crate `1,4`.
        let schedule = compile_standard_cron("0 9 * * 0,3").expect("dow list compiles");
        assert!(schedule.includes(utc_at(2026, 8, 19, 9, 0))); // Wednesday
        assert!(schedule.includes(utc_at(2026, 8, 23, 9, 0))); // Sunday
        assert!(!schedule.includes(utc_at(2026, 8, 20, 9, 0))); // Thursday

        // Step syntax survives renumbering.
        let stepped = compile_standard_cron("0 9 * * */2").expect("dow step compiles");
        let _ = stepped
            .after(&utc_at(2026, 8, 19, 0, 0))
            .next()
            .expect("stepped dow iterates");
    }

    // --- DST wall-clock matching (fixed instants, injected Tz) ---

    #[test]
    fn dst_spring_forward_gap_skips_nonexistent_wall_clock() {
        // America/New_York 2026-03-08: 02:00 EST -> 03:00 EDT; local 02:30
        // does not occur that day.
        let start = compile_standard_cron("30 2 * * *").expect("parses");
        let next = start
            .after(&new_york_at(2026, 3, 8, 1, 0))
            .next()
            .expect("iterator yields");
        assert_eq!(next, new_york_at(2026, 3, 9, 2, 30));
    }

    #[test]
    fn dst_fall_back_ambiguous_hour_matches_first_occurrence() {
        // America/New_York 2026-11-01: 01:30 occurs twice (EDT then EST);
        // documented choice: first occurrence wins.
        let start = compile_standard_cron("30 1 * * *").expect("parses");
        let next = start
            .after(&new_york_at(2026, 10, 31, 12, 0))
            .next()
            .expect("iterator yields");
        assert_eq!(next, new_york_at(2026, 11, 1, 1, 30));
        assert_eq!(
            chrono::Offset::fix(next.offset()).local_minus_utc(),
            -4 * 3600
        );
    }

    // --- DST repeated hour (fixed instants; 2026-10-25 failed live gates) ---

    fn excluded_at(schedules: &CompiledSchedules, now: TestInstant) -> bool {
        let entries = [entry("p", Some("acct"), "m", 1)];
        evaluate(&entries, schedules, Some("route"), None, "m", now)
            .time_excluded_names
            .contains(&("p".to_string(), Some("acct".into())))
    }

    #[test]
    fn dst_fall_back_every_minute_deny_excludes_in_both_passes() {
        // Europe/Berlin 2026-10-25: 03:00 CEST -> 02:00 CET, so local
        // 02:00-03:00 runs twice, 00:00-01:00Z and 01:00-02:00Z.
        for tz in [chrono_tz::Europe::Berlin, chrono_tz::America::New_York] {
            let schedules = compiled_with(
                tz,
                &[(
                    "acct",
                    "m",
                    vec![rule(ScheduleRuleKind::Deny, "* * * * *", "* * * * *")],
                )],
                &[],
            );
            let instants = if tz == chrono_tz::Europe::Berlin {
                [
                    (2026, 10, 25, 0, 0),
                    (2026, 10, 25, 0, 30),
                    (2026, 10, 25, 1, 30),
                    (2026, 10, 25, 1, 59),
                ]
            } else {
                // America/New_York 2026-11-01: local 01:00-02:00 runs at
                // 05:00-06:00Z (EDT) and again at 06:00-07:00Z (EST).
                [
                    (2026, 11, 1, 5, 0),
                    (2026, 11, 1, 5, 30),
                    (2026, 11, 1, 6, 30),
                    (2026, 11, 1, 6, 59),
                ]
            };
            for (y, mo, d, h, mi) in instants {
                assert!(
                    excluded_at(&schedules, utc_in(tz, y, mo, d, h, mi)),
                    "deny-every-minute must exclude at {y}-{mo}-{d} {h}:{mi}Z in {tz}"
                );
            }
        }
    }

    #[test]
    fn dst_fall_back_window_inside_repeated_hour_opens_in_each_pass() {
        // allow_only [02:00, 02:45) local: both passes of the repeated hour
        // have their own start and end.
        let tz = chrono_tz::Europe::Berlin;
        let schedules = compiled_with(
            tz,
            &[(
                "acct",
                "m",
                vec![rule(ScheduleRuleKind::AllowOnly, "0 2 * * *", "45 2 * * *")],
            )],
            &[],
        );
        for (h, mi, excluded) in [(0, 30, false), (0, 50, true), (1, 30, false), (1, 50, true)] {
            assert_eq!(
                excluded_at(&schedules, utc_in(tz, 2026, 10, 25, h, mi)),
                excluded,
                "allow_only 02:00-02:45 local at {h}:{mi}Z"
            );
        }
    }

    #[test]
    fn dst_fall_back_end_after_a_first_pass_start_is_the_second_pass_match() {
        // deny [02:40, 02:15) local: started 02:40 CEST (00:40Z), the next
        // 02:15 is the second pass (02:15 CET, 01:15Z), not tomorrow's.
        let tz = chrono_tz::Europe::Berlin;
        let schedules = compiled_with(
            tz,
            &[(
                "acct",
                "m",
                vec![rule(ScheduleRuleKind::Deny, "40 2 * * *", "15 2 * * *")],
            )],
            &[],
        );
        for (h, mi, excluded) in [(0, 50, true), (1, 10, true), (1, 20, false), (1, 45, true)] {
            assert_eq!(
                excluded_at(&schedules, utc_in(tz, 2026, 10, 25, h, mi)),
                excluded,
                "deny 02:40-02:15 local at {h}:{mi}Z"
            );
        }
    }

    #[test]
    fn dst_spring_forward_day_window_active_after_gap() {
        // allow_only [00:30, 04:00): active across the gap morning.
        let schedules = compiled_with(
            chrono_tz::America::New_York,
            &[(
                "acct",
                "m",
                vec![rule(ScheduleRuleKind::AllowOnly, "30 0 * * *", "0 4 * * *")],
            )],
            &[],
        );
        let entries = [entry("p", Some("acct"), "m", 1)];

        let before_start = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            new_york_at(2026, 3, 8, 0, 15),
        );
        assert!(
            before_start
                .time_excluded_names
                .contains(&(("p").to_string(), Some("acct".into())))
        );

        let during = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            new_york_at(2026, 3, 8, 3, 30),
        );
        assert_eq!(eligible_names(&during), vec!["p"]);
    }

    // --- Midnight crossing + boundaries ---

    #[test]
    fn midnight_crossing_window_excludes_across_boundary() {
        let schedules = compiled_with(
            chrono_tz::UTC,
            &[(
                "acct",
                "m",
                vec![rule(ScheduleRuleKind::Deny, "0 22 * * *", "0 6 * * *")],
            )],
            &[],
        );
        let entries = [entry("p", Some("acct"), "m", 1)];

        for (y, mo, d, h) in [(2026, 8, 19, 23), (2026, 8, 20, 3)] {
            let outcome = evaluate(
                &entries,
                &schedules,
                Some("route"),
                None,
                "m",
                utc_at(y, mo, d, h, 0),
            );
            assert!(
                outcome
                    .time_excluded_names
                    .contains(&(("p").to_string(), Some("acct".into()))),
                "denied inside overnight window at {h}:00"
            );
        }
        let daytime = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2026, 8, 20, 12, 0),
        );
        assert_eq!(eligible_names(&daytime), vec!["p"]);
    }

    #[test]
    fn window_boundary_inclusive_start_exclusive_end() {
        let schedules = compiled_with(
            chrono_tz::UTC,
            &[(
                "acct",
                "m",
                vec![rule(ScheduleRuleKind::AllowOnly, "0 1 * * *", "0 5 * * *")],
            )],
            &[],
        );
        let entries = [entry("p", Some("acct"), "m", 1)];

        let exactly_at_start = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2026, 8, 20, 1, 0),
        );
        assert_eq!(eligible_names(&exactly_at_start), vec!["p"]);

        let exactly_at_end = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2026, 8, 20, 5, 0),
        );
        assert!(
            exactly_at_end
                .time_excluded_names
                .contains(&(("p").to_string(), Some("acct".into())))
        );
    }

    // --- Pin ordering / stability ---

    #[test]
    fn multi_pin_stability_preserves_priority_order_within_groups() {
        let pin = binding_schedule(
            BindingScheduleMode::Inherit,
            true,
            vec![rule(ScheduleRuleKind::Pin, "* * * * *", "* * * * *")],
        );
        let schedules = compiled_with(chrono_tz::UTC, &[], &[pin.clone(), pin.clone()]);
        // Input order is priority order: a < b < c < d.
        let entries = [
            entry("a", None, "", 1),
            with_schedule(entry("b", Some("acct"), "m", 2), pin.clone()),
            entry("c", None, "", 3),
            with_schedule(entry("d", Some("acct"), "m", 4), pin),
        ];
        let outcome = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2026, 8, 20, 12, 0),
        );
        assert_eq!(eligible_names(&outcome), vec!["b", "d", "a", "c"]);
    }

    #[test]
    fn deny_beats_pin_on_same_entry() {
        let binding = binding_schedule(
            BindingScheduleMode::Inherit,
            true,
            vec![
                rule(ScheduleRuleKind::Pin, "* * * * *", "* * * * *"),
                rule(ScheduleRuleKind::Deny, "0 12 * * *", "0 13 * * *"),
            ],
        );
        let schedules = compiled_with(chrono_tz::UTC, &[], std::slice::from_ref(&binding));
        let entries = [with_schedule(entry("p", Some("acct"), "m", 1), binding)];
        let outcome = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2026, 8, 20, 12, 30),
        );
        assert!(outcome.ordered_eligible.is_empty());
        assert!(
            outcome
                .time_excluded_names
                .contains(&(("p").to_string(), Some("acct".into())))
        );

        // Outside its own deny window the pin applies again.
        let outside = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2026, 8, 20, 14, 0),
        );
        assert_eq!(eligible_names(&outside), vec!["p"]);
    }

    // --- Mode x enabled truth table ---

    /// Global layer carries an always-active deny for ("acct","m"); the
    /// binding for ("p","acct") carries an always-active pin. Filler has no
    /// schedules anywhere. Input order [filler, target] distinguishes pinned
    /// (target first) from unpinned (filler first).
    #[test]
    fn mode_and_enabled_truth_table() {
        let filler = entry("f", None, "m", 1);
        let evaluate_mode = |mode, enabled| {
            let binding = binding_schedule(
                mode,
                enabled,
                vec![rule(ScheduleRuleKind::Pin, "* * * * *", "* * * * *")],
            );
            let schedules = compiled_with(
                chrono_tz::UTC,
                &[(
                    "acct",
                    "m",
                    vec![rule(ScheduleRuleKind::Deny, "* * * * *", "* * * * *")],
                )],
                std::slice::from_ref(&binding),
            );
            let entries = [
                filler.clone(),
                with_schedule(entry("p", Some("acct"), "m", 2), binding),
            ];
            evaluate(
                &entries,
                &schedules,
                Some("route"),
                None,
                "m",
                utc_at(2026, 8, 20, 12, 0),
            )
        };

        // Inherit: global always applies; own pin needs enabled.
        let outcome = evaluate_mode(BindingScheduleMode::Inherit, true);
        assert!(
            outcome
                .time_excluded_names
                .contains(&(("p").to_string(), Some("acct".into())))
        );
        let outcome = evaluate_mode(BindingScheduleMode::Inherit, false);
        assert!(
            outcome
                .time_excluded_names
                .contains(&(("p").to_string(), Some("acct".into())))
        );

        // Override: enabled binding replaces global — deny gone, replacement
        // pin reorders. DISABLED override defers back to global entirely
        // (`enabled` governs own rules exclusively): the global deny bites
        // again and excludes the target.
        let outcome = evaluate_mode(BindingScheduleMode::Override, true);
        assert_eq!(eligible_names(&outcome), vec!["p", "f"]);
        let outcome = evaluate_mode(BindingScheduleMode::Override, false);
        assert!(
            outcome
                .time_excluded_names
                .contains(&("p".to_string(), Some("acct".into())))
        );
        assert_eq!(eligible_names(&outcome), vec!["f"]);

        // IgnoreGlobal: binding rules only (still requires enabled).
        let outcome = evaluate_mode(BindingScheduleMode::IgnoreGlobal, true);
        assert_eq!(eligible_names(&outcome), vec!["p", "f"]);
        let outcome = evaluate_mode(BindingScheduleMode::IgnoreGlobal, false);
        assert_eq!(eligible_names(&outcome), vec!["f", "p"]);
    }

    #[test]
    fn duplicate_identity_deny_excludes_only_its_own_binding() {
        let deny = binding_schedule(
            BindingScheduleMode::Inherit,
            true,
            vec![rule(ScheduleRuleKind::Deny, "* * * * *", "* * * * *")],
        );
        let schedules = compiled_with(chrono_tz::UTC, &[], std::slice::from_ref(&deny));
        let entries = [
            with_schedule(entry("same", Some("acct"), "m", 1), deny),
            entry("same", Some("acct"), "m", 2),
        ];

        let outcome = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2026, 8, 20, 12, 0),
        );

        assert_eq!(eligible_priorities(&outcome), vec![2]);
        assert_eq!(excluded_priorities(&outcome), vec![1]);
        assert_eq!(outcome.time_excluded_names.len(), 1);
        assert!(outcome.time_excluded_entries[0].time_schedule.is_some());
    }

    #[test]
    fn duplicate_identity_modes_control_only_their_own_global_layer() {
        let ignore_global = binding_schedule(BindingScheduleMode::IgnoreGlobal, true, vec![]);
        let inherit = binding_schedule(BindingScheduleMode::Inherit, true, vec![]);
        let schedules = compiled_with(
            chrono_tz::UTC,
            &[(
                "acct",
                "m",
                vec![rule(ScheduleRuleKind::Deny, "* * * * *", "* * * * *")],
            )],
            &[ignore_global.clone(), inherit.clone()],
        );
        let entries = [
            with_schedule(entry("same", Some("acct"), "m", 1), ignore_global),
            with_schedule(entry("same", Some("acct"), "m", 2), inherit),
        ];

        let outcome = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2026, 8, 20, 12, 0),
        );

        assert_eq!(eligible_priorities(&outcome), vec![1]);
        assert_eq!(excluded_priorities(&outcome), vec![2]);
    }

    #[test]
    fn duplicate_identity_pin_promotes_only_its_own_binding() {
        let pin = binding_schedule(
            BindingScheduleMode::Inherit,
            true,
            vec![rule(ScheduleRuleKind::Pin, "* * * * *", "* * * * *")],
        );
        let schedules = compiled_with(chrono_tz::UTC, &[], std::slice::from_ref(&pin));
        let entries = [
            entry("same", Some("acct"), "m", 1),
            with_schedule(entry("same", Some("acct"), "m", 2), pin),
        ];

        let outcome = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2026, 8, 20, 12, 0),
        );

        assert_eq!(eligible_priorities(&outcome), vec![2, 1]);
        assert!(outcome.time_excluded_entries.is_empty());
    }

    #[test]
    fn missing_compiled_value_falls_back_to_own_schedule_even_without_route_name() {
        let deny = binding_schedule(
            BindingScheduleMode::Inherit,
            true,
            vec![rule(ScheduleRuleKind::Deny, "* * * * *", "* * * * *")],
        );
        let schedules = compiled_with(chrono_tz::UTC, &[], &[]);
        let entries = [with_schedule(entry("p", Some("acct"), "m", 1), deny)];

        let outcome = evaluate(
            &entries,
            &schedules,
            None,
            None,
            "m",
            utc_at(2026, 8, 20, 12, 0),
        );

        assert!(outcome.ordered_eligible.is_empty());
        assert_eq!(excluded_priorities(&outcome), vec![1]);

        let invalid = binding_schedule(
            BindingScheduleMode::Inherit,
            true,
            vec![rule(ScheduleRuleKind::Deny, "not cron", "also not cron")],
        );
        let invalid_entries = [with_schedule(
            entry("invalid", Some("acct"), "m", 2),
            invalid,
        )];
        let invalid_outcome = evaluate(
            &invalid_entries,
            &schedules,
            None,
            None,
            "m",
            utc_at(2026, 8, 20, 12, 0),
        );
        // Invalid gating rules fail closed rather than silently widening access (r33-sched-2).
        assert!(invalid_outcome.ordered_eligible.is_empty());
        assert_eq!(excluded_priorities(&invalid_outcome), vec![2]);
    }

    // --- Lookup-key resolution (canonical / glob fallback / account_ref) ---

    #[test]
    fn glob_raw_model_fallback_when_canonical_is_none() {
        let schedules = compiled_with(
            chrono_tz::UTC,
            &[(
                "acct",
                "gpt-*",
                vec![rule(ScheduleRuleKind::AllowOnly, "* * * * *", "* * * * *")],
            )],
            &[],
        );
        // Glob matches carry canonical=None by design; raw requested name is
        // the last-resort lookup key.
        let entries = [entry("p", Some("acct"), "", 1)];
        let matching_raw = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "gpt-*",
            utc_at(2026, 8, 20, 12, 0),
        );
        assert_eq!(eligible_names(&matching_raw), vec!["p"]);

        let other_raw = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "other-model",
            utc_at(2026, 8, 20, 12, 0),
        );
        // A complete lookup miss carries NO rules — identity behavior.
        assert_eq!(eligible_names(&other_raw), vec!["p"]);
    }

    #[test]
    fn alias_canonical_model_used_for_lookup() {
        let schedules = compiled_with(
            chrono_tz::UTC,
            &[(
                "acct",
                "gpt-x",
                vec![rule(ScheduleRuleKind::Deny, "* * * * *", "* * * * *")],
            )],
            &[],
        );
        let entries = [entry("p", Some("acct"), "", 1)];
        let outcome = evaluate(
            &entries,
            &schedules,
            Some("route"),
            Some("gpt-x"),
            "gpt-x-alias",
            utc_at(2026, 8, 20, 12, 0),
        );
        assert!(
            outcome
                .time_excluded_names
                .contains(&(("p").to_string(), Some("acct".into())))
        );

        // Entry-level explicit model beats the canonical key entirely.
        let explicit = [entry("p", Some("acct"), "own-model", 1)];
        let outcome = evaluate(
            &explicit,
            &schedules,
            Some("route"),
            Some("gpt-x"),
            "gpt-x-alias",
            utc_at(2026, 8, 20, 12, 0),
        );
        assert_eq!(eligible_names(&outcome), vec!["p"]);
    }

    #[test]
    fn account_ref_none_never_matches_global_layer() {
        let schedules = compiled_with(
            chrono_tz::UTC,
            &[(
                "acct",
                "m",
                vec![rule(ScheduleRuleKind::Deny, "* * * * *", "* * * * *")],
            )],
            &[],
        );
        let anonymous = [entry("p", None, "m", 1)];
        let outcome = evaluate(
            &anonymous,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2026, 8, 20, 12, 0),
        );
        assert_eq!(eligible_names(&outcome), vec!["p"]);
        assert!(outcome.time_excluded_names.is_empty());
    }

    // --- Bounded search semantics ---

    #[test]
    fn rare_start_before_first_fire_leaves_allow_only_inactive() {
        // Start cron fires only on Feb 29 at 03:00; last occurrence
        // (2024-02-29) is beyond the 366-day backward bound from Aug 2026.
        let schedules = compiled_with(
            chrono_tz::UTC,
            &[(
                "acct",
                "m",
                vec![rule(
                    ScheduleRuleKind::AllowOnly,
                    "0 3 29 2 *",
                    "0 4 29 2 *",
                )],
            )],
            &[],
        );
        let entries = [entry("p", Some("acct"), "m", 1)];
        let outcome = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2026, 8, 20, 12, 0),
        );
        assert!(outcome.ordered_eligible.is_empty());
        assert!(
            outcome
                .time_excluded_names
                .contains(&(("p").to_string(), Some("acct".into())))
        );
    }

    #[test]
    fn open_ended_window_stays_active_when_end_never_fires_in_bound() {
        // End cron targets Feb 29 (valid leap-day cron) — never fires within
        // the 366-day forward bound from 2025-08-20 (next occurrence is
        // 2028-02-29), so the window opened by the daily 01:00 start stays open.
        let schedules = compiled_with(
            chrono_tz::UTC,
            &[(
                "acct",
                "m",
                vec![rule(ScheduleRuleKind::AllowOnly, "0 1 * * *", "0 5 29 2 *")],
            )],
            &[],
        );
        let entries = [entry("p", Some("acct"), "m", 1)];
        let outcome = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2025, 8, 20, 23, 59),
        );
        assert_eq!(eligible_names(&outcome), vec!["p"]);
    }

    #[test]
    fn deny_all_every_minute_evaluates_bounded() {
        let schedules = compiled_with(
            chrono_tz::UTC,
            &[(
                "acct",
                "m",
                vec![rule(ScheduleRuleKind::Deny, "* * * * *", "* * * * *")],
            )],
            &[],
        );
        let entries = [
            entry("p1", Some("acct"), "m", 1),
            entry("p2", Some("acct"), "m", 2),
        ];
        let started = std::time::Instant::now();
        let outcome = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2026, 8, 20, 12, 0),
        );
        let elapsed = started.elapsed();
        assert!(outcome.ordered_eligible.is_empty());
        assert_eq!(outcome.time_excluded_names.len(), 2);
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "`* * * * *` evaluation must stay bounded, took {elapsed:?}"
        );
    }

    // --- Identity / graceful-miss spot checks ---

    #[test]
    fn empty_rulesets_yield_identity_behavior() {
        let schedules = compiled_with(chrono_tz::UTC, &[], &[]);
        let entries = [entry("b", None, "", 2), entry("a", None, "", 1)];
        let outcome = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "m",
            utc_at(2026, 8, 20, 12, 0),
        );
        assert_eq!(eligible_names(&outcome), vec!["b", "a"]);
        assert!(outcome.time_excluded_names.is_empty());
    }

    #[test]
    fn unknown_account_or_model_lookups_miss_gracefully() {
        let schedules = compiled_with(
            chrono_tz::UTC,
            &[(
                "known-acct",
                "known-model",
                vec![rule(ScheduleRuleKind::Deny, "* * * * *", "* * * * *")],
            )],
            &[],
        );
        let entries = [
            entry("wrong-account", Some("other-acct"), "known-model", 1),
            entry("wrong-model", Some("known-acct"), "other-model", 2),
            entry("hit", Some("known-acct"), "known-model", 3),
        ];
        let outcome = evaluate(
            &entries,
            &schedules,
            Some("route"),
            None,
            "known-model",
            utc_at(2026, 8, 20, 12, 0),
        );
        assert_eq!(
            eligible_names(&outcome),
            vec!["wrong-account", "wrong-model"]
        );
        assert_eq!(
            outcome
                .time_excluded_names
                .iter()
                .map(|(n, _)| n.as_str())
                .collect::<Vec<_>>(),
            vec!["hit"]
        );
    }

    // --- effective_provider_schedules warn-drop sanitizer ---

    fn sanitizer_config(
        provider_schedules: serde_json::Value,
        route: serde_json::Value,
    ) -> ModelWardenConfig {
        let mut value = serde_json::json!({
            "version": "sanitizer-test",
            "route": route,
            "judge": {},
            "audit": {"log_dir": "/tmp/mw-sanitizer-test", "retention_days": 7}
        });
        value["provider_schedules"] = provider_schedules;
        serde_json::from_value(value).expect("test config should deserialize")
    }

    #[test]
    fn effective_provider_schedules_drops_dangling_combo() {
        let config = sanitizer_config(
            serde_json::json!({
                "acct": {
                    "m": {"rules": [{"kind": "deny", "cron_start": "0 1 * * *", "cron_end": "0 2 * * *"}]}
                }
            }),
            serde_json::json!({
                "surveyor": [{"name": "p", "endpoint": "https://example.com/v1", "api_key": "k", "format": "openai", "priority": 1}]
            }),
        );
        // No binding carries account ref "acct" — the combo is dangling.
        let effective = config.effective_provider_schedules();
        assert!(effective.is_empty());
    }

    #[test]
    fn effective_provider_schedules_retains_routed_combo_verbatim() {
        let schedules_json = serde_json::json!({
            "acct": {
                "upstream-x": {"rules": [
                    {"kind": "deny", "cron_start": "30 8 * * 1-5", "cron_end": "0 12 * * 1-5"},
                    {"kind": "pin", "cron_start": "0 22 * * *", "cron_end": "0 6 * * *"}
                ]}
            }
        });
        let with_account: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "sanitizer-test",
            "provider_config_version": 2,
            "provider_accounts": {
                "acct": {
                    "display_name": "Account",
                    "api_key": "sk-test",
                    "transports": {"chat": {"endpoint": "https://example.com/v1", "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {"model-a": {"account_ref": "acct", "transport_ref": "chat", "model": "upstream-x"}},
            "route": {
                "surveyor": [{"provider_ref": "model-a", "priority": 1}],
                "other": [{"name": "q", "endpoint": "https://example.com/v1", "api_key": "k", "format": "openai", "priority": 2}]
            },
            "provider_schedules": schedules_json,
            "judge": {},
            "audit": {"log_dir": "/tmp/mw-sanitizer-test", "retention_days": 7}
        })).unwrap();

        // Heartbeat-shaped tolerant apply: routed combos retained verbatim.
        let effective = with_account.effective_provider_schedules();
        assert_eq!(effective, with_account.provider_schedules);

        // The compiled snapshot built from the applied config still enforces.
        // Route resolution gives the entry its resolved model, which is the
        // combo's lookup key.
        let compiled = CompiledSchedules::from_config(&with_account);
        let entries = [entry("p", Some("acct"), "upstream-x", 1)];
        let outcome = evaluate(
            &entries,
            &compiled,
            Some("surveyor"),
            None,
            "surveyor",
            utc_at(2026, 8, 20, 9, 0),
        );
        assert!(
            outcome
                .time_excluded_names
                .contains(&("p".to_string(), Some("acct".to_string()))),
            "routed global deny must survive snapshot compilation"
        );
    }

    #[test]
    fn from_config_compiled_snapshot_drops_dangling_global_combo() {
        let raw = base_config_json(
            r#",
            "provider_config_version": 2,
            "provider_accounts": {
                "live-acct": {
                    "display_name": "Account",
                    "api_key": "sk-test",
                    "transports": {"chat": {"endpoint": "https://example.com/v1", "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {"model-a": {"account_ref": "live-acct", "transport_ref": "chat", "model": "gpt-x"}},
            "route": {
                "surveyor": [{"provider_ref": "model-a", "priority": 1}]
            },
            "provider_schedules": {
                "ghost-acct": {
                    "m": {"rules": [{"kind": "deny", "cron_start": "* * * * *", "cron_end": "* * * * *"}]}
                },
                "live-acct": {
                    "gone-model": {"rules": [{"kind": "deny", "cron_start": "* * * * *", "cron_end": "* * * * *"}]},
                    "gpt-x": {"rules": [{"kind": "deny", "cron_start": "* * * * *", "cron_end": "* * * * *"}]}
                }
            }"#,
        );
        let config: ModelWardenConfig = serde_json::from_str(&raw).unwrap();
        crate::config::validate_config(&config).unwrap();

        let effective = config.effective_provider_schedules();
        assert!(
            !effective.contains_key("ghost-acct"),
            "unknown account dropped"
        );
        assert!(
            !effective["live-acct"].contains_key("gone-model"),
            "combo whose model matches no routed binding dropped"
        );
        assert_eq!(effective["live-acct"].len(), 1);

        let entries = [entry("p", Some("live-acct"), "gpt-x", 1)];
        let now = utc_at(2026, 8, 20, 12, 0);
        let outcome = evaluate(
            &entries,
            &CompiledSchedules::from_config(&config),
            Some("surveyor"),
            None,
            "surveyor",
            now,
        );
        assert!(
            outcome
                .time_excluded_names
                .contains(&("p".to_string(), Some("live-acct".to_string()))),
            "retained live combo must still enforce"
        );
    }

    #[test]
    fn from_config_compiles_each_distinct_binding_schedule_once() {
        let raw = base_config_json(
            r#",
            "route": {
                "a": [{
                    "name": "p", "endpoint": "https://example.com/v1", "api_key": "k",
                    "format": "openai", "priority": 1,
                    "time_schedule": {"mode":"inherit", "rules":[{"kind":"pin","cron_start":"* * * * *","cron_end":"* * * * *"}]}
                }],
                "b": [{
                    "name": "p", "endpoint": "https://example.com/v1", "api_key": "k",
                    "format": "openai", "priority": 2,
                    "time_schedule": {"mode":"inherit", "rules":[{"kind":"pin","cron_start":"* * * * *","cron_end":"* * * * *"}]}
                }],
                "c": [{
                    "name": "p", "endpoint": "https://example.com/v1", "api_key": "k",
                    "format": "openai", "priority": 3,
                    "time_schedule": {"mode":"override", "rules":[{"kind":"pin","cron_start":"* * * * *","cron_end":"* * * * *"}]}
                }]
            }"#,
        );
        let config: ModelWardenConfig = serde_json::from_str(&raw).unwrap();
        crate::config::validate_config(&config).unwrap();

        let compiled = CompiledSchedules::from_config(&config);
        assert_eq!(compiled.bindings.len(), 2);
    }

    // P5 regression: two routes sharing the same resolved provider model — one
    // deny-all scheduled, one unscheduled — must resolve independently.
    #[test]
    fn p5_schedules_do_not_leak_across_routes_sharing_a_model() {
        let raw = base_config_json(
            r#",
            "provider_config_version": 2,
            "provider_accounts": {
                "shared-acct": {
                    "display_name": "Account",
                    "api_key": "sk-test",
                    "transports": {"chat": {"endpoint": "https://example.com/v1", "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {"shared-model": {"account_ref": "shared-acct", "transport_ref": "chat", "model": "gpt-x"}},
            "route": {
                "scheduled": [{
                    "provider_ref": "shared-model",
                    "priority": 1,
                    "time_schedule": {"rules": [{"kind": "deny", "cron_start": "* * * * *", "cron_end": "* * * * *"}]}
                }],
                "unscheduled": [
                    {"provider_ref": "shared-model", "priority": 1}
                ]
            }"#,
        );
        let config: ModelWardenConfig = serde_json::from_str(&raw).unwrap();
        crate::config::validate_config(&config).unwrap();

        // The same identity the unscheduled route resolves to carries no
        // binding schedule of its own.
        let entries = [entry("shared-model", Some("shared-acct"), "", 1)];
        let now = utc_at(2026, 8, 20, 12, 0);
        let schedules = CompiledSchedules::from_config(&config);
        let outcome = evaluate(
            &entries,
            &schedules,
            Some("unscheduled"),
            Some("unscheduled"),
            "unscheduled",
            now,
        );
        assert!(
            !outcome
                .time_excluded_names
                .contains(&("shared-model".to_string(), Some("shared-acct".to_string()))),
            "P5: unscheduled route must resolve; deny binding from the sibling route leaked"
        );

        let scheduled_binding = config.route["scheduled"][0]
            .time_schedule
            .clone()
            .expect("scheduled binding");
        let scheduled_entries = [with_schedule(
            entry("shared-model", Some("shared-acct"), "", 1),
            scheduled_binding,
        )];
        let scheduled = evaluate(
            &scheduled_entries,
            &schedules,
            Some("scheduled"),
            Some("scheduled"),
            "scheduled",
            now,
        );
        assert!(scheduled.ordered_eligible.is_empty());
        assert_eq!(scheduled.time_excluded_entries[0].priority, 1);
    }

    #[test]
    fn from_config_matches_schedule_carried_by_resolved_reference_binding() {
        let raw = base_config_json(
            r#",
            "provider_config_version": 2,
            "provider_accounts": {
                "live-acct": {
                    "display_name": "Account",
                    "api_key": "sk-test",
                    "transports": {"chat": {"endpoint": "https://example.com/v1", "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {"model-a": {"account_ref": "live-acct", "transport_ref": "chat", "model": "gpt-x"}},
            "route": {
                "surveyor": [{
                    "provider_ref": "model-a",
                    "priority": 1,
                    "time_schedule": {"rules": [{"kind": "deny", "cron_start": "* * * * *", "cron_end": "* * * * *"}]}
                }]
            }"#,
        );
        let config: ModelWardenConfig = serde_json::from_str(&raw).unwrap();
        crate::config::validate_config(&config).unwrap();

        let binding = config.route["surveyor"][0]
            .time_schedule
            .clone()
            .expect("binding schedule");
        let entries = [with_schedule(
            entry("model-a", Some("live-acct"), "", 1),
            binding,
        )];
        let now = utc_at(2026, 8, 20, 12, 0);
        let outcome = evaluate(
            &entries,
            &CompiledSchedules::from_config(&config),
            Some("surveyor"),
            None,
            "model-a",
            now,
        );
        assert!(
            outcome
                .time_excluded_names
                .contains(&("model-a".to_string(), Some("live-acct".to_string()))),
            "deny binding on a provider_ref binding must exclude the resolved entry"
        );
    }

    #[test]
    fn dow_remapper_preserves_step_denominator_and_rejects_zero_step() {
        assert_eq!(remap_dow_field_to_crate("*/2"), "*/2");
        assert_eq!(remap_dow_field_to_crate("*/0"), "*/0");
        assert_eq!(remap_dow_field_to_crate("0-6/2"), "1-7/2");
        assert_eq!(remap_dow_field_to_crate("1-5/2,0,7"), "2-6/2,1,1");
        assert_eq!(remap_dow_field_to_crate("0-7"), "1-7");
        assert_eq!(remap_dow_field_to_crate("1-7"), "2-7,1");
        assert_eq!(remap_dow_field_to_crate("5-7"), "6-7,1");
        assert_eq!(remap_dow_field_to_crate("6-7"), "7,1");
        assert_eq!(remap_dow_field_to_crate("0-5"), "1-6");
        assert_eq!(remap_dow_field_to_crate("1-5"), "2-6");
        assert_eq!(remap_dow_field_to_crate("7-7"), "1");
        assert_eq!(remap_dow_field_to_crate("1-7/2"), "2-7/2,1");
        assert_eq!(remap_dow_field_to_crate("2-7/2"), "3-7/2");
        assert_eq!(remap_dow_field_to_crate("0-7/0"), "1-7/0");
        assert_eq!(remap_dow_field_to_crate("7-7/0"), "1/0");
        assert!(validate_cron_expression("0 9 * * */2").is_ok());
        assert!(validate_cron_expression("0 9 * * */0").is_err());
        assert!(validate_cron_expression("0 9 * * 0-7/0").is_err());
        let all_days = compile_standard_cron("0 9 * * 0-7").expect("0-7 compiles");
        assert!(all_days.includes(utc_at(2026, 8, 22, 9, 0))); // Saturday
        assert!(all_days.includes(utc_at(2026, 8, 23, 9, 0))); // Sunday
        let weekend = compile_standard_cron("0 9 * * 5-7").expect("5-7 compiles");
        assert!(weekend.includes(utc_at(2026, 8, 21, 9, 0))); // Friday
        assert!(weekend.includes(utc_at(2026, 8, 22, 9, 0))); // Saturday
        assert!(weekend.includes(utc_at(2026, 8, 23, 9, 0))); // Sunday
        assert!(!weekend.includes(utc_at(2026, 8, 24, 9, 0))); // Monday
    }

    #[test]
    fn r33_sched_2_invalid_timezone_and_invalid_allow_only_fail_closed_without_dropping_unscheduled()
     {
        let raw = base_config_json(
            r#",
            "timezone": "Not/AZone",
            "route": {
                "r": [
                    {
                        "name": "scheduled-deny",
                        "endpoint": "https://example.test/v1",
                        "api_key": "k",
                        "format": "openai",
                        "priority": 1,
                        "time_schedule": {"rules": [{"kind": "deny", "cron_start": "0 1 * * *", "cron_end": "0 2 * * *"}]}
                    },
                    {
                        "name": "unscheduled",
                        "endpoint": "https://example.test/v1",
                        "api_key": "k",
                        "format": "openai",
                        "priority": 2
                    }
                ]
            }"#,
        );
        let config: ModelWardenConfig = serde_json::from_str(&raw).unwrap();
        let compiled = CompiledSchedules::from_config(&config);
        let deny_binding = config.route["r"][0].time_schedule.clone().unwrap();
        let entries = [
            with_schedule(entry("scheduled-deny", None, "m", 1), deny_binding),
            entry("unscheduled", None, "m", 2),
        ];
        let outcome = evaluate(
            &entries,
            &compiled,
            Some("r"),
            None,
            "m",
            utc_at(2026, 8, 20, 12, 0),
        );
        assert_eq!(eligible_names(&outcome), vec!["unscheduled"]);
        assert_eq!(excluded_priorities(&outcome), vec![1]);

        let invalid_allow = binding_schedule(
            BindingScheduleMode::Inherit,
            true,
            vec![rule(ScheduleRuleKind::AllowOnly, "not cron", "0 5 * * *")],
        );
        let allow_schedules = compiled_with(chrono_tz::UTC, &[], &[]);
        let allow_entries = [with_schedule(
            entry("invalid-allow", None, "m", 1),
            invalid_allow,
        )];
        let allow_outcome = evaluate(
            &allow_entries,
            &allow_schedules,
            None,
            None,
            "m",
            utc_at(2026, 8, 20, 12, 0),
        );
        assert!(allow_outcome.ordered_eligible.is_empty());
        assert_eq!(excluded_priorities(&allow_outcome), vec![1]);
    }

    #[test]
    fn impossible_calendar_dates_are_rejected_and_feb_29_is_allowed() {
        assert!(validate_cron_expression("0 0 30 2 *").is_err());
        assert!(validate_cron_expression("0 0 31 2 *").is_err());
        assert!(validate_cron_expression("0 0 31 4 *").is_err());
        assert!(validate_cron_expression("0 0 31 6,9,11 *").is_err());
        assert!(validate_cron_expression("0 0 29 2 *").is_ok());
        assert!(validate_cron_expression("0 0 30 2,4 *").is_ok());
    }
}
