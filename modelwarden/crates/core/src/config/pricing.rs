use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::observability::pricing::{ModelPrice, ModelPriceEntry, PricingTable};

// PricingConfig serializes ALWAYS as the materialized default-table shape
// (`{"models": []}` style), whether the in-memory table is None or
// Some-empty. Rationale: `#[serde(flatten)] Option` serializes None as
// flattened `null` fields but parses that output back into
// Some(PricingTable::default()) — an asymmetry that made `config_revision`
// fingerprints unstable across persist/parse round-trips (found by the
// heuristics-tuning endpoint's If-Match contract). Pinning the serialize
// shape makes to_value(config) stable for both provenances.
//
// Parsing is strict (row 28, Reviewer 2026-10-31). The former
// `#[serde(flatten)] Option<PricingTable>` turned any error inside the section
// into `None`: one malformed row silently unpriced every model, valid rows
// included, with no log line. The section now parses through PricingTable's
// own derive (the single source of truth for its fields) and an error names
// the first failing row or field. `None` means the section is absent (the
// config field's `#[serde(default)]`); a present section, `{}` included, is
// `Some`.
#[derive(Debug, Clone, Default)]
pub struct PricingConfig {
    pub table: Option<PricingTable>,
}

impl<'de> Deserialize<'de> for PricingConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let section = serde_json::Value::deserialize(deserializer)?;
        PricingTable::deserialize(&section)
            .map(|table| Self { table: Some(table) })
            .map_err(|error| serde::de::Error::custom(describe_pricing_error(&section, &error)))
    }
}

/// The first row or field that fails on its own, so the error names what to
/// fix, e.g. `pricing.models[1]: missing field `output_per_1k_tokens``.
fn describe_pricing_error(section: &serde_json::Value, error: &serde_json::Error) -> String {
    if let Some(price) = section
        .get("default_unknown_model_price")
        .filter(|price| !price.is_null())
        && let Err(field_error) = ModelPrice::deserialize(price)
    {
        return format!("pricing.default_unknown_model_price: {field_error}");
    }
    if let Some(serde_json::Value::Array(rows)) = section.get("models") {
        for (index, row) in rows.iter().enumerate() {
            if let Err(row_error) = ModelPriceEntry::deserialize(row) {
                return format!("pricing.models[{index}]: {row_error}");
            }
        }
    }
    format!("pricing: {error}")
}

impl Serialize for PricingConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry(
            "default_unknown_model_price",
            &self
                .table
                .as_ref()
                .and_then(|table| table.default_unknown_model_price.clone()),
        )?;
        map.serialize_entry(
            "models",
            &self
                .table
                .as_ref()
                .map(|table| table.models.as_slice())
                .unwrap_or(&[]),
        )?;
        map.end()
    }
}

/// Upper bound on any configured per-1k-token rate ($10,000 / 1k = $10M / 1M)
/// so finite operator inputs cannot overflow multiplication or nano conversion.
pub const MAX_PRICE_PER_1K_TOKENS: f64 = 10_000.0;

fn is_valid_rate(value: f64) -> bool {
    value.is_finite()
        && (0.0..=MAX_PRICE_PER_1K_TOKENS).contains(&value)
        && (value == 0.0 || (value / 1000.0).is_finite() && value / 1000.0 > 0.0)
}

fn validate_cache_rates(prefix: &str, price: &ModelPrice, errors: &mut Vec<String>) {
    let Some(cache) = price.cache else {
        return;
    };
    for (field, rate) in [
        ("read_per_1k_tokens", cache.read_per_1k_tokens),
        ("write_per_1k_tokens", cache.write_per_1k_tokens),
        ("write_1h_per_1k_tokens", cache.write_1h_per_1k_tokens),
    ] {
        if let Some(value) = rate
            && !is_valid_rate(value)
        {
            errors.push(format!(
                "{prefix}.cache.{field} is negative, non-finite, or out of range: {value}"
            ));
        }
    }
}

impl PricingConfig {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        let Some(ref table) = self.table else {
            return Ok(());
        };

        for entry in &table.models {
            if !is_valid_rate(entry.price.input_per_1k_tokens) {
                errors.push(format!(
                    "pricing.models[{}].input_per_1k_tokens is negative, non-finite, or out of range: {}",
                    entry.provider, entry.price.input_per_1k_tokens
                ));
            }
            if !is_valid_rate(entry.price.output_per_1k_tokens) {
                errors.push(format!(
                    "pricing.models[{}].output_per_1k_tokens is negative, non-finite, or out of range: {}",
                    entry.provider, entry.price.output_per_1k_tokens
                ));
            }
            validate_cache_rates(
                &format!("pricing.models[{}]", entry.provider),
                &entry.price,
                &mut errors,
            );
            if entry.price.currency.trim().is_empty() {
                errors.push(format!(
                    "pricing.models[{}].currency is empty",
                    entry.provider
                ));
            }
            if let Some(ref effective_from) = entry.effective_from
                && let Err(err) =
                    crate::observability::pricing::parse_effective_from_unix(effective_from)
            {
                errors.push(format!(
                    "pricing.models[{}].effective_from is invalid: {err}",
                    entry.provider
                ));
            }
            for error in entry.price.tier_errors() {
                errors.push(format!("pricing.models[{}].{error}", entry.provider));
            }
        }

        if let Some(ref default) = table.default_unknown_model_price {
            if !is_valid_rate(default.input_per_1k_tokens) {
                errors.push(
                    "pricing.default_unknown_model_price.input_per_1k_tokens is negative, non-finite, or out of range"
                        .into(),
                );
            }
            if !is_valid_rate(default.output_per_1k_tokens) {
                errors.push(
                    "pricing.default_unknown_model_price.output_per_1k_tokens is negative, non-finite, or out of range"
                        .into(),
                );
            }
            validate_cache_rates("pricing.default_unknown_model_price", default, &mut errors);
            if default.currency.trim().is_empty() {
                errors.push("pricing.default_unknown_model_price.currency is empty".into());
            }
            for error in default.tier_errors() {
                errors.push(format!("pricing.default_unknown_model_price.{error}"));
            }
        }

        let mut seen: HashSet<(String, String, Option<i64>)> = HashSet::new();
        for entry in &table.models {
            let effective_ts = match entry.effective_from.as_deref() {
                None => Some(None),
                Some(raw) => crate::observability::pricing::parse_effective_from_unix(raw)
                    .ok()
                    .map(Some),
            };
            if let Some(ts_opt) = effective_ts {
                let key = (entry.provider.clone(), entry.model.clone(), ts_opt);
                if !seen.insert(key) {
                    errors.push(format!(
                        "Duplicate pricing entry for ({}, {})",
                        entry.provider, entry.model
                    ));
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(section: serde_json::Value) -> Result<PricingConfig, String> {
        serde_json::from_value::<PricingConfig>(section).map_err(|error| error.to_string())
    }

    fn row(provider: &str) -> serde_json::Value {
        json!({
            "provider": provider,
            "model": "m",
            "input_per_1k_tokens": 0.001,
            "output_per_1k_tokens": 0.002,
            "currency": "USD"
        })
    }

    #[test]
    fn a_malformed_row_is_an_error_naming_it_not_a_silently_empty_table() {
        let mut bad = row("gemini");
        bad.as_object_mut().unwrap().remove("output_per_1k_tokens");
        let error = parse(json!({"models": [row("haiku"), bad]})).unwrap_err();
        assert!(
            error.starts_with("pricing.models[1]:") && error.contains("output_per_1k_tokens"),
            "{error}"
        );
    }

    #[test]
    fn a_wrong_type_in_a_row_names_the_row() {
        let mut bad = row("haiku");
        bad["input_per_1k_tokens"] = json!("0.001");
        let error = parse(json!({"models": [bad]})).unwrap_err();
        assert!(error.starts_with("pricing.models[0]:"), "{error}");
    }

    #[test]
    fn models_that_are_not_an_array_are_an_error() {
        for models in [json!(null), json!({}), json!("rows")] {
            let error = parse(json!({"models": models})).unwrap_err();
            assert!(error.starts_with("pricing:"), "{models}: {error}");
        }
    }

    #[test]
    fn a_malformed_default_price_names_the_field_and_null_disables_it() {
        let error = parse(json!({
            "default_unknown_model_price": {"input_per_1k_tokens": 0.001, "currency": "USD"}
        }))
        .unwrap_err();
        assert!(
            error.starts_with("pricing.default_unknown_model_price:")
                && error.contains("output_per_1k_tokens"),
            "{error}"
        );
        let table = parse(json!({"default_unknown_model_price": null, "models": []}))
            .unwrap()
            .table
            .unwrap();
        assert!(table.default_unknown_model_price.is_none());
    }

    #[test]
    fn a_null_section_is_still_an_error() {
        assert!(parse(json!(null)).is_err());
    }

    #[test]
    fn present_sections_are_some_and_unknown_keys_are_still_accepted() {
        for section in [
            json!({}),
            json!({"default_unknown_model_price": null, "models": []}),
        ] {
            let table = parse(section.clone()).unwrap().table.unwrap();
            assert!(
                table.models.is_empty() && table.default_unknown_model_price.is_none(),
                "{section}"
            );
        }
        let mut annotated = row("haiku");
        annotated["note"] = json!("operator comment");
        let table = parse(json!({"models": [annotated], "comment": "kept compatible"}))
            .unwrap()
            .table
            .unwrap();
        assert_eq!(table.models.len(), 1);
    }

    #[test]
    fn a_malformed_cache_price_is_refused_naming_its_row() {
        let mut cached = row("anthropic");
        cached["cache"] = json!({"read_per_1k_tokens": "cheap"});
        let error = parse(json!({"models": [row("haiku"), cached]})).unwrap_err();
        assert!(error.starts_with("pricing.models[1]: "), "{error}");
        let error = parse(json!({"default_unknown_model_price": {
            "input_per_1k_tokens": 0.003, "output_per_1k_tokens": 0.004, "currency": "USD",
            "cache": ["not", "a", "map"]
        }}))
        .unwrap_err();
        assert!(
            error.starts_with("pricing.default_unknown_model_price: "),
            "{error}"
        );
    }

    /// Long-prompt tiers (#4379) go through the strict parser like the cache
    /// prices: a row with tiers round-trips byte-stable, a row without writes
    /// no `tiers` key, a malformed tier is refused naming its row, and an
    /// unusable list parses but fails validation by name.
    #[test]
    fn long_prompt_tiers_pass_the_strict_parser_and_validation_names_them() {
        let mut tiered = row("haiku");
        tiered["tiers"] = json!([{
            "above_prompt_tokens": 100_000,
            "input_per_1k_tokens": 0.0005,
            "output_per_1k_tokens": 0.0025,
            "cache": {"read_per_1k_tokens": 0.00005}
        }]);
        let parsed = parse(json!({"models": [tiered, row("gemini")]})).unwrap();
        assert!(parsed.validate().is_ok());
        let table = parsed.table.as_ref().unwrap();
        assert_eq!(table.models[0].price.tiers[0].above_prompt_tokens, 100_000);
        let first = serde_json::to_string(&parsed).unwrap();
        let second =
            serde_json::to_string(&serde_json::from_str::<PricingConfig>(&first).unwrap()).unwrap();
        assert_eq!(first, second);
        let value: serde_json::Value = serde_json::from_str(&first).unwrap();
        assert!(value["models"][1].get("tiers").is_none(), "{first}");

        let mut malformed = row("haiku");
        malformed["tiers"] = json!([{"above_prompt_tokens": "lots"}]);
        let error = parse(json!({"models": [row("gemini"), malformed]})).unwrap_err();
        assert!(error.starts_with("pricing.models[1]: "), "{error}");

        let mut descending = row("haiku");
        descending["tiers"] = json!([
            {"above_prompt_tokens": 200_000, "input_per_1k_tokens": 0.001, "output_per_1k_tokens": 0.002},
            {"above_prompt_tokens": 100_000, "input_per_1k_tokens": 0.001, "output_per_1k_tokens": 0.002}
        ]);
        let errors = parse(json!({"models": [descending]}))
            .unwrap()
            .validate()
            .unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.starts_with("pricing.models[haiku].tiers")),
            "{errors:?}"
        );
    }

    #[test]
    fn a_valid_table_round_trips_byte_stable_and_absent_matches_empty() {
        // reviewer's optional cache prices (#4432): a row with all three, a
        // default with only a read price, and a row without any.
        let mut cached = row("anthropic");
        cached["cache"] = json!({
            "read_per_1k_tokens": 0.0001,
            "write_per_1k_tokens": 0.00125,
            "write_1h_per_1k_tokens": 0.002
        });
        let section = json!({
            "default_unknown_model_price": {
                "input_per_1k_tokens": 0.003,
                "output_per_1k_tokens": 0.004,
                "currency": "USD",
                "cache": {"read_per_1k_tokens": 0.0003}
            },
            "models": [row("haiku"), cached, row("gemini")]
        });
        let parsed = parse(section).unwrap();
        let table = parsed.table.as_ref().unwrap();
        assert_eq!(
            table.models[1].price.cache.unwrap().write_1h_per_1k_tokens,
            Some(0.002)
        );
        assert!(table.models[0].price.cache.is_none());
        let first = serde_json::to_string(&parsed).unwrap();
        let second =
            serde_json::to_string(&serde_json::from_str::<PricingConfig>(&first).unwrap()).unwrap();
        assert_eq!(first, second);
        let value: serde_json::Value = serde_json::from_str(&first).unwrap();
        assert!(value["models"][0].get("cache").is_none(), "{first}");
        assert_eq!(
            value["models"][1]["cache"]["write_per_1k_tokens"],
            json!(0.00125)
        );
        assert_eq!(
            value["default_unknown_model_price"]["cache"],
            json!({"read_per_1k_tokens": 0.0003})
        );
        // Revision fingerprints: an absent section and `{}` serialize alike.
        assert_eq!(
            serde_json::to_string(&PricingConfig::default()).unwrap(),
            serde_json::to_string(&parse(json!({})).unwrap()).unwrap()
        );
    }

    #[test]
    fn negative_or_non_finite_cache_rates_are_rejected() {
        let mut parsed = parse(json!({
            "default_unknown_model_price": {
                "input_per_1k_tokens": 0.001,
                "output_per_1k_tokens": 0.002,
                "currency": "USD",
                "cache": {"read_per_1k_tokens": 0.0001}
            },
            "models": [{
                "provider": "anthropic",
                "model": "m",
                "input_per_1k_tokens": 0.001,
                "output_per_1k_tokens": 0.002,
                "currency": "USD",
                "cache": {"write_per_1k_tokens": -0.01}
            }]
        }))
        .unwrap();
        let table = parsed.table.as_mut().unwrap();
        table
            .default_unknown_model_price
            .as_mut()
            .unwrap()
            .cache
            .as_mut()
            .unwrap()
            .write_1h_per_1k_tokens = Some(f64::NAN);
        table.models[0]
            .price
            .cache
            .as_mut()
            .unwrap()
            .read_per_1k_tokens = Some(f64::INFINITY);

        let errors = parsed.validate().unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("models[anthropic].cache.read_per_1k_tokens")),
            "{errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("models[anthropic].cache.write_per_1k_tokens")),
            "{errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("default_unknown_model_price.cache.write_1h_per_1k_tokens")),
            "{errors:?}"
        );
    }

    #[test]
    fn effective_from_allows_distinct_dates_and_rejects_duplicates_or_invalid_dates() {
        let mut baseline = row("haiku");
        baseline["input_per_1k_tokens"] = json!(0.001);
        let mut dated = row("haiku");
        dated["effective_from"] = json!("2026-06-01");
        dated["input_per_1k_tokens"] = json!(0.002);
        let mut later = row("haiku");
        later["effective_from"] = json!("2026-10-01T00:00:00Z");
        later["input_per_1k_tokens"] = json!(0.003);

        let valid = parse(json!({"models": [baseline.clone(), dated.clone(), later]})).unwrap();
        assert!(valid.validate().is_ok());

        let mut same_instant = row("haiku");
        same_instant["effective_from"] = json!("2026-06-01T00:00:00Z");
        let dup_errors = parse(json!({"models": [dated, same_instant]}))
            .unwrap()
            .validate()
            .unwrap_err();
        assert!(
            dup_errors
                .iter()
                .any(|e| e.contains("Duplicate pricing entry")),
            "{dup_errors:?}"
        );

        let mut bad_date = row("haiku");
        bad_date["effective_from"] = json!("not-a-date");
        let bad_errors = parse(json!({"models": [bad_date]}))
            .unwrap()
            .validate()
            .unwrap_err();
        assert!(
            bad_errors
                .iter()
                .any(|e| e.contains("effective_from is invalid")),
            "{bad_errors:?}"
        );

        let mut nan_cfg = parse(json!({"models": [baseline]})).unwrap();
        nan_cfg.table.as_mut().unwrap().models[0]
            .price
            .input_per_1k_tokens = f64::NAN;
        let nan_errors = nan_cfg.validate().unwrap_err();
        assert!(
            nan_errors
                .iter()
                .any(|e| e.contains("negative, non-finite, or out of range")),
            "{nan_errors:?}"
        );
    }

    #[test]
    fn r17_o1_rejects_huge_finite_rates_while_preserving_zero_and_normal_rates() {
        let huge = parse(json!({
            "models": [{
                "provider": "p",
                "model": "m",
                "input_per_1k_tokens": 1e305,
                "output_per_1k_tokens": 0.002,
                "currency": "USD"
            }]
        }))
        .unwrap();
        assert!(huge.validate().is_err());

        let free = parse(json!({
            "models": [{
                "provider": "p",
                "model": "m",
                "input_per_1k_tokens": 0.0,
                "output_per_1k_tokens": 0.0,
                "currency": "USD"
            }]
        }))
        .unwrap();
        assert!(free.validate().is_ok());
    }
}
