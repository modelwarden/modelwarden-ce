//! The usage journal and the pricing snapshot it records with, attached to the observability store as one
//! value and swapped whole, so a record's price always comes from the snapshot of the journal it is written to.

use std::sync::Arc;

use super::pricing_catalog::RecordPricing;
use super::usage_journal::{LlmErrorClass, UsageJournal};

pub struct UsageAttachment {
    pub journal: Arc<UsageJournal>,
    pub pricing: Arc<RecordPricing>,
}

impl std::fmt::Debug for UsageAttachment {
    /// Never derived (review #7320): the pricing's own `Debug` prints counts and a timestamp, never a config
    /// value, and the journal prints only its closed flag.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsageAttachment")
            .field("journal_closed", &self.journal.is_closed())
            .field("pricing", &self.pricing)
            .finish_non_exhaustive()
    }
}

impl UsageAttachment {
    pub fn new(journal: Arc<UsageJournal>, pricing: Arc<RecordPricing>) -> Self {
        Self { journal, pricing }
    }
}

/// The fixed class of a failed client request from its last attempt's HTTP status. Status 0 (no HTTP
/// answer) is `Other` until a typed transport class reaches the call sites (A2b-3); text is never read.
pub fn llm_error_class_from_status(status: u16) -> LlmErrorClass {
    match status {
        400..=499 => LlmErrorClass::Http4xx,
        500..=599 => LlmErrorClass::Http5xx,
        _ => LlmErrorClass::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observability::pricing::{ModelPrice, PriceBasis, PricingTable};
    use crate::observability::request_traffic::RoutedRequest;
    use crate::observability::store::{ReplayedLlmError, UsageReplayBatch};
    use crate::observability::usage_journal::{
        AllowedNames, JournalPolicy, LlmErrorClass, UnpricedReason,
    };
    use crate::observability::{ObservabilityStore, TokenUsage, UsagePurpose};
    use serde_json::Value;
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};

    fn temp_dir() -> tempfile::TempDir {
        crate::sensitive_file::private_test_tempdir().unwrap()
    }

    fn now_secs() -> i64 {
        crate::observability::current_unix_ms() / 1000
    }

    fn names(bindings: &[&str], routes: &[&str], models: &[&str]) -> AllowedNames {
        AllowedNames {
            bindings: bindings.iter().map(|value| value.to_string()).collect(),
            routes: routes.iter().map(|value| value.to_string()).collect(),
            models: models.iter().map(|value| value.to_string()).collect(),
        }
    }

    fn open_journal(dir: &Path, allowed: AllowedNames) -> Arc<UsageJournal> {
        Arc::new(
            UsageJournal::open_with_allowed_names(
                dir.to_path_buf(),
                JournalPolicy::default(),
                "test-build",
                allowed,
            )
            .unwrap(),
        )
    }

    fn journal_text(dir: &Path) -> String {
        let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                let name = path.file_name()?.to_str()?.to_owned();
                (name.starts_with("usage-") && name.ends_with(".jsonl")).then_some(path)
            })
            .collect();
        assert_eq!(files.len(), 1, "exactly one day file in {}", dir.display());
        std::fs::read_to_string(files.remove(0)).unwrap()
    }

    fn journal_lines(dir: &Path) -> Vec<Value> {
        journal_text(dir)
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn kinds(lines: &[Value]) -> Vec<String> {
        lines
            .iter()
            .map(|line| line["kind"].as_str().unwrap().to_string())
            .collect()
    }

    fn catalog_with(
        provider: &str,
        model: &str,
        input: f64,
        output: f64,
    ) -> crate::models_dev::Catalog {
        let mut catalog = crate::models_dev::Catalog::empty();
        catalog.fetched_at = "2026-10-17T00:00:00Z".into();
        let mut entry = crate::models_dev::ProviderEntry::default();
        entry.models.insert(
            model.into(),
            crate::models_dev::ModelEntry {
                cost: Some(crate::models_dev::CostEntry {
                    input,
                    output,
                    cache_read: None,
                    cache_write: None,
                    tiers: Default::default(),
                    tiers_unusable_above: None,
                }),
                ..Default::default()
            },
        );
        catalog.providers.insert(provider.into(), entry);
        catalog
    }

    fn config_with_binding(
        name: &str,
        endpoint: &str,
        model: &str,
        override_id: Option<&str>,
    ) -> crate::config::ModelWardenConfig {
        let mut config = crate::config::ModelWardenConfig::default_valid();
        config.route.insert(
            "costs".into(),
            vec![crate::config::ProviderConfig {
                name: name.into(),
                endpoint: endpoint.into(),
                model: model.into(),
                models_dev_provider: override_id.map(str::to_string),
                ..crate::config::ProviderConfig::default()
            }],
        );
        config
    }

    fn deepseek_pricing() -> Arc<RecordPricing> {
        Arc::new(RecordPricing::new(
            config_with_binding(
                "alpha",
                "https://gateway.example.test/v1",
                "route-model",
                Some("deepseek"),
            ),
            catalog_with("deepseek", "deepseek-chat", 0.27, 1.1),
        ))
    }

    fn usage_record() -> TokenUsage {
        TokenUsage {
            provider: "alpha".into(),
            model: "route-model".into(),
            prompt_tokens: 1000,
            completion_tokens: 500,
            total_tokens: 1500,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            cache_creation_1h_input_tokens: 0,
            cache_tokens_in_prompt: Some(true),
            cache_read_reported: None,
            cache_write_reported: None,
            recorded_at: now_secs(),
            input_output_complete: Some(true),
            upstream_model: Some("deepseek-chat".into()),
            reasoning_tokens: None,
            client_harness: None,
            purpose: UsagePurpose::Request,
            record_price: Default::default(),
        }
    }

    fn routed_request(session_id: Option<&str>) -> RoutedRequest {
        RoutedRequest {
            recorded_at: now_secs(),
            route: "route-model".into(),
            model: "deepseek-chat".into(),
            provider: "alpha".into(),
            session_id: session_id.map(str::to_string),
        }
    }

    #[test]
    fn a_usage_record_carries_the_price_of_its_own_attachment() {
        let temp = temp_dir();
        let dir = temp.path().join("logs");
        let journal = open_journal(
            &dir,
            names(&["alpha"], &["route-model"], &["deepseek-chat"]),
        );
        let pricing = deepseek_pricing();
        let attachment = Arc::new(UsageAttachment::new(journal.clone(), pricing.clone()));
        let usage = usage_record();
        let price = pricing.price(&usage).expect("the record is priced");
        let mut store = ObservabilityStore::new();
        store.set_usage_attachment(Some(attachment.clone()));
        store.record_token_usage_journaled(usage, Some(attachment), Some(price.clone()));
        journal.flush().unwrap();
        let lines = journal_lines(&dir);
        let line = lines
            .iter()
            .find(|line| line["kind"] == "usage")
            .expect("a usage line");
        assert_eq!(line["kind"], "usage");
        assert_eq!(
            line["price"]["total_cost"].as_f64(),
            Some(price.total_cost),
            "the journaled price is the one computed for this attachment"
        );
        assert_eq!(
            store.usage_binding_models(43200),
            HashSet::from([("alpha".to_string(), "deepseek-chat".to_string())]),
            "the record is in the in-memory store too"
        );
    }

    #[test]
    fn a_record_priced_with_a_replaced_attachment_is_unpriced() {
        let temp = temp_dir();
        let dir = temp.path().join("logs");
        let journal = open_journal(
            &dir,
            names(&["alpha"], &["route-model"], &["deepseek-chat"]),
        );
        let old = Arc::new(UsageAttachment::new(journal.clone(), deepseek_pricing()));
        let replaced = Arc::new(UsageAttachment::new(journal.clone(), deepseek_pricing()));
        let usage = usage_record();
        let price = old.pricing.price(&usage).expect("the record is priced");
        let mut store = ObservabilityStore::new();
        store.set_usage_attachment(Some(replaced));
        store.record_token_usage_journaled(usage, Some(old), Some(price));
        journal.flush().unwrap();
        let lines = journal_lines(&dir);
        let line = lines
            .iter()
            .find(|line| line["kind"] == "usage")
            .expect("the usage line is still written");
        assert!(
            line.get("price").is_none() || line["price"].is_null(),
            "a price from another attachment is dropped: {line}"
        );
    }

    #[test]
    fn nothing_is_journaled_without_an_attachment() {
        let temp = temp_dir();
        let dir = temp.path().join("logs");
        let journal = open_journal(
            &dir,
            names(&["alpha"], &["route-model"], &["deepseek-chat"]),
        );
        let attachment = Arc::new(UsageAttachment::new(journal.clone(), deepseek_pricing()));
        let mut store = ObservabilityStore::new();
        store.record_token_usage_journaled(usage_record(), None, None);
        store.record_routed_request(routed_request(None));
        store.record_llm_request_error("alpha", "route-model", "deepseek-chat", now_secs());
        store.set_usage_attachment(Some(attachment));
        journal.flush().unwrap();
        assert_eq!(kinds(&journal_lines(&dir)), ["start"]);
    }

    #[test]
    fn a_routed_record_never_carries_the_session_id() {
        let temp = temp_dir();
        let dir = temp.path().join("logs");
        let journal = open_journal(
            &dir,
            names(&["alpha"], &["route-model"], &["deepseek-chat"]),
        );
        let attachment = Arc::new(UsageAttachment::new(journal.clone(), deepseek_pricing()));
        let mut store = ObservabilityStore::new();
        store.set_usage_attachment(Some(attachment));
        store.record_routed_request(routed_request(Some("session-canary-7319")));
        journal.flush().unwrap();
        let lines = journal_lines(&dir);
        let line = lines
            .iter()
            .find(|line| line["kind"] == "routed")
            .expect("a routed line");
        assert_eq!(line["provider"], "alpha");
        assert_eq!(line["route"], "route-model");
        assert_eq!(line["model"], "deepseek-chat");
        assert!(
            !journal_text(&dir).contains("session-canary"),
            "the session id is never written"
        );
    }

    #[test]
    fn a_failed_request_is_journaled_with_its_class() {
        let temp = temp_dir();
        let dir = temp.path().join("logs");
        let journal = open_journal(
            &dir,
            names(&["alpha"], &["route-model"], &["deepseek-chat"]),
        );
        let attachment = Arc::new(UsageAttachment::new(journal.clone(), deepseek_pricing()));
        let mut store = ObservabilityStore::new();
        store.set_usage_attachment(Some(attachment));
        store.record_llm_request_error_classified(
            "alpha",
            "route-model",
            "deepseek-chat",
            now_secs(),
            LlmErrorClass::Http5xx,
        );
        store.record_llm_request_error("alpha", "route-model", "deepseek-chat", now_secs());
        journal.flush().unwrap();
        let lines = journal_lines(&dir);
        let classes: Vec<&str> = lines
            .iter()
            .filter(|line| line["kind"] == "llm_error")
            .map(|line| line["class"].as_str().unwrap())
            .collect();
        assert_eq!(classes, ["http_5xx", "other"]);
    }

    #[test]
    fn attachment_debug_never_shows_keys() {
        let temp = temp_dir();
        let dir = temp.path().join("logs");
        let journal = open_journal(
            &dir,
            names(&["alpha"], &["route-model"], &["deepseek-chat"]),
        );
        let mut config = config_with_binding(
            "alpha",
            "https://gateway.example.test/v1",
            "route-model",
            Some("deepseek"),
        );
        config.api_key = "canary-top-level-key-7319".into();
        for binding in config.route.values_mut().flatten() {
            binding.api_key = "canary-binding-key-7319".into();
        }
        let attachment = Arc::new(UsageAttachment::new(
            journal,
            Arc::new(RecordPricing::new(
                config,
                catalog_with("deepseek", "deepseek-chat", 0.27, 1.1),
            )),
        ));
        let printed = format!("{:?} {:#?}", attachment, attachment);
        assert!(!printed.contains("canary-top-level-key-7319"), "{printed}");
        assert!(!printed.contains("canary-binding-key-7319"), "{printed}");
        assert!(printed.contains("RecordPricing"), "{printed}");
    }

    #[test]
    fn error_class_follows_the_status_only() {
        for status in [400, 404, 429, 499] {
            assert_eq!(
                llm_error_class_from_status(status),
                LlmErrorClass::Http4xx,
                "{status}"
            );
        }
        for status in [500, 503, 599] {
            assert_eq!(
                llm_error_class_from_status(status),
                LlmErrorClass::Http5xx,
                "{status}"
            );
        }
        for status in [0, 200, 302, 600] {
            assert_eq!(
                llm_error_class_from_status(status),
                LlmErrorClass::Other,
                "{status}"
            );
        }
    }

    fn everything_priced() -> PricingTable {
        PricingTable {
            default_unknown_model_price: Some(ModelPrice {
                input_per_1k_tokens: 1.0,
                output_per_1k_tokens: 2.0,
                currency: "USD".to_string(),
                cache: None,
                tiers: Vec::new(),
            }),
            models: Vec::new(),
        }
    }

    #[test]
    fn a_live_record_journaled_with_a_price_is_frozen() {
        let temp = temp_dir();
        let dir = temp.path().join("logs");
        let journal = open_journal(
            &dir,
            names(&["alpha"], &["route-model"], &["deepseek-chat"]),
        );
        let pricing = deepseek_pricing();
        let attachment = Arc::new(UsageAttachment::new(journal.clone(), pricing.clone()));
        let usage = usage_record();
        let price = pricing.price(&usage).expect("the record is priced");
        let mut store = ObservabilityStore::new();
        store.set_usage_attachment(Some(attachment.clone()));
        store.record_token_usage_journaled(usage, Some(attachment), Some(price.clone()));

        let records = store.get_cost_records(43_200, &everything_priced());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].price_basis, PriceBasis::Frozen);
        assert!(!records[0].unpriced);
        assert_eq!(records[0].total_cost, price.total_cost);
    }

    #[test]
    fn a_live_record_journaled_unpriced_stays_unpriced() {
        let temp = temp_dir();
        let dir = temp.path().join("logs");
        let journal = open_journal(
            &dir,
            names(&["alpha"], &["route-model"], &["deepseek-chat"]),
        );
        let attachment = Arc::new(UsageAttachment::new(journal, deepseek_pricing()));
        let mut store = ObservabilityStore::new();
        store.set_usage_attachment(Some(attachment.clone()));
        store.record_token_usage_journaled(usage_record(), Some(attachment), None);

        // Today's table would price this model; the frozen "no price" wins.
        let records = store.get_cost_records(43_200, &everything_priced());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].price_basis, PriceBasis::Unpriced);
        assert!(records[0].unpriced);
        assert_eq!(records[0].total_cost, 0.0);
    }

    #[test]
    fn a_live_record_without_a_journal_stays_legacy() {
        let mut store = ObservabilityStore::new();
        store.record_token_usage_journaled(usage_record(), None, None);

        let records = store.get_cost_records(43_200, &everything_priced());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].price_basis, PriceBasis::Legacy);
        assert!(!records[0].unpriced);
        assert!(records[0].total_cost > 0.0);
    }

    #[test]
    fn the_replay_paths_never_journal() {
        let temp = temp_dir();
        let dir = temp.path().join("logs");
        let journal = open_journal(
            &dir,
            names(&["alpha"], &["route-model"], &["deepseek-chat"]),
        );
        let attachment = Arc::new(UsageAttachment::new(journal.clone(), deepseek_pricing()));
        let mut store = ObservabilityStore::new();
        store.set_usage_attachment(Some(attachment));
        let generation = store.begin_usage_replay().unwrap();
        let mut usage = usage_record();
        // A replayed row is never Legacy: the store would reprice it.
        usage.record_price =
            crate::observability::store::RecordPrice::Unpriced(UnpricedReason::NotPricedAtRecord);
        let batch = UsageReplayBatch {
            usage: vec![usage],
            routed: vec![routed_request(None)],
            errors: vec![ReplayedLlmError {
                binding: "alpha".to_string(),
                route: "route-model".to_string(),
                model: "deepseek-chat".to_string(),
                at: now_secs(),
                class: LlmErrorClass::Timeout,
            }],
        };
        assert!(
            store
                .apply_usage_replay_batch(generation, batch, now_secs())
                .is_some()
        );
        journal.flush().unwrap();
        assert_eq!(kinds(&journal_lines(&dir)), ["start"]);
    }
}
