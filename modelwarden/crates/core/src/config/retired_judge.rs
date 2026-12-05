//! Inert compatibility for retired Judge configuration keys.
//! No value is applied to evaluation, routing, credentials or provider selection.
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetiredJudgeField {
    SmartMode,
    SelfConsistency,
    SelfConsistencyRetries,
    ConfidenceRethreshold,
    CustomInstructions,
}
impl RetiredJudgeField {
    pub const ALL: [Self; 5] = [
        Self::SmartMode,
        Self::SelfConsistency,
        Self::SelfConsistencyRetries,
        Self::ConfidenceRethreshold,
        Self::CustomInstructions,
    ];
    fn index(self) -> usize {
        match self {
            Self::SmartMode => 0,
            Self::SelfConsistency => 1,
            Self::SelfConsistencyRetries => 2,
            Self::ConfidenceRethreshold => 3,
            Self::CustomInstructions => 4,
        }
    }
    fn key(self) -> &'static str {
        match self {
            Self::SmartMode => "smart_mode",
            Self::SelfConsistency => "self_consistency",
            Self::SelfConsistencyRetries => "self_consistency_retries",
            Self::ConfidenceRethreshold => "confidence_rethreshold",
            Self::CustomInstructions => "custom_instructions",
        }
    }
    pub fn path(self) -> &'static str {
        match self {
            Self::SmartMode => "judge.smart_mode",
            Self::SelfConsistency => "judge.self_consistency",
            Self::SelfConsistencyRetries => "judge.self_consistency_retries",
            Self::ConfidenceRethreshold => "judge.confidence_rethreshold",
            Self::CustomInstructions => "judge.custom_instructions",
        }
    }
    pub fn warning_rule_id(self) -> &'static str {
        match self {
            Self::SmartMode => "free_ignored_judge_smart_mode",
            Self::SelfConsistency => "free_ignored_judge_self_consistency",
            Self::SelfConsistencyRetries => "free_ignored_judge_self_consistency_retries",
            Self::ConfidenceRethreshold => "free_ignored_judge_confidence_rethreshold",
            Self::CustomInstructions => "free_ignored_judge_custom_instructions",
        }
    }
    pub fn warning(self) -> &'static str {
        match self {
            Self::SmartMode => "ignored on Free: judge.smart_mode",
            Self::SelfConsistency => "ignored on Free: judge.self_consistency",
            Self::SelfConsistencyRetries => "ignored on Free: judge.self_consistency_retries",
            Self::ConfidenceRethreshold => "ignored on Free: judge.confidence_rethreshold",
            Self::CustomInstructions => "ignored on Free: judge.custom_instructions",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetiredJudgeError(&'static str);
impl fmt::Display for RetiredJudgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for RetiredJudgeError {}
fn invalid(field: RetiredJudgeField) -> RetiredJudgeError {
    RetiredJudgeError(match field {
        RetiredJudgeField::SmartMode => "judge.smart_mode: invalid retired setting",
        RetiredJudgeField::SelfConsistency => "judge.self_consistency: invalid retired setting",
        RetiredJudgeField::SelfConsistencyRetries => {
            "judge.self_consistency_retries: invalid retired setting"
        }
        RetiredJudgeField::ConfidenceRethreshold => {
            "judge.confidence_rethreshold: invalid retired setting"
        }
        RetiredJudgeField::CustomInstructions => {
            "judge.custom_instructions: invalid retired setting"
        }
    })
}

/// Equality tags are private, never serialized, logged or included in Debug.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RetiredJudgeMetadata {
    fingerprints: [Option<[u8; 32]>; 5],
}
impl fmt::Debug for RetiredJudgeMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RetiredJudgeMetadata(..)")
    }
}

#[derive(Default, Deserialize)]
pub(super) struct RawRetiredJudgeInput {
    #[serde(default)]
    smart_mode: Option<Value>,
    #[serde(default)]
    self_consistency: Option<Value>,
    #[serde(default)]
    self_consistency_retries: Option<Value>,
    #[serde(default)]
    confidence_rethreshold: Option<Value>,
    #[serde(default)]
    custom_instructions: Option<Value>,
    #[serde(default)]
    managed: Option<Value>,
}
fn inactive(value: &Value) -> bool {
    value.is_null() || value.as_bool() == Some(false) || value.as_f64() == Some(0.0)
}
fn tag(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn capture(
    field: RetiredJudgeField,
    value: Option<&Value>,
) -> Result<Option<[u8; 32]>, RetiredJudgeError> {
    let Some(value) = value else {
        return Ok(None);
    };
    if inactive(value) {
        return Ok(None);
    }
    let result = match field {
        RetiredJudgeField::SmartMode | RetiredJudgeField::SelfConsistency => value
            .as_bool()
            .filter(|value| *value)
            .map(|_| Some(tag(&[1])))
            .ok_or_else(|| invalid(field))?,
        RetiredJudgeField::SelfConsistencyRetries => {
            let count = value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| invalid(field))?;
            (count != 3).then(|| tag(&count.to_be_bytes()))
        }
        RetiredJudgeField::ConfidenceRethreshold => {
            let threshold = value
                .as_f64()
                .filter(|n| n.is_finite())
                .ok_or_else(|| invalid(field))?;
            (threshold != 0.5).then(|| tag(&threshold.to_bits().to_be_bytes()))
        }
        RetiredJudgeField::CustomInstructions => {
            let text = value.as_str().ok_or_else(|| invalid(field))?;
            (!text.is_empty()).then(|| tag(text.as_bytes()))
        }
    };
    Ok(result)
}
fn validate_managed(value: Option<&Value>) -> Result<(), RetiredJudgeError> {
    let Some(value) = value else {
        return Ok(());
    };
    if inactive(value) {
        return Ok(());
    }
    let object = value
        .as_object()
        .ok_or(RetiredJudgeError("judge.managed: invalid retired setting"))?;
    let Some(enabled) = object.get("enabled") else {
        return Ok(());
    };
    if inactive(enabled) {
        return Ok(());
    }
    if enabled.as_bool() == Some(true) {
        return Err(RetiredJudgeError(
            "judge.managed: unavailable in Free edition",
        ));
    }
    Err(RetiredJudgeError(
        "judge.managed.enabled: invalid retired setting",
    ))
}
impl TryFrom<RawRetiredJudgeInput> for RetiredJudgeMetadata {
    type Error = RetiredJudgeError;
    fn try_from(raw: RawRetiredJudgeInput) -> Result<Self, Self::Error> {
        validate_managed(raw.managed.as_ref())?;
        let values = [
            raw.smart_mode.as_ref(),
            raw.self_consistency.as_ref(),
            raw.self_consistency_retries.as_ref(),
            raw.confidence_rethreshold.as_ref(),
            raw.custom_instructions.as_ref(),
        ];
        let mut metadata = Self::default();
        for field in RetiredJudgeField::ALL {
            metadata.fingerprints[field.index()] = capture(field, values[field.index()])?;
        }
        Ok(metadata)
    }
}
impl RetiredJudgeMetadata {
    pub fn from_document(document: &Value) -> Result<Self, RetiredJudgeError> {
        let Some(judge) = document.get("judge") else {
            return Ok(Self::default());
        };
        let judge = judge
            .as_object()
            .ok_or(RetiredJudgeError("judge: invalid configuration shape"))?;
        RawRetiredJudgeInput {
            smart_mode: judge.get("smart_mode").cloned(),
            self_consistency: judge.get("self_consistency").cloned(),
            self_consistency_retries: judge.get("self_consistency_retries").cloned(),
            confidence_rethreshold: judge.get("confidence_rethreshold").cloned(),
            custom_instructions: judge.get("custom_instructions").cloned(),
            managed: judge.get("managed").cloned(),
        }
        .try_into()
    }
    pub fn active_fields(&self) -> impl Iterator<Item = RetiredJudgeField> + '_ {
        RetiredJudgeField::ALL
            .into_iter()
            .filter(|field| self.fingerprints[field.index()].is_some())
    }
    pub fn mutation_errors(&self, candidate: &Self) -> Vec<String> {
        RetiredJudgeField::ALL
            .into_iter()
            .filter(|field| {
                let after = candidate.fingerprints[field.index()];
                after.is_some() && after != self.fingerprints[field.index()]
            })
            .map(|field| format!("{} is unavailable in Free edition", field.path()))
            .collect()
    }
    /// Fixed labels only; payloads and equality tags never leave this module.
    pub fn changes_from(
        &self,
        previous: &Self,
    ) -> (Vec<RetiredJudgeField>, Vec<RetiredJudgeField>) {
        let mut active = Vec::new();
        let mut cleared = Vec::new();
        for field in RetiredJudgeField::ALL {
            let index = field.index();
            if self.fingerprints[index].is_some()
                && self.fingerprints[index] != previous.fingerprints[index]
            {
                active.push(field);
            }
            if self.fingerprints[index].is_none() && previous.fingerprints[index].is_some() {
                cleared.push(field);
            }
        }
        (active, cleared)
    }
}

/// Equality compatibility only: caller must first validate the complete typed
/// document and admit its metadata mutation. This never authorizes a change.
/// Exact-byte write receipts, hashes and currentness checks remain separate.
pub fn normalized_pending_document(document: &Value) -> Value {
    let mut normalized = document.clone();
    let Some(judge) = normalized.get_mut("judge").and_then(Value::as_object_mut) else {
        return normalized;
    };
    for field in RetiredJudgeField::ALL {
        judge.remove(field.key());
    }
    let managed_inert = judge.get("managed").is_some_and(|value| {
        inactive(value)
            || value.as_object().is_some_and(|object| {
                object.is_empty()
                    || (object.len() == 1 && object.get("enabled").is_some_and(inactive))
            })
    });
    if managed_inert {
        judge.remove("managed");
    }
    if let Some(chain) = judge
        .get_mut("provider_chain")
        .and_then(Value::as_array_mut)
    {
        for entry in chain {
            if let Some(entry) = entry.as_object_mut()
                && entry.get("license_provider").is_some_and(Value::is_null)
            {
                entry.remove("license_provider");
            }
        }
    }
    normalized
}

/// Explicit accepted-source state; logger replacement/reconfiguration must share this Arc.
#[derive(Default)]
pub struct RetiredJudgeWarningRegistry {
    state: std::sync::Mutex<AcceptedWarningState>,
}
#[derive(Default)]
struct AcceptedWarningState {
    accepted: bool,
    metadata: RetiredJudgeMetadata,
}
impl fmt::Debug for RetiredJudgeWarningRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RetiredJudgeWarningRegistry(..)")
    }
}
impl RetiredJudgeWarningRegistry {
    pub fn has_accepted_source(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .accepted
    }
    pub fn reconcile(
        &self,
        metadata: &RetiredJudgeMetadata,
    ) -> (Vec<RetiredJudgeField>, Vec<RetiredJudgeField>) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let changes = metadata.changes_from(&state.metadata);
        state.metadata = metadata.clone();
        state.accepted = true;
        changes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn metadata(judge: Value) -> RetiredJudgeMetadata {
        RetiredJudgeMetadata::from_document(&json!({"judge":judge})).unwrap()
    }

    #[test]
    fn inactive_and_canonical_defaults_capture_no_active_fields() {
        for value in [Value::Null, json!(false), json!(0), json!(0.0)] {
            for field in RetiredJudgeField::ALL {
                let mut judge = json!({});
                judge[field.key()] = value.clone();
                assert_eq!(metadata(judge), RetiredJudgeMetadata::default());
            }
        }
        assert_eq!(
            metadata(
                json!({"smart_mode":false,"self_consistency":false,"self_consistency_retries":3,"confidence_rethreshold":0.5,"custom_instructions":""})
            ),
            RetiredJudgeMetadata::default()
        );
    }

    #[test]
    fn active_numeric_fields_are_independent_and_whitespace_is_authored() {
        for (key, value, expected) in [
            ("smart_mode", json!(true), RetiredJudgeField::SmartMode),
            (
                "self_consistency",
                json!(true),
                RetiredJudgeField::SelfConsistency,
            ),
            (
                "self_consistency_retries",
                json!(4),
                RetiredJudgeField::SelfConsistencyRetries,
            ),
            (
                "confidence_rethreshold",
                json!(-2.0),
                RetiredJudgeField::ConfidenceRethreshold,
            ),
            (
                "custom_instructions",
                json!(" "),
                RetiredJudgeField::CustomInstructions,
            ),
        ] {
            let mut judge = json!({"self_consistency":false});
            judge[key] = value;
            assert_eq!(
                metadata(judge).active_fields().collect::<Vec<_>>(),
                vec![expected]
            );
        }
        assert_eq!(
            metadata(json!({"confidence_rethreshold":1})),
            metadata(json!({"confidence_rethreshold":1.0})),
            "legacy f64 equality normalizes numeric representation"
        );
    }

    #[test]
    fn mutation_guard_accepts_unchanged_and_cleanup_but_refuses_activation_or_change() {
        let inactive = RetiredJudgeMetadata::default();
        let first = metadata(
            json!({"custom_instructions":"private-first-sentinel","self_consistency_retries":4}),
        );
        let same = metadata(
            json!({"self_consistency_retries":4,"custom_instructions":"private-first-sentinel"}),
        );
        let changed = metadata(
            json!({"custom_instructions":"private-second-sentinel","self_consistency_retries":5}),
        );
        assert_eq!(inactive.mutation_errors(&first).len(), 2);
        assert!(first.mutation_errors(&same).is_empty());
        assert!(first.mutation_errors(&inactive).is_empty());
        let errors = first.mutation_errors(&changed);
        assert_eq!(errors.len(), 2);
        let text = format!("{errors:?}");
        assert!(!text.contains("private-first-sentinel"));
        assert!(!text.contains("private-second-sentinel"));
        let (active, cleared) = inactive.changes_from(&first);
        assert!(active.is_empty());
        assert_eq!(cleared.len(), 2);
    }

    #[test]
    fn debug_and_public_serialization_never_expose_retired_payload_or_fingerprints() {
        let config:crate::config::ModelWardenConfig=serde_json::from_value(json!({"judge":{"custom_instructions":"private-retired-payload-sentinel","smart_mode":true}})).unwrap();
        let visible = serde_json::to_value(&config.judge).unwrap();
        assert_eq!(
            visible,
            serde_json::to_value(crate::config::JudgeConfig::default()).unwrap()
        );
        assert_eq!(visible.as_object().unwrap().len(), 16);
        let debug = format!("{:?}", config.judge);
        assert!(!debug.contains("private-retired-payload-sentinel"));
        assert_eq!(
            format!("{:?}", config.judge.compatibility_metadata()),
            "RetiredJudgeMetadata(..)"
        );
        assert_eq!(
            config
                .judge
                .compatibility_metadata()
                .active_fields()
                .count(),
            2
        );
        let typed_document = json!({"judge":visible});
        assert_eq!(
            RetiredJudgeMetadata::from_document(&typed_document).unwrap(),
            RetiredJudgeMetadata::default(),
            "actual typed output strips retired keys and is silent cleanup"
        );
    }

    #[test]
    fn malformed_fields_report_fixed_paths_without_value_echo() {
        for (key, value) in [
            ("smart_mode", json!("private-malformed-sentinel")),
            ("self_consistency_retries", json!(u64::MAX)),
            (
                "confidence_rethreshold",
                json!({"secret":"private-malformed-sentinel"}),
            ),
            ("custom_instructions", json!(["private-malformed-sentinel"])),
        ] {
            let mut judge = json!({});
            judge[key] = value;
            let error = RetiredJudgeMetadata::from_document(&json!({"judge":judge}))
                .unwrap_err()
                .to_string();
            assert!(error.contains(key));
            assert!(!error.contains("private-malformed-sentinel"));
            assert!(!error.contains(&u64::MAX.to_string()));
        }
    }

    #[test]
    fn managed_enabled_refuses_whole_config_without_echoing_private_members() {
        let error=serde_json::from_value::<crate::config::ModelWardenConfig>(json!({"judge":{"managed":{"enabled":true,"api_key":"private-managed-sentinel"},"max_tokens":100}})).unwrap_err().to_string();
        assert!(error.contains("judge.managed"));
        assert!(!error.contains("private-managed-sentinel"));
        for managed in [
            Value::Null,
            json!(false),
            json!(0),
            json!({}),
            json!({"enabled":false}),
            json!({"enabled":null}),
            json!({"enabled":0}),
        ] {
            assert_eq!(
                metadata(json!({"managed":managed})),
                RetiredJudgeMetadata::default()
            );
        }
    }

    #[test]
    fn pending_normalization_is_narrow_and_preserves_other_keys_and_array_identity() {
        let raw = json!({"judge":{"smart_mode":true,"managed":{"enabled":false},"provider_chain":[{"model":"first","license_provider":null,"nested":{"license_provider":null}},{"provider_ref":"second","other":"same"}],"unknown":"unchanged"},"outside":{"custom_instructions":"must-remain"}});
        let before = raw.clone();
        let normalized = normalized_pending_document(&raw);
        assert_eq!(
            raw, before,
            "normalization must not mutate the accepted raw document"
        );
        assert!(normalized["judge"].get("smart_mode").is_none());
        assert!(normalized["judge"].get("managed").is_none());
        assert_eq!(
            normalized["judge"]["provider_chain"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(normalized["judge"]["provider_chain"][0]["model"], "first");
        assert_eq!(
            normalized["judge"]["provider_chain"][1]["provider_ref"],
            "second"
        );
        assert!(
            normalized["judge"]["provider_chain"][0]
                .get("license_provider")
                .is_none()
        );
        assert_eq!(
            normalized["judge"]["provider_chain"][0]["nested"],
            json!({"license_provider":null})
        );
        assert_eq!(normalized["judge"]["unknown"], "unchanged");
        assert_eq!(normalized["outside"], raw["outside"]);
        assert!(
            !RetiredJudgeMetadata::default()
                .mutation_errors(&RetiredJudgeMetadata::from_document(&raw).unwrap())
                .is_empty(),
            "canonical equality must never substitute for admission against the old baseline"
        );
    }

    #[test]
    fn pending_normalization_preserves_extra_managed_members_and_nonnull_slot_data() {
        for managed in [
            json!({"enabled":false,"extra":"private-extra-sentinel"}),
            json!({"extra":"private-extra-sentinel"}),
        ] {
            let raw = json!({"judge":{"managed":managed}});
            assert_eq!(
                metadata(raw["judge"].clone()),
                RetiredJudgeMetadata::default(),
                "inactive extra-member shape may cold-load under legacy typing"
            );
            assert_eq!(
                normalized_pending_document(&raw)["judge"]["managed"],
                raw["judge"]["managed"],
                "extra members retain existing canonical pending-adoption refusal"
            );
            assert_ne!(normalized_pending_document(&raw), json!({"judge":{}}));
        }
        let raw = json!({"judge":{"provider_chain":[{"license_provider":{"credential_ref":"private-signed-sentinel"}}]}});
        assert_eq!(
            normalized_pending_document(&raw),
            raw,
            "nonnull slot data is never normalized away"
        );
        let error = serde_json::from_value::<crate::config::ModelWardenConfig>(raw)
            .unwrap_err()
            .to_string();
        assert!(error.contains("license_provider"));
        assert!(!error.contains("private-signed-sentinel"));
    }
}
