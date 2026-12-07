//! Legacy key spellings the configuration still accepts, and how a writer
//! replaces one.
//!
//! Several configuration fields were renamed. The old name still loads
//! (serde `alias`), so an owner's file can hold either spelling. A writer
//! that puts the NEW name into a document that still holds the OLD one
//! leaves the field given twice — once under its name and once under its
//! alias — and serde rejects that: the document no longer loads, and the
//! write fails.
//!
//! This table is the single place that knows the pairs. A writer that
//! changes a field uses [`legacy_keys_for`] to find the old spellings it
//! has to remove, and [`strip_legacy_keys`] removes them.
//!
//! The pairs live next to the fields they describe, and every entry is
//! pinned by a test in this module.

/// One renamed field: its canonical JSON path and the legacy names the
/// configuration still accepts for it.
pub struct LegacyKey {
    /// The field's canonical JSON pointer, e.g. `/proxy/models_dev_levels`.
    pub pointer: &'static str,
    /// The legacy names, as they appear in the same JSON object as the
    /// canonical name.
    pub legacy: &'static [&'static str],
}

/// Every renamed field of the saved configuration document.
///
/// Only fields of the CONFIG DOCUMENT belong here: a field of a payload
/// that is received rather than saved (a licence payload, for example) can
/// never end up next to its own canonical name in a document a writer
/// rewrites.
pub const LEGACY_KEYS: &[LegacyKey] = &[
    // `proxy.models_dev_effort_mapping` (a boolean) became
    // `proxy.models_dev_levels` (an enum) on 2026-10-20.
    LegacyKey {
        pointer: "/proxy/models_dev_levels",
        legacy: &["models_dev_effort_mapping"],
    },
];

/// The legacy names accepted for the field at `pointer`.
///
/// `pointer` is the canonical JSON pointer of the field. The result is empty
/// when the field has no legacy spelling, or when the pointer is not one of
/// the known renamed fields (a pointer that names a field inside an array,
/// for example, is not a renamed field).
pub fn legacy_keys_for(pointer: &str) -> &'static [&'static str] {
    LEGACY_KEYS
        .iter()
        .find(|entry| entry.pointer == pointer)
        .map(|entry| entry.legacy)
        .unwrap_or(&[])
}

/// Remove the legacy spellings of the field at `pointer` from `document`.
///
/// The removal happens in the object that HOLDS the field: the legacy name
/// is a sibling of the canonical name, so it is removed from the parent
/// object, whatever the field's own value is. A document that does not hold
/// the legacy name is left as it is.
pub fn strip_legacy_keys(document: &mut serde_json::Value, pointer: &str) {
    let legacy = legacy_keys_for(pointer);
    if legacy.is_empty() {
        return;
    }
    let Some(parent_pointer) = pointer.rsplit_once('/').map(|(parent, _)| parent) else {
        return;
    };
    let Some(parent) = document.pointer_mut(parent_pointer) else {
        return;
    };
    let Some(object) = parent.as_object_mut() else {
        return;
    };
    for name in legacy {
        object.remove(*name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Every renamed field in the configuration really has the legacy
    /// spelling, and the canonical one loads it.
    #[test]
    fn every_legacy_key_is_accepted_by_the_configuration() {
        for entry in LEGACY_KEYS {
            let pointer = entry.pointer;
            let legacy = entry.legacy.first().expect("a legacy name");
            // The legacy name lives next to the canonical one: build a
            // document with the legacy name in place of the canonical one.
            let mut document =
                serde_json::to_value(crate::config::ModelWardenConfig::default_valid())
                    .expect("the default configuration");
            let (parent, field) = pointer.rsplit_once('/').expect("a pointer");
            let parent_value = document.pointer_mut(parent).expect("the parent object");
            let object = parent_value.as_object_mut().expect("an object");
            let canonical = object.remove(field).expect("the canonical field");
            object.insert((*legacy).to_string(), canonical.clone());
            // The document still loads, and it loads the SAME configuration
            // the canonical name would have.
            let loaded: crate::config::ModelWardenConfig =
                serde_json::from_value(document.clone()).expect("the legacy name loads");
            let canonical_config: crate::config::ModelWardenConfig = serde_json::from_value(
                serde_json::to_value(crate::config::ModelWardenConfig::default_valid())
                    .expect("the default configuration"),
            )
            .expect("the default configuration loads");
            assert_eq!(
                serde_json::to_value(&loaded).expect("the loaded configuration"),
                serde_json::to_value(&canonical_config).expect("the default configuration"),
                "the legacy name {legacy} must load the same configuration as {field}"
            );

            // A document that holds the field under BOTH names does not
            // load: that is the failure a writer that renames a key in place
            // would cause.
            let mut both = document.clone();
            let parent_value = both.pointer_mut(parent).expect("the parent object");
            let object = parent_value.as_object_mut().expect("an object");
            object.insert(field.to_string(), canonical);
            assert!(
                serde_json::from_value::<crate::config::ModelWardenConfig>(both).is_err(),
                "a field given under its name and its alias must not load"
            );
        }
    }

    /// The removal takes the legacy name out of the object that holds the
    /// field, and leaves everything else alone.
    #[test]
    fn stripping_removes_only_the_legacy_name() {
        let mut document = json!({
            "proxy": {"models_dev_effort_mapping": false, "models_dev_levels": "all", "port": 3758}
        });
        strip_legacy_keys(&mut document, "/proxy/models_dev_levels");
        assert_eq!(
            document,
            json!({"proxy": {"models_dev_levels": "all", "port": 3758}})
        );
    }

    /// A pointer that is not a renamed field leaves the document alone.
    #[test]
    fn stripping_an_unknown_pointer_changes_nothing() {
        let mut document = json!({"proxy": {"port": 3758}});
        let before = document.clone();
        strip_legacy_keys(&mut document, "/proxy/port");
        assert_eq!(document, before);
    }
}
