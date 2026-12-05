//! Compatibility hash for baseline audit argument correlation.
//!
//! FNV-1a64 over compact `serde_json::Value::to_string()` UTF-8 bytes.
//! Object insertion order is significant with `serde_json/preserve_order`;
//! this does not sort keys or hash the original request's whitespace.
//! The fixed constants use no process seed or platform-native byte order.
//! This is a non-cryptographic correlation value: it is not authorization,
//! a unique identity, an integrity proof or the tool-name-bound call digest.

use serde_json::Value;

/// Preserve the established `AuditEvent.args_hash: Option<u64>` value contract.
pub fn audit_args_hash(args: &Value) -> u64 {
    let canonical = args.to_string();
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in canonical.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Recursively sort object keys for the existing tool-name-bound SHA-256 call digest.
///
/// Array order and scalar values are preserved, and the input is never mutated.
/// This is separate from [`audit_args_hash`], whose established FNV value remains
/// sensitive to object insertion order.
pub fn canonical_arguments(args: &Value) -> Value {
    match args {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            Value::Object(
                keys.into_iter()
                    .map(|key| (key.clone(), canonical_arguments(&map[key])))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_arguments).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_serialization_vectors_preserve_the_existing_u64_contract() {
        for (serialized, expected) in [
            (r#"null"#, 0x5b9bc4ba528108e4_u64),
            (r#"true"#, 0x5b5c98ef514dbfa5_u64),
            (r#"false"#, 0xb5fae2c14238b978_u64),
            (r#"0"#, 0xaf63ad4c86019caf_u64),
            (r#"18446744073709551615"#, 0xedf2a76b38fc3c54_u64),
            (r#""""#, 0x07cc7607b4949e25_u64),
            (r#"[]"#, 0x09612b07b5ecb5a5_u64),
            (r#"{}"#, 0x08f44b07b5901a25_u64),
            (r#"{"command":"ls -la"}"#, 0xaa9b13aa144fe075_u64),
            (r#"{"text":"café 🐍"}"#, 0x85bf44beb2a566f2_u64),
        ] {
            let value: Value = serde_json::from_str(serialized).unwrap();
            assert_eq!(value.to_string(), serialized, "serializer contract changed");
            assert_eq!(audit_args_hash(&value), expected, "vector: {serialized}");
        }
    }

    #[test]
    fn equal_object_values_with_different_insertion_order_keep_distinct_hashes() {
        let left: Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        let right: Value = serde_json::from_str(r#"{"a":2,"b":1}"#).unwrap();
        assert_eq!(
            left, right,
            "JSON map equality alone is not this hash's contract"
        );
        assert_eq!(left.to_string(), r#"{"b":1,"a":2}"#);
        assert_eq!(right.to_string(), r#"{"a":2,"b":1}"#);
        assert_eq!(audit_args_hash(&left), 0xeb867b9cecbe3cf3);
        assert_eq!(audit_args_hash(&right), 0xf85f5878cbf2dc03);
        assert_ne!(audit_args_hash(&left), audit_args_hash(&right));
    }

    #[test]
    fn array_and_nested_object_order_remain_significant() {
        let vectors = [
            (r#"[1,2]"#, 0x6a12f12d4705a9b6_u64),
            (r#"[2,1]"#, 0xd4c9df12bb9107be_u64),
            (r#"[{"z":0,"a":1}]"#, 0x4e8cc78ac7475fb7_u64),
            (r#"[{"a":1,"z":0}]"#, 0xbbfa560803cefc67_u64),
        ];
        for (serialized, expected) in vectors {
            let value: Value = serde_json::from_str(serialized).unwrap();
            assert_eq!(audit_args_hash(&value), expected, "vector: {serialized}");
        }
        assert_ne!(vectors[0].1, vectors[1].1);
        assert_ne!(vectors[2].1, vectors[3].1);
    }

    #[test]
    fn synthetic_raw_argument_sentinels_do_not_collapse_to_the_redacted_view() {
        let first: Value =
            serde_json::from_str(r#"{"api_key":"raw-correlation-sentinel-a"}"#).unwrap();
        let second: Value =
            serde_json::from_str(r#"{"api_key":"raw-correlation-sentinel-b"}"#).unwrap();
        let redacted: Value = serde_json::from_str(r#"{"api_key":"[REDACTED]"}"#).unwrap();
        let before = first.clone();
        assert_eq!(audit_args_hash(&first), 0xd8899f53cb42dc7f);
        assert_eq!(audit_args_hash(&second), 0xcfe07a53c65b6ff6);
        assert_eq!(audit_args_hash(&redacted), 0x8bbf27b6acc08d87);
        assert_ne!(audit_args_hash(&first), audit_args_hash(&second));
        assert_ne!(audit_args_hash(&first), audit_args_hash(&redacted));
        assert_ne!(audit_args_hash(&second), audit_args_hash(&redacted));
        assert_eq!(first, before, "hashing must leave the input unchanged");
    }

    #[test]
    fn source_whitespace_is_normalized_by_value_serialization() {
        let compact: Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        let spaced: Value = serde_json::from_str(" { \"b\" : 1, \"a\" : 2 } ").unwrap();
        assert_eq!(compact.to_string(), spaced.to_string());
        assert_eq!(audit_args_hash(&compact), audit_args_hash(&spaced));
    }

    #[test]
    fn canonical_arguments_sort_objects_recursively_including_objects_in_arrays() {
        let left: Value =
            serde_json::from_str(r#"{"z":[{"q":1,"a":{"y":2,"b":3}}],"a":{"d":4,"c":5}}"#).unwrap();
        let right: Value =
            serde_json::from_str(r#"{"a":{"c":5,"d":4},"z":[{"a":{"b":3,"y":2},"q":1}]}"#).unwrap();
        let expected = r#"{"a":{"c":5,"d":4},"z":[{"a":{"b":3,"y":2},"q":1}]}"#;
        assert_eq!(canonical_arguments(&left).to_string(), expected);
        assert_eq!(canonical_arguments(&right).to_string(), expected);
    }

    #[test]
    fn canonical_arguments_keep_array_order_significant() {
        let forward: Value = serde_json::from_str(r#"[{"z":1,"a":2},3]"#).unwrap();
        let reversed: Value = serde_json::from_str(r#"[3,{"a":2,"z":1}]"#).unwrap();
        assert_eq!(
            canonical_arguments(&forward).to_string(),
            r#"[{"a":2,"z":1},3]"#,
        );
        assert_eq!(
            canonical_arguments(&reversed).to_string(),
            r#"[3,{"a":2,"z":1}]"#,
        );
        assert_ne!(
            canonical_arguments(&forward),
            canonical_arguments(&reversed)
        );
    }

    #[test]
    fn canonical_arguments_preserve_scalars_and_do_not_mutate_input() {
        for serialized in ["null", "true", "false", "-42", "1.25", r#""café 🐍""#] {
            let input: Value = serde_json::from_str(serialized).unwrap();
            let before = input.to_string();
            assert_eq!(canonical_arguments(&input), input);
            assert_eq!(input.to_string(), before);
        }
        let input: Value = serde_json::from_str(r#"{"z":{"q":1,"a":2},"a":[2,1]}"#).unwrap();
        let before = input.to_string();
        assert_ne!(canonical_arguments(&input).to_string(), before);
        assert_eq!(input.to_string(), before);
    }
}
