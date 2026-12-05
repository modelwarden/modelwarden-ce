use std::collections::{BTreeMap, HashMap};

use serde::{Serialize, Serializer};

/// Serialize a [`HashMap`] with deterministic, ascending key order.
///
/// Config values remain hash maps in memory, but their persisted JSON must not
/// change layout merely because a config was reloaded into a newly seeded map.
pub(super) fn serialize_hashmap_sorted<S, K, V>(
    value: &HashMap<K, V>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
    K: Ord + Serialize,
    V: Serialize,
{
    value
        .iter()
        .collect::<BTreeMap<_, _>>()
        .serialize(serializer)
}

#[cfg(test)]
mod tests {
    use crate::config::{ModelLimitConfig, ModelWardenConfig};
    #[test]
    fn baseline_hashmaps_serialize_deterministically() {
        let mut a = ModelWardenConfig::default_valid();
        let mut b = ModelWardenConfig::default_valid();
        for key in ["a", "b", "z"] {
            a.model_limits
                .insert(key.into(), ModelLimitConfig::default());
        }
        for key in ["z", "b", "a"] {
            b.model_limits
                .insert(key.into(), ModelLimitConfig::default());
        }
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            serde_json::to_string(&b).unwrap()
        );
        let roundtrip: ModelWardenConfig =
            serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
        assert_eq!(roundtrip.model_limits.len(), 3);
    }
}
