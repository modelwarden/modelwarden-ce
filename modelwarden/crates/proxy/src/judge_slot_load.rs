//! Judge requests in flight per provider slot, process-wide (judge PLAN r4.7
//! step 11 / U26 T4). A slot is its endpoint origin plus model, so two chain
//! rows that point at the same upstream model share one count.
//!
//! Only counts live here: no request content, credentials or paths. The count
//! is recorded on each judge POST so the audit can show whether our own
//! concurrent calls slow a slot down (Reviewer/Judge #12836).

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

type SlotKey = (String, String);

fn slots() -> &'static Mutex<HashMap<SlotKey, u32>> {
    static SLOTS: OnceLock<Mutex<HashMap<SlotKey, u32>>> = OnceLock::new();
    SLOTS.get_or_init(Mutex::default)
}

/// One judge request counted as in flight until dropped, whether it finished,
/// failed, timed out or was cancelled.
pub(crate) struct InFlight {
    key: SlotKey,
}

/// Count a judge request to `(endpoint_origin, model)` as in flight. Returns
/// how many requests to that slot were already in flight, and the guard that
/// releases this one.
pub(crate) fn enter(endpoint_origin: &str, model: &str) -> (u32, InFlight) {
    let key = (endpoint_origin.to_owned(), model.to_owned());
    let mut slots = slots().lock().unwrap_or_else(|error| error.into_inner());
    let count = slots.entry(key.clone()).or_insert(0);
    let already = *count;
    *count = count.saturating_add(1);
    (already, InFlight { key })
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut slots = slots().lock().unwrap_or_else(|error| error.into_inner());
        if let Some(count) = slots.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                slots.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_per_slot_and_releases_on_drop() {
        let origin = "http://judge-slot-load.example.test";
        let (first, first_guard) = enter(origin, "model-a");
        let (second, second_guard) = enter(origin, "model-a");
        let (other_model, other_guard) = enter(origin, "model-b");
        assert_eq!((first, second, other_model), (0, 1, 0));
        drop(first_guard);
        let (third, third_guard) = enter(origin, "model-a");
        assert_eq!(third, 1, "only the second is still in flight");
        drop((second_guard, third_guard, other_guard));
        let (after, _guard) = enter(origin, "model-a");
        assert_eq!(after, 0);
    }
}
