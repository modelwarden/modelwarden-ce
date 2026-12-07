//! Compute-once cache of command facts (shared-command-parser D9, T3.3).
//!
//! One cache lives for one tool-call evaluation. Consumers fill it lazily, so
//! a call that never reaches a consumer does no parsing. Each new
//! `(dialect, text)` key runs one [`analyze`] with its own budget; normalizer
//! variants are separate keys, so their work never changes the raw facts.
//! The cache caps its entries and its total work: past either cap a new
//! POSIX key gets `Partial([Budget])` facts without analysis (and is not
//! stored); another dialect, which is never parsed, gets its `analyze` facts.
//! Single-evaluation use is sequential, so there is no in-flight wait; the
//! mutex is never held while analysing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::command_facts::analyze;
use crate::command_facts::model::{
    CommandFacts, Completeness, DerivedFacts, Dialect, Gap, GapKind,
};
use crate::command_facts::syntax::{MAX_INPUT_BYTES, WORK_BASE, WORK_PER_BYTE};

/// Most distinct texts analysed for one evaluation (raw text, normalizer
/// variants, derived commands). Derived-command recursion alone can reach
/// 16 + 16² + 16³ texts; the total-work cap below bounds what analysing
/// them costs, so this cap only bounds key churn and memory.
pub const MAX_ENTRIES: usize = 4_096;

/// Total work units one evaluation may spend: four maximum-size budgets. A
/// new key is analysed only when its [`work_bound`] still fits, so the total
/// never exceeds this.
pub const MAX_TOTAL_WORK: u64 = 4 * (WORK_BASE + WORK_PER_BYTE * MAX_INPUT_BYTES as u64);

/// Upper bound on the work one `analyze` of a `len`-byte text can spend:
/// its budget plus the largest single charge that can cross it.
pub fn work_bound(len: usize) -> u64 {
    WORK_BASE + WORK_PER_BYTE * len.min(MAX_INPUT_BYTES) as u64 + MAX_INPUT_BYTES as u64
}

#[derive(Default)]
struct Entries {
    facts: HashMap<(Dialect, String), Arc<CommandFacts>>,
    work_units: u64,
}

/// Facts computed once per evaluation, keyed by dialect and text.
#[derive(Default)]
pub struct FactsCache {
    entries: Mutex<Entries>,
}

impl FactsCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// The facts for `text` as `dialect`, analysing it on first use.
    pub fn get(&self, dialect: Dialect, text: &str) -> Arc<CommandFacts> {
        let key = (dialect, text.to_string());
        {
            let entries = self.lock();
            if let Some(facts) = entries.facts.get(&key) {
                return Arc::clone(facts);
            }
            if entries.facts.len() >= MAX_ENTRIES
                || entries.work_units.saturating_add(work_bound(text.len())) > MAX_TOTAL_WORK
            {
                return Arc::new(over_cap(key.0, text));
            }
        }
        let facts = Arc::new(analyze(key.0.clone(), text));
        let mut entries = self.lock();
        entries.work_units = entries.work_units.saturating_add(facts.work_units);
        Arc::clone(entries.facts.entry(key).or_insert(facts))
    }

    /// Work spent by every analysis this cache ran.
    pub fn work_units(&self) -> u64 {
        self.lock().work_units
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Entries> {
        // A panic while holding the lock cannot leave the map inconsistent
        // (every update is a single insert or addition), so a poisoned lock
        // is still usable.
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Facts for a key the caps keep from being analysed.
fn over_cap(dialect: Dialect, text: &str) -> CommandFacts {
    if dialect != Dialect::PosixShell {
        // Only POSIX shell text is parsed, so no other dialect costs work:
        // the same facts as `analyze` (an unparsed shell's `UnparsedDialect`
        // gap included), never `Complete` for text nobody read.
        return analyze(dialect, text);
    }
    let completeness = Completeness::Partial(vec![Gap {
        span: None,
        at_text: std::sync::Arc::from(text),
        kind: GapKind::Budget,
    }]);
    CommandFacts {
        dialect,
        executions: Vec::new(),
        derived: DerivedFacts::default(),
        completeness,
        only_cd_targets: None,
        dynamic_program_bases: Vec::new(),
        stdin_scripts: Vec::new(),
        interpreter_sources: Vec::new(),
        work_units: 0,
    }
}
