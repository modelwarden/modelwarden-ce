//! Evaluate a catalog page under one pin-store lock. No tool leaves the
//! gateway before the atomic save succeeds, and the lock is dropped before
//! waiting for audit delivery. Preserve input order for duplicates and drift.
use super::{
    McpPinLockfile, McpPinMode, McpPinStore, PinObserveOutcome, ToolSchemaFingerprint,
    canonical_tool_digest, exact_tool_key,
};
use serde_json::Value;
use std::{collections::HashSet, path::Path};

pub(super) struct Observation {
    pub name: String,
    pub digest: String,
    pub fingerprint: ToolSchemaFingerprint,
    pub poisoned: bool,
    pub result: Result<PinObserveOutcome, String>,
}

pub(super) fn observe(
    path: Option<&Path>,
    in_memory: &mut McpPinLockfile,
    server: &str,
    tools: &[Value],
    poisoned_keys: &HashSet<(String, String)>,
    mode: McpPinMode,
    max_pinned: usize,
) -> Vec<Option<Observation>> {
    let mut page: Vec<Option<Observation>> = tools
        .iter()
        .map(|tool| {
            let name = tool.get("name")?.as_str().filter(|s| !s.is_empty())?;
            let poisoned = poisoned_keys.contains(&exact_tool_key(server, name));
            Some(Observation {
                name: name.to_owned(),
                digest: canonical_tool_digest(tool),
                fingerprint: ToolSchemaFingerprint::from_mcp_tool(tool),
                poisoned,
                result: Err(String::new()),
            })
        })
        .collect();
    if page.iter().all(Option::is_none) {
        return page;
    }

    let mut scan = |store: &mut McpPinLockfile| {
        let mut changed = false;
        for (entry, tool) in page.iter_mut().zip(tools) {
            let Some(entry) = entry else { continue };
            entry.result = if entry.poisoned {
                // Check existing pins even in audit-only mode. Never create
                // or update pins from quarantined definitions.
                Ok(store.check_observed(
                    server,
                    &entry.name,
                    &entry.digest,
                    &entry.fingerprint,
                    mode,
                ))
            } else {
                store
                    .observe_tool(server, &entry.name, tool, mode, max_pinned)
                    .map(|(outcome, dirty)| {
                        changed |= dirty;
                        outcome
                    })
                    .map_err(|e| e.to_string())
            };
        }
        changed
    };
    if let Some(path) = path {
        let saved = McpPinStore::update_locked(path, |pins| Ok(((), scan(pins))));
        if let Err(error) = saved {
            // A failed load, validation or commit invalidates the entire
            // page. No provisional success is visible to the client.
            for entry in page.iter_mut().flatten() {
                entry.result = Err(error.to_string());
            }
        }
    } else {
        scan(in_memory);
    }
    page
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn seeded_pages_preserve_sequential_pinning_and_quarantine() {
        let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
        const SEED: usize = 0x61d01;
        for (index, mode) in [McpPinMode::Tofu, McpPinMode::StrictLockfile]
            .into_iter()
            .enumerate()
        {
            let path = root.path().join(format!("page-{index}.json"));
            let mut reference = McpPinLockfile::empty();
            let bad: HashSet<_> = ["hidden", "HIDDEN"]
                .map(|name| exact_tool_key("demo", name))
                .into_iter()
                .collect();
            for round in 0..3 {
                let mut tools:Vec<Value>=(0..35).map(|i|{
                    let id=(i*17+SEED)%23;
                    json!({"name":format!("item_{id}"),"description":format!("revision-{}",(i+round)%3),"inputSchema":{"type":"object"}})
                }).collect();
                tools.insert(round, json!({"name":"hidden","inputSchema":{}}));
                tools.insert(11, json!({"name":"HIDDEN","inputSchema":{}}));
                tools.insert(15, json!({"name":""}));
                let actual = observe(
                    Some(&path),
                    &mut McpPinLockfile::empty(),
                    "demo",
                    &tools,
                    &bad,
                    mode,
                    19,
                );
                assert_eq!(actual.len(), tools.len());
                for (i, (tool, row)) in tools.iter().zip(actual).enumerate() {
                    let name = tool["name"].as_str().unwrap();
                    if name.is_empty() {
                        assert!(row.is_none());
                        continue;
                    }
                    let row = row.unwrap();
                    assert_eq!(row.name, name);
                    let expected = if name.eq_ignore_ascii_case("hidden") {
                        assert!(row.poisoned);
                        Ok(reference.check_observed(
                            "demo",
                            name,
                            &canonical_tool_digest(tool),
                            &ToolSchemaFingerprint::from_mcp_tool(tool),
                            mode,
                        ))
                    } else {
                        reference
                            .observe_tool("demo", name, tool, mode, 19)
                            .map(|(outcome, _)| outcome)
                            .map_err(|e| e.to_string())
                    };
                    assert_eq!(row.result, expected, "seed {SEED:x} round {round} item {i}");
                }
                let loaded = McpPinStore::load(&path).unwrap();
                assert_eq!(
                    loaded.servers["demo"].len(),
                    reference.servers["demo"].len()
                );
                for (name, expected) in &reference.servers["demo"] {
                    assert!(!name.eq_ignore_ascii_case("hidden"));
                    let saved = &loaded.servers["demo"][name];
                    assert_eq!(saved.pinned_digest, expected.pinned_digest);
                    assert_eq!(
                        saved.pending_drift.is_some(),
                        expected.pending_drift.is_some()
                    );
                }
            }
        }
    }

    #[test]
    fn failed_page_load_does_not_report_a_provisional_success() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("pins.json");
        std::fs::write(&path, b"{").unwrap();
        let tools = [json!({"name":"one"}), json!({"name":"two"})];
        let entries = observe(
            Some(&path),
            &mut McpPinLockfile::empty(),
            "demo",
            &tools,
            &HashSet::new(),
            McpPinMode::Tofu,
            128,
        );
        assert!(
            entries
                .iter()
                .all(|e| e.as_ref().is_some_and(|v| v.result.is_err()))
        );
        assert_eq!(std::fs::read(path).unwrap(), b"{");
    }
}
