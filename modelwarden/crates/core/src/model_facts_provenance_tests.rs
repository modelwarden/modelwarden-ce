// Included inside model_facts::tests to reuse the private fixture helpers.
fn legacy_fact(level: &str, wire: &str, context: u64) -> ModelFact {
    let mut row = fact(level, wire, context);
    row.source = "provider_api".into();
    row
}
fn fixture_file(rows: &[LoadedFact]) -> FactsFile {
    let mut facts: BTreeMap<String, BindingFacts> = BTreeMap::new();
    for row in rows {
        facts
            .entry(row.identity.fingerprint())
            .or_insert_with(|| BindingFacts {
                provider_ref: row.identity.provider_ref.clone(),
                scheme: row.identity.scheme.clone(),
                endpoint_host: row.identity.endpoint_host.clone(),
                port: row.identity.port,
                path_digest: row.identity.path_digest.clone(),
                models_dev_provider: row.identity.models_dev_provider.clone(),
                models: BTreeMap::new(),
            })
            .models
            .insert(row.model.clone(), row.fact.clone());
    }
    FactsFile {
        schema_version: SCHEMA_VERSION,
        facts,
    }
}
fn plant_rows(path: &TempPath, rows: &[LoadedFact]) -> ModelFactsStore {
    plant_private_file(
        &path.file,
        &serde_json::to_string_pretty(&fixture_file(rows)).unwrap(),
    );
    let store = store_at(path);
    store.load_from_path(&path.file);
    store
}
fn raw_state(store: &ModelFactsStore) -> String {
    let inner = store.inner.lock().unwrap();
    serde_json::to_string_pretty(&FactsEnvelope {
        schema_version: SCHEMA_VERSION,
        facts: &inner.facts,
    })
    .unwrap()
}

#[test]
fn legacy_is_retained_but_never_served_by_any_public_projection() {
    let path = temp_path("quarantine-all-reads");
    let key = identity("ordinary-and-legacy", "one.example");
    let ordinary = fact("low", "low", 100_000);
    let mut legacy = legacy_fact("max", "max", 900_000);
    legacy.observed_at = "9999-01-01T00:00:00Z".into();
    assert!(ordinary.is_eligible());
    assert_eq!(ordinary.limit().unwrap().context, 100_000);
    assert!(!legacy.is_eligible());
    assert!(legacy.limit().is_none());
    let store = plant_rows(
        &path,
        &[
            loaded(&key, "ordinary", ordinary),
            loaded(&key, "legacy", legacy),
        ],
    );
    assert!(raw_state(&store).contains("\"legacy\""));
    for age in [0, 30] {
        assert!(store.fact_for(&key, "legacy", age, i64::MAX).is_none());
        assert!(store.limit_for(&key, "legacy", age, i64::MAX).is_none());
        assert!(store.profile_for(&key, "legacy", age, i64::MAX).is_none());
    }
    assert!(store.fact_for(&key, "ordinary", 0, i64::MAX).is_some());
    assert!(
        store
            .profile_for(&key, "ordinary", 0, i64::MAX)
            .unwrap()
            .supports(ThinkingLevel::Low)
    );
    assert_eq!(
        store
            .limit_for(&key, "ordinary", 0, i64::MAX)
            .unwrap()
            .context,
        100_000
    );
    let fresh = store.fresh_facts(0, i64::MAX);
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh[0].model, "ordinary");
    let rows = store.snapshot(30, i64::MAX);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].model, "ordinary");
    assert_eq!(rows[0].source, "provider_api");
    assert!(!rows[0].fresh);
    assert_eq!(store.len(), 1);
    assert!(!store.is_empty());
    assert_eq!(store.clear(), 1);
    assert!(store.is_empty());
    assert!(!path.file.exists());
    assert_eq!(store.inner.lock().unwrap().facts.len(), 0);
    let path = temp_path("quarantine-only-clear");
    let store = plant_rows(
        &path,
        &[loaded(&key, "legacy", legacy_fact("low", "low", 1))],
    );
    assert_eq!(store.inner.lock().unwrap().facts.len(), 1);
    assert_eq!(store.len(), 0);
    assert!(store.is_empty());
    assert!(store.fresh_facts(0, 0).is_empty());
    assert!(store.snapshot(0, 0).is_empty());
    assert_eq!(store.clear(), 0);
    assert!(!path.file.exists());
    assert!(store.inner.lock().unwrap().facts.is_empty());
}

#[test]
fn rejected_incoming_sources_never_rewrite_and_no_pressure_preserves_legacy() {
    let path = temp_path("reject-incoming-source");
    let key = identity("mixed", "one.example");
    let store = plant_rows(
        &path,
        &[loaded(
            &key,
            "retained-legacy",
            legacy_fact("low", "low", 1),
        )],
    );
    let before_memory = raw_state(&store);
    let before_disk = read_state(&path);
    let mut unsupported = fact("low", "low", 2);
    unsupported.source = "unknown-origin".into();
    assert_eq!(
        store.record_many_with_writer(
            &[
                loaded(&key, "new-legacy", legacy_fact("low", "low", 3)),
                loaded(&key, "unknown", unsupported),
            ],
            |_, _| panic!("rejected-only input must not call writer")
        ),
        0
    );
    assert_eq!(raw_state(&store), before_memory);
    assert_eq!(read_state(&path), before_disk);
    assert_eq!(
        store.record_many(&[
            loaded(&key, "ordinary", fact("low", "low", 4)),
            loaded(&key, "new-legacy", legacy_fact("low", "low", 5)),
        ]),
        1
    );
    let raw = store.inner.lock().unwrap();
    let models = &raw.facts[&key.fingerprint()].models;
    assert!(models.contains_key("retained-legacy"));
    assert!(models.contains_key("ordinary"));
    assert!(!models.contains_key("new-legacy"));
    drop(raw);
    assert_eq!(store.len(), 1);
    assert_eq!(raw_state(&store), read_state(&path));
}

#[test]
fn malformed_or_unknown_legacy_rejects_the_whole_file() {
    let key = identity("whole-file", "one.example");
    let control_path = temp_path("legacy-load-control");
    let control = plant_rows(
        &control_path,
        &[
            loaded(&key, "ordinary", fact("low", "low", 1)),
            loaded(&key, "legacy", legacy_fact("low", "low", 2)),
        ],
    );
    assert_eq!(control.len(), 1);
    assert_eq!(
        control.inner.lock().unwrap().facts[&key.fingerprint()]
            .models
            .len(),
        2
    );
    let mut bad_context = legacy_fact("low", "low", 2);
    bad_context.context = Some(0);
    let mut bad_level = legacy_fact("low", "low", 2);
    bad_level.levels[0].level = "not-a-level".into();
    let mut bad_caps = legacy_fact("low", "low", 2);
    bad_caps.capabilities = Some(serde_json::json!({"toolcall":"yes"}));
    let mut bad_source = legacy_fact("low", "low", 2);
    bad_source.source = "unrecognized".into();
    for invalid in [bad_context, bad_level, bad_caps, bad_source] {
        let path = temp_path("legacy-load-invalid");
        let store = plant_rows(
            &path,
            &[
                loaded(&key, "ordinary", fact("low", "low", 1)),
                loaded(&key, "legacy", invalid),
            ],
        );
        assert!(store.inner.lock().unwrap().facts.is_empty());
        assert!(store.is_empty());
    }
    let mut document = serde_json::to_value(fixture_file(&[
        loaded(&key, "ordinary", fact("low", "low", 1)),
        loaded(&key, "legacy", legacy_fact("low", "low", 2)),
    ]))
    .unwrap();
    document["facts"][key.fingerprint()]["models"]["legacy"]["unexpected"] =
        serde_json::json!(true);
    assert!(parse_file(&serde_json::to_string(&document).unwrap()).is_err());
}

#[test]
fn collapsed_seam_commits_only_when_namespace_replacement_happened() {
    let path = temp_path("transaction-io");
    let key = identity("transaction", "one.example");
    let store = store_at(&path);
    assert_eq!(
        store.record_many(&[loaded(&key, "m", fact("low", "low", 10))]),
        1
    );
    assert_eq!(raw_state(&store), read_state(&path));
    let prior = raw_state(&store);
    let blocked = ModelFactsStore {
        inner: Mutex::new(Inner {
            facts: store.inner.lock().unwrap().facts.clone(),
            path: Some(path.dir.clone()),
        }),
    };
    assert_eq!(
        blocked.record_many(&[loaded(&key, "m", fact("low", "low", 20))]),
        0
    );
    assert_eq!(raw_state(&blocked), prior);
    assert_eq!(read_state(&path), prior);
    // Collapsed mapping seam, not native post-replacement fault injection.
    // Its bool input cannot carry a token/security fingerprint.
    for was_replaced in [false, true] {
        let before_memory = raw_state(&store);
        let before_disk = read_state(&path);
        let accepted = store.record_many_with_writer(
            &[loaded(&key, "m", fact("low", "low", 30))],
            |destination, bytes| {
                if was_replaced {
                    write_protected_file_sync(destination, bytes).unwrap();
                }
                replacement_error_outcome(was_replaced)
            },
        );
        assert_eq!(accepted, usize::from(was_replaced));
        if was_replaced {
            assert_eq!(store.fact_for(&key, "m", 0, 0).unwrap().context, Some(30));
            assert_ne!(raw_state(&store), before_memory);
        } else {
            assert_eq!(raw_state(&store), before_memory);
            assert_eq!(read_state(&path), before_disk);
        }
        assert_eq!(raw_state(&store), read_state(&path));
    }
    assert_ne!(raw_state(&store), prior);
    let reloaded = store_at(&path);
    reloaded.load_from_path(&path.file);
    assert_eq!(reloaded.limit_for(&key, "m", 0, 0).unwrap().context, 30);
}

#[test]
fn per_binding_pressure_prunes_only_needed_legacy_and_rejects_ordinary_overflow() {
    let path = temp_path("model-capacity");
    let key = identity("models", "one.example");
    let mut rows = (0..63)
        .map(|n| loaded(&key, &format!("m{n:02}"), fact("low", "low", 1)))
        .collect::<Vec<_>>();
    let mut legacy = legacy_fact("max", "max", 2);
    legacy.observed_at = "9999-01-01T00:00:00Z".into();
    rows.push(loaded(&key, "legacy", legacy));
    let store = plant_rows(&path, &rows);
    let before = raw_state(&store);
    assert_eq!(
        store.record_many_with_writer(
            &[
                loaded(&key, "new-a", fact("low", "low", 3)),
                loaded(&key, "new-b", fact("low", "low", 4)),
            ],
            |_, _| panic!("ordinary model overflow must reject before IO")
        ),
        0
    );
    assert_eq!(raw_state(&store), before);
    assert_eq!(read_state(&path), before);
    assert_eq!(
        store.record_many(&[loaded(&key, "new-a", fact("low", "low", 3))]),
        1
    );
    let inner = store.inner.lock().unwrap();
    let models = &inner.facts[&key.fingerprint()].models;
    assert_eq!(models.len(), MAX_MODELS_PER_BINDING);
    assert!(!models.contains_key("legacy"));
    assert!(models.contains_key("new-a"));
    assert!(models.values().all(ModelFact::is_eligible));
    drop(inner);
    assert_eq!(store.len(), 64);
    assert_eq!(raw_state(&store), read_state(&path));
}

#[test]
fn binding_pressure_removes_minimal_future_legacy_before_ordinary_age_eviction() {
    let path = temp_path("binding-quarantine-prefix");
    let mut rows = (0..510)
        .map(|n| {
            let key = identity(&format!("ordinary-{n}"), "one.example");
            loaded(&key, "m", fact("low", "low", 1))
        })
        .collect::<Vec<_>>();
    let old = identity("legacy-old", "one.example");
    let newer = identity("legacy-newer", "one.example");
    for (key, date) in [
        (&old, "9000-01-01T00:00:00Z"),
        (&newer, "9999-01-01T00:00:00Z"),
    ] {
        let mut row = legacy_fact("max", "max", 2);
        row.observed_at = date.into();
        rows.push(loaded(key, "m", row));
    }
    let store = plant_rows(&path, &rows);
    let added = identity("ordinary-new", "one.example");
    assert_eq!(
        store.record_many(&[loaded(&added, "m", fact("low", "low", 3))]),
        1
    );
    let inner = store.inner.lock().unwrap();
    assert_eq!(inner.facts.len(), MAX_BINDINGS);
    assert!(!inner.facts.contains_key(&old.fingerprint()));
    assert!(inner.facts.contains_key(&newer.fingerprint()));
    assert_eq!(
        inner
            .facts
            .values()
            .flat_map(|b| b.models.values())
            .filter(|f| !f.is_eligible())
            .count(),
        1
    );
    drop(inner);
    assert_eq!(store.len(), 511);
    for row in rows.iter().take(510) {
        assert!(store.fact_for(&row.identity, "m", 0, 0).is_some());
    }
    assert_eq!(raw_state(&store), read_state(&path));
}

#[test]
fn incoming_more_than_512_bindings_keeps_existing_age_eviction_policy() {
    let path = temp_path("large-valid-batch");
    let store = store_at(&path);
    let mut rows = (0..513)
        .map(|n| {
            let key = identity(&format!("batch-{n}"), "one.example");
            loaded(&key, "m", fact("low", "low", 1))
        })
        .collect::<Vec<_>>();
    rows[0].fact.observed_at = "2000-01-01T00:00:00Z".into();
    assert_eq!(store.record_many(&rows), 513);
    assert_eq!(store.len(), 512);
    assert!(store.fact_for(&rows[0].identity, "m", 0, 0).is_none());
    assert!(
        rows.iter()
            .skip(1)
            .all(|r| store.fact_for(&r.identity, "m", 0, 0).is_some())
    );
    assert!(read_state(&path).len() <= MAX_FILE_BYTES);
    let reloaded = store_at(&path);
    reloaded.load_from_path(&path.file);
    assert_eq!(reloaded.len(), 512);
}

#[test]
fn eligible_future_time_and_zero_age_keep_existing_semantics() {
    let store = ModelFactsStore::default();
    let key = identity("future-ordinary", "one.example");
    let mut row = fact("low", "low", 1);
    row.observed_at = "9999-01-01T00:00:00Z".into();
    let at = observed_at_epoch(&row.observed_at).unwrap();
    assert_eq!(store.record_many(&[loaded(&key, "m", row)]), 1);
    assert!(store.fact_for(&key, "m", 1, 0).is_some());
    assert!(store.fact_for(&key, "m", 0, i64::MAX).is_some());
    assert!(store.fact_for(&key, "m", 30, at + 30 * 86_400).is_some());
    assert!(
        store
            .fact_for(&key, "m", 30, at + 30 * 86_400 + 1)
            .is_none()
    );
}

#[test]
fn prospective_encoding_matches_existing_owned_pretty_file_exactly() {
    let first = identity("first", "one.example");
    let second =
        BindingIdentity::for_endpoint("second", "http://two.example:8443/v2", Some("fixture"))
            .unwrap();
    let mut sparse = fact("low", "low", 1);
    sparse.levels.clear();
    sparse.output = None;
    sparse.capabilities = None;
    for file in [
        FactsFile {
            schema_version: SCHEMA_VERSION,
            facts: BTreeMap::new(),
        },
        fixture_file(&[
            loaded(&first, "z", sparse),
            loaded(&second, "a", legacy_fact("low", "low", 2)),
        ]),
    ] {
        let view: ProspectiveFacts<'_> = file
            .facts
            .iter()
            .map(|(key, binding)| {
                (
                    key.clone(),
                    ProspectiveBinding {
                        identity: FactIdentityRef::from_binding(binding),
                        models: binding
                            .models
                            .iter()
                            .map(|(model, fact)| (model.as_str(), fact))
                            .collect(),
                    },
                )
            })
            .collect();
        assert_eq!(
            serde_json::to_vec_pretty(&FactsEnvelope {
                schema_version: SCHEMA_VERSION,
                facts: &view
            })
            .unwrap(),
            serde_json::to_vec_pretty(&file).unwrap()
        );
    }
}

fn byte_sized_fixture(target: usize, source: &str) -> Vec<LoadedFact> {
    let initial_pad = 60_000;
    let empty_caps_size = serde_json::to_vec(&serde_json::json!({"opaque":""}))
        .unwrap()
        .len();
    let max_pad = MAX_CAPABILITIES_BYTES - empty_caps_size;
    let mut rows = (0..65)
        .map(|n| {
            let key = identity(&format!("bytes-{n}"), "one.example");
            let mut row = fact("low", "low", 1);
            row.source = source.into();
            row.capabilities = Some(serde_json::json!({"opaque":"x".repeat(initial_pad)}));
            loaded(&key, "m", row)
        })
        .collect::<Vec<_>>();
    let base = serde_json::to_vec_pretty(&fixture_file(&rows))
        .unwrap()
        .len();
    let mut remaining = target.checked_sub(base).expect("fixture base below target");
    for row in &mut rows {
        let added = remaining.min(max_pad - initial_pad);
        if added > 0 {
            row.fact.capabilities =
                Some(serde_json::json!({"opaque":"x".repeat(initial_pad + added)}));
            remaining -= added;
        }
    }
    assert_eq!(remaining, 0);
    assert_eq!(
        serde_json::to_vec_pretty(&fixture_file(&rows))
            .unwrap()
            .len(),
        target
    );
    assert!(
        rows.iter()
            .all(|r| validate_fact(&r.model, &r.fact).is_ok())
    );
    rows
}

#[test]
fn exact_pretty_file_byte_boundary_is_transactional() {
    let path = temp_path("exact-byte-cap");
    let store = store_at(&path);
    let exact = byte_sized_fixture(MAX_FILE_BYTES, ORDINARY_PROVIDER_API_SOURCE);
    assert_eq!(store.record_many(&exact), exact.len());
    assert_eq!(
        std::fs::metadata(&path.file).unwrap().len(),
        MAX_FILE_BYTES as u64
    );
    let before_memory = raw_state(&store);
    let before_disk = read_state(&path);
    let overflow = byte_sized_fixture(MAX_FILE_BYTES + 1, ORDINARY_PROVIDER_API_SOURCE);
    assert_eq!(
        store.record_many_with_writer(&overflow, |_, _| panic!(
            "final byte overflow must reject before IO"
        )),
        0
    );
    assert_eq!(raw_state(&store), before_memory);
    assert_eq!(read_state(&path), before_disk);
    let reloaded = store_at(&path);
    reloaded.load_from_path(&path.file);
    assert_eq!(reloaded.len(), exact.len());
    assert_eq!(raw_state(&reloaded), before_memory);
}

#[test]
fn byte_pressure_discards_only_the_minimal_oldest_quarantine_prefix() {
    let path = temp_path("minimal-byte-prefix");
    let mut legacy = byte_sized_fixture(MAX_FILE_BYTES - 100, "provider_api");
    for (n, row) in legacy.iter_mut().enumerate() {
        row.fact.observed_at = if n == 0 {
            "9000-01-01T00:00:00Z"
        } else {
            "9999-01-01T00:00:00Z"
        }
        .into();
    }
    let key = identity("incoming-ordinary", "one.example");
    let incoming = loaded(&key, "m", fact("low", "low", 2));
    let mut unpruned = legacy.clone();
    unpruned.push(incoming.clone());
    assert!(
        serde_json::to_vec_pretty(&fixture_file(&unpruned))
            .unwrap()
            .len()
            > MAX_FILE_BYTES
    );
    let store = plant_rows(&path, &legacy);
    assert_eq!(store.record_many(&[incoming]), 1);
    let inner = store.inner.lock().unwrap();
    assert!(!inner.facts.contains_key(&legacy[0].identity.fingerprint()));
    for row in legacy.iter().skip(1) {
        assert!(
            inner.facts[&row.identity.fingerprint()]
                .models
                .contains_key("m")
        );
    }
    assert_eq!(inner.facts.len(), 65);
    drop(inner);
    assert_eq!(store.len(), 1);
    assert_eq!(store.limit_for(&key, "m", 0, 0).unwrap().context, 2);
    assert!(read_state(&path).len() <= MAX_FILE_BYTES);
    assert_eq!(raw_state(&store), read_state(&path));
}

#[test]
fn per_binding_legacy_prefix_preserves_the_unneeded_newer_row() {
    let path = temp_path("per-binding-prefix");
    let key = identity("one-binding", "one.example");
    let mut rows = (0..62)
        .map(|n| loaded(&key, &format!("m{n}"), fact("low", "low", 1)))
        .collect::<Vec<_>>();
    for (name, date) in [
        ("old", "9000-01-01T00:00:00Z"),
        ("newer", "9999-01-01T00:00:00Z"),
    ] {
        let mut row = legacy_fact("max", "max", 2);
        row.observed_at = date.into();
        rows.push(loaded(&key, name, row));
    }
    let store = plant_rows(&path, &rows);
    assert_eq!(
        store.record_many(&[loaded(&key, "added", fact("low", "low", 3))]),
        1
    );
    let inner = store.inner.lock().unwrap();
    let models = &inner.facts[&key.fingerprint()].models;
    assert_eq!(models.len(), MAX_MODELS_PER_BINDING);
    assert!(!models.contains_key("old"));
    assert!(models.contains_key("newer"));
    assert!(models.contains_key("added"));
    drop(inner);
    assert_eq!(store.len(), 63);
}
