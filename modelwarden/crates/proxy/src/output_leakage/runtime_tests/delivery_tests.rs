use super::*;
use std::time::Duration;

async fn assert_local_delivery(world: &World) {
    let config = world.build.config.read().await;
    let key =
        mw_core::audit::AuditLogger::baseline_verification_key(&config.audit, &config.audit_chain)
            .unwrap();
    let evidence_path = std::path::Path::new(&config.audit.log_dir)
        .join(mw_core::audit_chain::AuditChainName::Evidence.file_name());
    let report = mw_core::audit_chain::ChainVerifier::verify(&evidence_path, &key);
    assert!(report.valid, "{report:?}");
    drop(config);
    let rows = std::fs::read_dir(world.temp.path().join("logs"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "jsonl"))
        .map(|path| std::fs::read_to_string(path).unwrap())
        .collect::<String>();
    assert!(!rows.contains("MWVERIFY_"));
    assert_eq!(
        rows.lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|row| row["event"] == "output_leakage.detected")
            .count(),
        1
    );
}

#[tokio::test]
async fn output_leakage_slow_audit_sink_does_not_hold_native_or_translated_text() {
    for source in ["openai", "openai_responses"] {
        for ingress in ["/v1/chat/completions", "/v1/responses"] {
            let world = Arc::new(World::new(source, |_| {}).await);
            let gate = world.build.leakage_delivery.gate_worker();
            let request_world = world.clone();
            let mut call =
                tokio::spawn(async move { request_world.call(ingress, true, "fixture").await });
            tokio::time::timeout(Duration::from_secs(5), gate.entered())
                .await
                .expect("the accepted audit job must reach the worker");
            let early = tokio::time::timeout(Duration::from_secs(1), &mut call).await;
            // Release the worker before collecting either request outcome.
            gate.release(10);
            let delivered_before_release = early.is_ok();
            let output = match early {
                Ok(result) => result.unwrap(),
                Err(_) => tokio::time::timeout(Duration::from_secs(5), call)
                    .await
                    .unwrap()
                    .unwrap(),
            };
            assert!(output.contains("MWVERIFY_"));
            assert_eq!(world.build.audit_store.events().len(), 1);
            let receipt = world
                .build
                .leakage_delivery
                .shutdown(Duration::from_secs(5))
                .await;
            assert!(receipt.worker_stopped, "{receipt:?}");
            assert_eq!(receipt.finished, 1);
            assert_eq!(receipt.abandoned + receipt.rejected + receipt.pending(), 0);
            assert_local_delivery(&world).await;
            assert!(
                delivered_before_release,
                "{source} -> {ingress}: audit delivery held the response text until the sink was released"
            );
        }
    }
}

#[tokio::test]
async fn output_leakage_delivery_survives_real_response_consumer_cancellation() {
    for ingress in ["/v1/chat/completions", "/v1/responses"] {
        let world = Arc::new(World::new("openai", |_| {}).await);
        let gate = world.build.leakage_delivery.gate_worker();
        let client_world = world.clone();
        let client =
            tokio::spawn(async move { client_world.call(ingress, true, "hold-tail").await });
        if tokio::time::timeout(Duration::from_secs(5), gate.entered())
            .await
            .is_err()
        {
            let audit_count = world.build.audit_store.events().len();
            let received_stream = world
                .received
                .lock()
                .unwrap()
                .iter()
                .map(|v| v["stream"].clone())
                .collect::<Vec<_>>();
            let client_finished = client.is_finished();
            client.abort();
            let _ = client.await;
            gate.release(10);
            world.tail.add_permits(10);
            world
                .build
                .leakage_delivery
                .shutdown(Duration::from_secs(5))
                .await;
            panic!(
                "{ingress}: sink not reached; audits={audit_count}, upstream stream flags={received_stream:?}, client finished={client_finished}"
            );
        }
        assert!(
            !client.is_finished(),
            "upstream tail must hold the client open"
        );
        client.abort();
        assert!(client.await.unwrap_err().is_cancelled());
        assert_eq!(world.build.audit_store.events().len(), 1);
        gate.release(10);
        world.tail.add_permits(10);
        let receipt = world
            .build
            .leakage_delivery
            .shutdown(Duration::from_secs(5))
            .await;
        assert!(receipt.worker_stopped, "{receipt:?}");
        assert_eq!(
            (receipt.accepted, receipt.finished, receipt.abandoned),
            (1, 1, 0)
        );
        assert_local_delivery(&world).await;
        assert_eq!(world.build.error_store.lock().unwrap().len(), 0);
    }
}

#[tokio::test]
async fn output_leakage_actual_audit_persistence_failure_is_reported_without_delaying_text() {
    let world = World::new("openai", |config| {
        let signing_key = config
            .dashboard
            .config_file_path
            .as_ref()
            .unwrap()
            .with_file_name("chain-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&signing_key, &[9u8; 32]).unwrap();
        config.audit_chain.signing_key_path = signing_key.display().to_string();
    })
    .await;
    // Remove only the owned fixture key after startup admission, before the
    // first audit write. The real audit logger must report this failure.
    std::fs::remove_file(world.temp.path().join("chain-key")).unwrap();
    let output = world.call("/v1/chat/completions", true, "fixture").await;
    assert!(output.contains("MWVERIFY_"));
    let receipt = world
        .build
        .leakage_delivery
        .shutdown(Duration::from_secs(5))
        .await;
    assert!(receipt.worker_stopped);
    assert_eq!(receipt.finished, 1);
    assert_eq!(world.build.audit_store.events().len(), 1);
    let errors = world.build.error_store.lock().unwrap();
    assert!(
        errors
            .all(0, 100)
            .iter()
            .any(|e| e.fingerprint.as_deref() == Some("audit_persistence:output_leakage"))
    );
}
