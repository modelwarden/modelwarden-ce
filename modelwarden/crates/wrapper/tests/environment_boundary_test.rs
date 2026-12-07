use mw_wrapper::{EnvVarsResponse, LoopbackWrapper, WrapperClient, WrapperConfig};
use serde_json::json;
use std::collections::BTreeMap;

#[tokio::test]
async fn loopback_projection_preserves_allowlisted_context_and_omits_unknown_secrets() {
    let secret = "unknown-environment-secret-canary";
    let wrapper =
        LoopbackWrapper::with_config(WrapperConfig::default()).with_env_vars(BTreeMap::from([
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("CI".to_string(), "1".to_string()),
            ("AWS_SECRET_ACCESS_KEY".to_string(), secret.to_string()),
            ("PATH_EXTRA".to_string(), secret.to_string()),
            ("UNKNOWN_SECRET_NAME".to_string(), secret.to_string()),
        ]));

    let response = wrapper.get_env_vars().await.unwrap();

    assert_eq!(
        response.as_pairs(),
        &[
            ("CI".to_string(), "1".to_string()),
            ("PATH".to_string(), "/usr/bin".to_string()),
        ]
    );
    let serialized = serde_json::to_string(&response).unwrap();
    assert!(serialized.contains("/usr/bin"));
    assert!(serialized.contains("\"CI\""));
    assert!(!serialized.contains(secret));
    assert!(!format!("{response:?}").contains(secret));
}

#[test]
fn environment_response_serde_projects_decode_and_encode() {
    let secret = "serde-environment-secret-canary";
    let input = json!({
        "vars": [
            ["PATH", "/usr/bin"],
            ["CI", concat!("OPENAI_API_KEY=sk", "-proj-abcdefghijklmnop")],
            ["AWS_SECRET_ACCESS_KEY", secret],
            ["PATH_EXTRA", secret]
        ]
    });

    let decoded: EnvVarsResponse = serde_json::from_value(input).unwrap();
    assert_eq!(
        decoded.as_pairs(),
        &[
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("CI".to_string(), "OPENAI_API_KEY=<redacted>".to_string()),
        ]
    );

    let encoded = serde_json::to_value(EnvVarsResponse::projected([
        ("PATH".to_string(), "/usr/bin".to_string()),
        ("UNKNOWN_SECRET_NAME".to_string(), secret.to_string()),
    ]))
    .unwrap();
    assert_eq!(encoded, json!({"vars":[["PATH","/usr/bin"]]}));
    assert!(!encoded.to_string().contains(secret));

    let round_trip: EnvVarsResponse = serde_json::from_value(encoded).unwrap();
    assert_eq!(
        round_trip.as_pairs(),
        &[("PATH".to_string(), "/usr/bin".to_string())]
    );
}

#[test]
fn projected_constructor_cannot_cross_unknown_names_at_trait_boundary() {
    let response = EnvVarsResponse::projected([
        (
            "UNKNOWN_SECRET_NAME".to_string(),
            "secret-canary".to_string(),
        ),
        ("PATH".to_string(), "/usr/bin".to_string()),
    ]);

    assert_eq!(
        response.as_pairs(),
        &[("PATH".to_string(), "/usr/bin".to_string())]
    );
    assert!(
        !serde_json::to_string(&response)
            .unwrap()
            .contains("secret-canary")
    );
}
