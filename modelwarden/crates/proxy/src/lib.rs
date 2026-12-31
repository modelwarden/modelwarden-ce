//! mw-proxy: Axum HTTP proxy, provider routing, response parsing/blocking,
//! streaming, judge client, and context sinks.

pub mod alert_evaluator;
pub mod allocations_inspect;
pub mod allocations_runtime;
#[cfg(test)]
mod antinomy_014_property_tests;
pub mod approvals;
pub mod approvals_cli;
/// Integration-test support alias for the approvals surface (tests/approvals_test.rs).
pub use approvals::approvals_test_support;
mod audit_runtime;
pub mod auth;
pub mod background;
pub mod background_runtime;
mod behavioral_runtime;
#[cfg(test)]
mod behavioral_tests;
pub mod block;
mod bridge_messages_encoder;
mod bridge_responses_encoder;
mod bridge_streaming;
mod builtin_items;
pub mod client_discovery;
mod code_mode;
pub mod command_check;
pub mod computer_use;
mod config_application;
mod config_file_status;
mod config_pending;
mod config_persistence;
mod config_publication;
mod config_watch_events;
pub mod config_watcher;
mod config_write_lock;
pub mod console_log;
pub mod context_gate;
pub mod context_sinks;
mod credential_runtime;
mod dashboard_catalog;
mod discovery_state;
pub mod dlp_inspect;
pub mod dlp_runtime;
pub mod doctor;
pub mod error_capture;
pub mod extensions;
pub mod failover_log;
pub mod forward;
pub mod free_config;
pub mod ha_ingress;
pub mod handlers;
pub(crate) mod hook_deadline;
mod hook_gateway;
pub(crate) mod image_routing;
pub mod init_wizard;
mod input_budget;
pub mod instance_manifest;
pub mod intercept;
pub mod judge;
pub mod judge_auth;
pub mod judge_client;
pub mod judge_concurrency;
pub mod judge_context;
mod judge_effort;
mod judge_files;
pub mod kill_switch_runtime;
#[cfg(target_os = "macos")]
pub mod macos_installer_restart;
pub mod mcp_diagnostics;
mod orphan_target;
pub(crate) mod prior_tool_calls;
pub mod session_cli;
mod session_files;
pub mod session_goal;
pub mod session_judge_instructions;
pub use config_application::{SelfProtectionBootstrap, init_self_protection_and_protected_files};
pub use credential_runtime::migrate_before_load;
pub use judge_files::protect_active_config_path;
pub mod judge_learning_runtime;
pub mod judge_observer;
mod judge_provider;
mod judge_slot_load;
mod judge_subscription;
pub mod judge_tools;
pub mod key_rotation;
pub mod learned_transports;
pub mod mcp_gateway;
pub mod model_discovery;
pub mod models_dev_refresh;
mod native_gemini;
pub mod native_ollama;
pub mod notifications;
pub(crate) mod operator_api;
mod operator_auth;
pub use operator_auth::secure_session_cookie;
mod operator_session;
pub mod output_leakage;
mod owner_only;
pub mod package_paths;
pub mod peer_cluster;
pub mod pipeline;
pub mod platform_shutdown;
pub mod prompt_caching;
mod protocol_bridge;
pub mod provider_auth;
mod provider_health_runtime;
pub mod providers;
pub(crate) mod request_analysis;
pub(crate) mod request_shape;
pub mod response;
pub(crate) mod retry;
pub mod route;
pub mod server;
mod step_up;
pub mod storage_migration;
pub mod stream_events;
pub mod stream_sse;
pub mod streaming;
pub mod thinking_profiles;
mod thinking_surface;
mod thinking_wire;
pub mod tls_listener;
mod token_usage;
pub mod tool_catalog_refresh;
pub mod tool_def_inspect;
mod tool_schema_compat;
pub mod tool_verifier;
pub mod tools_cli;
pub mod tui_config;
pub mod virtual_context;
#[cfg(windows)]
pub mod windows_local_control;
pub mod wrapper_client;

/// Integration-test helpers for deterministic wire/precedence sweeps in
/// `tests/model_parameters_invariant_sweep_test.rs`.
#[doc(hidden)]
pub mod model_parameters_test_support {
    pub use crate::protocol_bridge::WireProtocol;
    use mw_core::config::{ModelWardenConfig, ProviderConfig};
    use mw_core::judge_core::{JudgeWireMessage, ProviderTransport};
    use mw_core::types::ProviderEntry;
    use serde_json::Value;

    pub fn prepare_route_wire_body(
        client_protocol: WireProtocol,
        entry: &ProviderEntry,
        body: Value,
        temperature_supported: Option<bool>,
    ) -> Result<Value, String> {
        let prepared = crate::protocol_bridge::prepare_request(client_protocol, entry, body)
            .map_err(|err| err.to_string())?;
        let support = crate::request_analysis::BindingParameterSupport {
            temperature: temperature_supported,
            parallel_tool_calls: None,
            verbosity: None,
        };
        let bytes = serde_json::to_vec(&prepared.body).map_err(|err| err.to_string())?;
        let finalized = crate::forward::provider_request_body_with_support(entry, &support, bytes);
        serde_json::from_slice(&finalized).map_err(|err| err.to_string())
    }

    pub fn prepare_native_gemini_wire_body(
        client_protocol: WireProtocol,
        entry: &ProviderEntry,
        body: Value,
        temperature_supported: Option<bool>,
    ) -> Result<Value, String> {
        let (_chat, native) =
            crate::native_gemini::prepare_native_request(client_protocol, entry, body)
                .map_err(|err| err.to_string())?;
        let support = crate::request_analysis::BindingParameterSupport {
            temperature: temperature_supported,
            parallel_tool_calls: None,
            verbosity: None,
        };
        let bytes = serde_json::to_vec(&native).map_err(|err| err.to_string())?;
        let finalized = crate::forward::provider_request_body_with_support(entry, &support, bytes);
        serde_json::from_slice(&finalized).map_err(|err| err.to_string())
    }

    pub fn prepare_native_ollama_wire_body(
        client_protocol: WireProtocol,
        entry: &ProviderEntry,
        body: Value,
        temperature_supported: Option<bool>,
    ) -> Result<Value, String> {
        let (_chat, native) =
            crate::native_ollama::prepare_native_request(client_protocol, entry, body)
                .map_err(|err| err.to_string())?;
        let support = crate::request_analysis::BindingParameterSupport {
            temperature: temperature_supported,
            parallel_tool_calls: None,
            verbosity: None,
        };
        let bytes = serde_json::to_vec(&native).map_err(|err| err.to_string())?;
        let finalized = crate::forward::provider_request_body_with_support(entry, &support, bytes);
        serde_json::from_slice(&finalized).map_err(|err| err.to_string())
    }

    pub fn prepare_judge_wire_body(
        config: &ModelWardenConfig,
        resolved: &ProviderConfig,
        auth_chatgpt_subscription: bool,
        transport: ProviderTransport,
        max_tokens: u32,
        messages: &[JudgeWireMessage],
    ) -> Value {
        let supplied_body = match transport {
            ProviderTransport::ChatCompletions => mw_core::judge_core::build_chat_body_with_params(
                &resolved.model,
                messages,
                max_tokens,
                false,
                resolved.judge_parameters.as_ref(),
            ),
            ProviderTransport::OpenAiResponses => {
                mw_core::judge_core::build_responses_body_with_params(
                    &resolved.model,
                    messages,
                    max_tokens,
                    false,
                    resolved.judge_parameters.as_ref(),
                )
            }
            ProviderTransport::AnthropicMessages => {
                mw_core::judge_core::build_messages_body_with_params(
                    &resolved.model,
                    messages,
                    max_tokens,
                    false,
                    resolved.judge_parameters.as_ref(),
                )
            }
            ProviderTransport::GeminiGenerateContent => {
                mw_core::judge_core::build_gemini_body_with_params(
                    &resolved.model,
                    messages,
                    max_tokens,
                    false,
                    resolved.judge_parameters.as_ref(),
                )
            }
        };
        let supplied_url = mw_core::judge_core::normalize_endpoint(&resolved.endpoint, transport);
        crate::judge_subscription::prepare_request(
            config,
            resolved,
            auth_chatgpt_subscription,
            supplied_url,
            supplied_body,
        )
        .body
    }
}
