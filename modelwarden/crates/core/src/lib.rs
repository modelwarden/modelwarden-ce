//! mw-core: shared types, config, heuristics, audit, circuit breaker,
//! and rate-limit primitives for ModelWarden.

pub mod allocations;
pub mod approvals;
pub mod arbitration;
pub mod audit;
pub mod audit_chain;
pub mod audit_day_file;
pub mod audit_health;
pub mod audit_index;
mod audit_keys;
pub mod audit_volume;
pub mod behavioral;
pub mod catalog_http;
pub mod circuit_breaker;
pub mod claude_subscription;
pub mod client_credentials;
pub mod client_identity;
pub mod client_status;
pub mod command_ast;
pub mod command_facts;
pub mod command_normalizer;
pub mod config;
pub mod config_paths;
pub mod credential_paths;
pub mod credentials;
pub mod dashboard_auth_store;
pub mod discovery_pin;
pub mod dlp;
pub mod egress;
pub mod egress_policy;
pub mod file_effects;
pub mod file_leases;
pub mod health_history;
pub mod heuristic;
pub mod judge_constitution;
pub mod judge_cooldown;
pub mod judge_core;
pub mod judge_delegation;
pub mod judge_driver;
pub mod judge_learning;
pub mod judge_mask;
pub mod judge_observation;
pub mod judge_paths;
pub mod judge_platform;
pub mod judge_response_redaction;
pub mod judge_stores;
pub mod kill_switch;
pub mod log_drain_credentials;
pub mod log_drains;
pub mod logging_runtime;
pub mod mcp_credentials;
pub mod model_facts;
pub mod models_dev;
pub mod mount_casefold;
pub mod network_path;
pub mod notification_credentials;
pub mod notifications;
pub mod observability;
pub mod outbound_ssrf;
#[cfg(test)]
mod parser_differential;
pub mod policy_rules;
pub(crate) mod private_key_block;
pub mod protected_files;
pub mod provider_credentials;
pub mod python_hazards;
pub mod rate_limit;
pub mod redaction;
pub mod release_sentinels;
pub mod repeat_floor;
pub mod request_fields;
pub mod review_policy;
pub mod secret_containers;
pub mod secret_corpus;
pub mod security_posture;
pub mod self_protection;
pub mod sensitive_file;
pub mod session_ledger;
pub mod session_modes;
pub mod session_tracker;
pub mod thinking;
pub mod thinking_learned;
pub mod tls;
pub mod tool_access;
pub mod tool_chains;
pub mod types;
pub mod v4a;
pub mod wrapper_credentials;
pub mod wrapper_tools;

#[cfg(test)]
pub mod test_bypass;

pub use audit::ComponentLogger;
pub use session_tracker::{
    DenialLimitStatus, SessionDenialTracker, SessionOutcome, StoppedSession,
};
