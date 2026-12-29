//! Shared runtime enforcement & binary verification for ModelWarden's
//! Tool Supply-Chain & Capability-Pinning system (`mw-proxy`).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use mw_core::config::ModelWardenConfig;
use mw_core::config::tool_supply_chain::ConfiguredToolRule;
use mw_core::tool_supply_chain::{
    LocalBinaryMeasurement, MeasurementTrust, ToolEnforcementOutcome, ToolSupplyState,
    ToolVerificationResult, ToolVerificationStatus, VerifiedToolCatalog, enforcement_for_result,
    evaluate_tool_rule, global_tool_catalog, load_persisted_state, measure_local_binary,
    resolve_local_executable, save_persisted_state, supply_state_path_for_config,
};
use mw_core::types::{Evaluation, ExtensionAnnotation, FinalAction, ToolCall};
use mw_core::wrapper_tools::{
    WRAPPER_TOOLS, extract_wrapped_command, quote_aware_split, wrapper_match_name,
};

use crate::wrapper_client::WrapperClient;

pub const TOOL_SUPPLY_CHAIN_EXTENSION_NAME: &str = "tool_supply_chain";

/// Extract raw command program spellings (preserving `./tkr`, `/tmp/tkr`, etc.)
/// across simple and compound shell segments (`&&`, `||`, `;`, `|`), including
/// both leading transparent wrappers (`tkr`, `rtk`) and inner commands.
pub fn extract_shell_program_spellings(command: &str) -> Vec<String> {
    let tokens = quote_aware_split(command);
    let mut programs = Vec::new();
    let mut at_command_start = true;
    let mut i = 0;

    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if matches!(tok, "&&" | "||" | ";" | "|" | "&" | "\n") {
            at_command_start = true;
            i += 1;
            continue;
        }
        if !at_command_start {
            i += 1;
            continue;
        }
        // Skip leading shell env assignments (`FOO=bar cmd`).
        if mw_core::command_facts::wrappers::is_shell_env_assignment(tok) {
            i += 1;
            continue;
        }
        // Record the executable spelling itself.
        let cleaned = tok.trim_matches(|c| c == '"' || c == '\'');
        if !cleaned.is_empty() && !cleaned.starts_with('-') {
            programs.push(cleaned.to_string());
        }
        let base = mw_core::command_normalizer::normalize_program_head(cleaned);
        if base == "env" {
            i += 1;
            while i < tokens.len()
                && (tokens[i].starts_with('-')
                    || mw_core::command_facts::wrappers::is_shell_env_assignment(&tokens[i]))
            {
                i += 1;
            }
            continue;
        }
        if matches!(base.as_str(), "tkr" | "rtk") {
            // Also inspect the wrapped inner command head while keeping the
            // wrapper spelling itself recorded above.
            i += 1;
            if base == "rtk" && tokens.get(i).map(String::as_str) == Some("proxy") {
                i += 1;
            }
            while i < tokens.len() && tokens[i].starts_with('-') {
                i += 1;
            }
            continue;
        }
        at_command_start = false;
        i += 1;
    }

    let mut seen = HashSet::new();
    programs.retain(|p| seen.insert(p.clone()));
    programs
}

/// Extract candidate program spellings from a `ToolCall` when it invokes a shell wrapper.
pub fn extract_invoked_programs_from_tool_call(tool_call: &ToolCall) -> Vec<String> {
    const FILE_TARGET_WRAPPERS: &[&str] = &["str_replace_editor"];
    let wrapper_name = wrapper_match_name(&tool_call.provider, &tool_call.name);
    let is_shell_wrapper = WRAPPER_TOOLS
        .iter()
        .any(|name| name.eq_ignore_ascii_case(wrapper_name))
        && !FILE_TARGET_WRAPPERS
            .iter()
            .any(|name| name.eq_ignore_ascii_case(wrapper_name));
    if !is_shell_wrapper {
        return Vec::new();
    }
    let Some(cmd) = extract_wrapped_command(wrapper_name, &tool_call.arguments) else {
        return Vec::new();
    };
    extract_shell_program_spellings(&cmd)
}

fn load_state_best_effort(config_path: Option<&Path>) -> ToolSupplyState {
    config_path
        .map(supply_state_path_for_config)
        .and_then(|p| load_persisted_state(&p).ok())
        .unwrap_or_else(ToolSupplyState::empty)
}

fn record_first_private_observation(
    config_path: Option<&Path>,
    rule: &ConfiguredToolRule,
    resolved_path: &str,
    sha256: &str,
) {
    let Some(cfg_path) = config_path else {
        return;
    };
    let ConfiguredToolRule::Private {
        name,
        acknowledged_self_managed: true,
        pinned_sha256: None,
        ..
    } = rule
    else {
        return;
    };
    let state_path = supply_state_path_for_config(cfg_path);
    let _state_guard = mw_core::tool_supply_chain::tool_supply_state_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Ok(mut state) = load_persisted_state(&state_path) else {
        return;
    };
    let entry = state
        .private_observed_hashes
        .entry(name.clone())
        .or_default();
    if !entry.contains_key(resolved_path) {
        entry.insert(resolved_path.to_string(), sha256.to_string());
        let _ = save_persisted_state(&state_path, &state);
    }
}

/// Verify a single configured rule locally (for CLI `mw-proxy tools status|verify`
/// and Dashboard `/admin/api/v1/tools/status`).
pub fn verify_configured_rule_local(
    config: &ModelWardenConfig,
    config_path: Option<&Path>,
    rule: &ConfiguredToolRule,
    catalog: &VerifiedToolCatalog,
    state: &ToolSupplyState,
    cwd: Option<&Path>,
) -> ToolVerificationResult {
    let candidates: Vec<String> = match rule {
        ConfiguredToolRule::Private {
            locked_paths,
            binary_names,
            name,
            ..
        } => {
            let mut list = locked_paths.clone();
            list.extend(binary_names.iter().cloned());
            if list.is_empty() {
                list.push(name.clone());
            }
            list
        }
        ConfiguredToolRule::Public {
            pinned_paths,
            binary_names,
            name,
            ..
        } => {
            let mut list = pinned_paths.clone();
            list.extend(binary_names.iter().cloned());
            if list.is_empty() {
                list.push(name.clone());
            }
            list
        }
    };

    let primary_binary = rule
        .binary_names()
        .first()
        .cloned()
        .unwrap_or_else(|| rule.name().to_string());

    for candidate in &candidates {
        if let Some(canon) = resolve_local_executable(candidate, cwd)
            && let Ok(measured) = measure_local_binary(candidate, &canon, cwd)
        {
            let res = evaluate_tool_rule(
                &config.tool_supply_chain,
                rule,
                &primary_binary,
                catalog,
                state,
                Some(&measured),
                MeasurementTrust::LocalOpenedFd,
            );
            if res.status == ToolVerificationStatus::PrivateSelfManaged
                && let (Some(rp), Some(sha)) = (res.resolved_path.as_deref(), res.sha256.as_deref())
            {
                record_first_private_observation(config_path, rule, rp, sha);
            }
            return res;
        }
    }

    evaluate_tool_rule(
        &config.tool_supply_chain,
        rule,
        &primary_binary,
        catalog,
        state,
        None,
        MeasurementTrust::LocalOpenedFd,
    )
}

/// Verify an arbitrary local binary name or path (used by `mw-proxy tools verify <BIN>`).
pub fn verify_binary_adhoc_local(
    config: &ModelWardenConfig,
    config_path: Option<&Path>,
    binary_or_path: &str,
    cwd: Option<&Path>,
) -> ToolVerificationResult {
    let catalog = global_tool_catalog()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let state = load_state_best_effort(config_path);
    let base = mw_core::command_normalizer::normalize_program_head(binary_or_path);

    if let Some(rule) = config
        .tool_supply_chain
        .tools
        .iter()
        .find(|r| r.matches_binary(&base) || r.matches_binary(binary_or_path))
    {
        if let Some(canon) = resolve_local_executable(binary_or_path, cwd)
            && let Ok(measured) = measure_local_binary(binary_or_path, &canon, cwd)
        {
            return evaluate_tool_rule(
                &config.tool_supply_chain,
                rule,
                &base,
                &catalog,
                &state,
                Some(&measured),
                MeasurementTrust::LocalOpenedFd,
            );
        }
        return verify_configured_rule_local(config, config_path, rule, &catalog, &state, cwd);
    }

    // Ad-hoc diagnostic check for an unconfigured binary against the synced catalog.
    let Some(canon) = resolve_local_executable(binary_or_path, cwd) else {
        return ToolVerificationResult {
            tool_name: base.clone(),
            binary_name: base,
            resolved_path: None,
            sha256: None,
            measurement_trust: MeasurementTrust::LocalOpenedFd,
            match_strength: mw_core::tool_supply_chain::MatchStrength::None,
            status: ToolVerificationStatus::NotFound,
            matched_version: None,
            base_version: None,
            catalog_verdict: None,
            capabilities_mask: 0,
            blocked_capabilities_mask: 0,
            summary: format!("Executable '{binary_or_path}' was not found on PATH."),
            how_to_resolve: "Pass an absolute path or install the tool on PATH.".into(),
        };
    };

    let Ok(measured) = measure_local_binary(binary_or_path, &canon, cwd) else {
        return ToolVerificationResult {
            tool_name: base.clone(),
            binary_name: base,
            resolved_path: Some(canon.to_string_lossy().into_owned()),
            sha256: None,
            measurement_trust: MeasurementTrust::LocalOpenedFd,
            match_strength: mw_core::tool_supply_chain::MatchStrength::None,
            status: ToolVerificationStatus::NotFound,
            matched_version: None,
            base_version: None,
            catalog_verdict: None,
            capabilities_mask: 0,
            blocked_capabilities_mask: 0,
            summary: format!("Could not read or hash '{}'.", canon.display()),
            how_to_resolve: "Check file permissions and ensure the target is a regular file."
                .into(),
        };
    };

    // Match against any catalog entry by exact SHA-256.
    let synthetic_rule = ConfiguredToolRule::Public {
        name: base.clone(),
        binary_names: vec![base.clone()],
        repo: String::new(),
        channel: mw_core::config::tool_supply_chain::ToolChannel::AnyAttested,
        allowed_capabilities_mask: 0,
        allow_build_metadata_match: false,
        local_pinned_sha256: None,
        pinned_paths: vec![],
        on_unattested_update: mw_core::config::tool_supply_chain::UnattestedToolAction::Ask,
        on_capability_violation: mw_core::config::tool_supply_chain::PolicyViolationAction::Deny,
    };
    evaluate_tool_rule(
        &config.tool_supply_chain,
        &synthetic_rule,
        &base,
        &catalog,
        &state,
        Some(&measured),
        MeasurementTrust::LocalOpenedFd,
    )
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DetectedLocalTool {
    pub binary_name: String,
    pub canonical_path: String,
    pub sha256: String,
    pub sha256_prefix: String,
    pub size_bytes: u64,
    pub configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_channel: Option<String>,
}

/// Detect local executables on PATH matching common wrappers (`tkr`, `rtk`),
/// configured MCP server commands, and every active binary attested in the
/// synced catalog (up to 256 unique names) so the UI and CLI offer 1-click onboarding.
pub fn detect_local_tools(
    config: &ModelWardenConfig,
    catalog: &VerifiedToolCatalog,
) -> Vec<DetectedLocalTool> {
    const MAX_CANDIDATES: usize = 256;
    let mut candidates: Vec<String> = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut push_candidate = |raw: &str| {
        if candidates.len() >= MAX_CANDIDATES {
            return;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen_names.insert(key) {
            candidates.push(trimmed.to_string());
        }
    };

    push_candidate("tkr");
    push_candidate("rtk");
    for server in &config.mcp_gateway.servers {
        if let Some(cmd) = server.command.first().map(String::as_str) {
            push_candidate(cmd);
        }
    }
    for entry in catalog.entries.iter() {
        if entry.verdict == "withdrawn" {
            continue;
        }
        for bin in &entry.binary_names {
            push_candidate(bin);
        }
    }

    let mut out = Vec::new();
    let mut seen_paths = HashSet::new();
    for cand in candidates {
        let Some(canon) = resolve_local_executable(&cand, None) else {
            continue;
        };
        let canon_str = canon.to_string_lossy().into_owned();
        if !seen_paths.insert(canon_str.clone()) {
            continue;
        }
        let Ok(measured) = measure_local_binary(&cand, &canon, None) else {
            continue;
        };
        let base = mw_core::command_normalizer::normalize_program_head(&cand);
        let configured = config
            .tool_supply_chain
            .tools
            .iter()
            .any(|r| r.matches_binary(&base) || r.matches_binary(&cand));
        let matched = catalog.find_by_sha256(
            "",
            mw_core::config::tool_supply_chain::ToolChannel::AnyAttested,
            &measured.sha256,
        );
        let fallback = catalog.latest_for_binary(&base);
        out.push(DetectedLocalTool {
            binary_name: base,
            canonical_path: canon_str,
            sha256_prefix: measured.sha256[..12].to_string(),
            sha256: measured.sha256,
            size_bytes: measured.size_bytes,
            configured,
            catalog_slug: matched
                .map(|(e, _)| e.tool_slug.clone())
                .or_else(|| fallback.map(|e| e.tool_slug.clone())),
            catalog_repo: matched
                .map(|(e, _)| e.repo_url.clone())
                .or_else(|| fallback.map(|e| e.repo_url.clone())),
            catalog_version: matched.map(|(e, _)| e.version.clone()),
            catalog_channel: matched.map(|(_, a)| a.channel.clone()),
        });
    }
    out.sort_by(|a, b| a.binary_name.cmp(&b.binary_name));
    out
}

/// Verify an MCP server executable before spawning it inside `run_mcp_gateway`.
pub fn verify_mcp_server_command(
    config: &ModelWardenConfig,
    config_path: Option<&Path>,
    command_bin: &str,
) -> Result<Option<String>, String> {
    if !config.tool_supply_chain.enabled || config.tool_supply_chain.tools.is_empty() {
        return Ok(None);
    }
    let base = mw_core::command_normalizer::normalize_program_head(command_bin);
    let Some(rule) = config
        .tool_supply_chain
        .tools
        .iter()
        .find(|r| r.matches_binary(&base) || r.matches_binary(command_bin))
    else {
        return Ok(None);
    };

    let catalog = global_tool_catalog()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let state = load_state_best_effort(config_path);
    let measured = match resolve_local_executable(command_bin, None) {
        Some(canon) => match measure_local_binary(command_bin, &canon, None) {
            Ok(m) => Some(m),
            Err(err) => {
                return Err(format!(
                    "Tool Supply-Chain blocked MCP executable '{base}' ({}): binary could not be measured safely ({err}). Ensure the executable is readable and within size limits, or update its rule in `mw-proxy tools status`.",
                    canon.display()
                ));
            }
        },
        None => None,
    };
    let res = evaluate_tool_rule(
        &config.tool_supply_chain,
        rule,
        &base,
        &catalog,
        &state,
        measured.as_ref(),
        MeasurementTrust::LocalOpenedFd,
    );
    match enforcement_for_result(rule, &res) {
        ToolEnforcementOutcome::AllowSilent => Ok(None),
        ToolEnforcementOutcome::AllowWithNotice(msg) => Ok(Some(msg)),
        ToolEnforcementOutcome::Ask(msg) | ToolEnforcementOutcome::Deny(msg) => Err(msg),
    }
}

/// Shared SafetyPipeline enforcement hook: verifies every configured tool
/// invoked by `tool_call` (after the inner command itself has been evaluated by
/// heuristics & judge) and can only tighten `evaluation.final_action`.
pub async fn apply_tool_supply_chain_guard(
    evaluation: &mut Evaluation,
    tool_call: &ToolCall,
    config: &ModelWardenConfig,
    config_path: Option<&Path>,
    wrapper: &dyn WrapperClient,
    workspace_cwd: Option<&Path>,
    is_remote_client: bool,
) {
    if !config.tool_supply_chain.enabled || config.tool_supply_chain.tools.is_empty() {
        return;
    }

    let programs = extract_invoked_programs_from_tool_call(tool_call);
    if programs.is_empty() {
        return;
    }

    let catalog = global_tool_catalog()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let state = load_state_best_effort(config_path);

    let is_remote_wrapper = matches!(
        config.wrapper_runtime.mode,
        mw_core::config::WrapperMode::Remote
    );

    for raw_program in programs {
        let base = mw_core::command_normalizer::normalize_program_head(&raw_program);
        let Some(rule) = config
            .tool_supply_chain
            .tools
            .iter()
            .find(|r| r.matches_binary(&base) || r.matches_binary(&raw_program))
        else {
            continue;
        };

        let (measurement, trust) = if is_remote_wrapper {
            // Query authenticated Remote Wrapper (`wss://`) via `file_facts_canonical`
            // when a canonical path is known.
            let target_path = if raw_program.starts_with('/') {
                Some(raw_program.clone())
            } else {
                match rule {
                    ConfiguredToolRule::Public { pinned_paths, .. } => {
                        pinned_paths.first().cloned()
                    }
                    ConfiguredToolRule::Private { locked_paths, .. } => {
                        locked_paths.first().cloned()
                    }
                }
            };
            if let Some(path_str) = target_path {
                match wrapper.file_facts_canonical(&path_str).await {
                    Ok(facts) => {
                        if let Some(sha) = facts.sha256 {
                            let canon = PathBuf::from(&path_str);
                            let shadow = mw_core::tool_supply_chain::detect_path_shadowing(
                                &raw_program,
                                &canon,
                                workspace_cwd,
                            );
                            (
                                Some(LocalBinaryMeasurement {
                                    requested: raw_program.clone(),
                                    canonical_path: canon,
                                    sha256: sha,
                                    size_bytes: facts.size,
                                    is_script: false,
                                    shadowed_reason: shadow,
                                    declared_build_version: None,
                                }),
                                MeasurementTrust::AuthenticatedWrapperFd,
                            )
                        } else {
                            (None, MeasurementTrust::UnmeasuredRemote)
                        }
                    }
                    Err(_) => (None, MeasurementTrust::UnmeasuredRemote),
                }
            } else {
                (None, MeasurementTrust::UnmeasuredRemote)
            }
        } else if is_remote_client {
            (None, MeasurementTrust::UnmeasuredRemote)
        } else {
            let measured = match resolve_local_executable(&raw_program, workspace_cwd) {
                Some(canon) => match measure_local_binary(&raw_program, &canon, workspace_cwd) {
                    Ok(m) => Some(m),
                    Err(err) => {
                        let summary = format!(
                            "Tool Supply-Chain blocked '{base}' ({}): binary could not be measured safely ({err}).",
                            canon.display()
                        );
                        evaluation.final_action = FinalAction::Deny(summary.clone());
                        evaluation.extension_annotations.push(
                            mw_core::types::ExtensionAnnotation {
                                extension: TOOL_SUPPLY_CHAIN_EXTENSION_NAME.to_string(),
                                hook_point: "pre_tool_evaluate".to_string(),
                                verdict: Some("deny".to_string()),
                                code: Some("measurement_failed".to_string()),
                                rule_id: Some(rule.name().to_string()),
                                message: Some(summary),
                                tags: vec!["tool_supply_chain".to_string()],
                            },
                        );
                        if evaluation.extension_tightened_by.is_none() {
                            evaluation.extension_tightened_by =
                                Some(TOOL_SUPPLY_CHAIN_EXTENSION_NAME.to_string());
                        }
                        return;
                    }
                },
                None => None,
            };
            (measured, MeasurementTrust::LocalOpenedFd)
        };

        let res = evaluate_tool_rule(
            &config.tool_supply_chain,
            rule,
            &base,
            &catalog,
            &state,
            measurement.as_ref(),
            trust,
        );

        if res.status == ToolVerificationStatus::PrivateSelfManaged
            && let (Some(rp), Some(sha)) = (res.resolved_path.as_deref(), res.sha256.as_deref())
        {
            record_first_private_observation(config_path, rule, rp, sha);
        }

        match enforcement_for_result(rule, &res) {
            ToolEnforcementOutcome::AllowSilent => {}
            ToolEnforcementOutcome::AllowWithNotice(msg) => {
                evaluation.extension_annotations.push(ExtensionAnnotation {
                    extension: TOOL_SUPPLY_CHAIN_EXTENSION_NAME.to_string(),
                    hook_point: "pre_tool_evaluate".to_string(),
                    verdict: Some("warn".to_string()),
                    code: Some(res.status.as_str().to_string()),
                    rule_id: Some(res.tool_name.clone()),
                    message: Some(msg),
                    tags: vec!["tool_supply_chain".to_string()],
                });
            }
            ToolEnforcementOutcome::Ask(msg) => {
                evaluation.extension_annotations.push(ExtensionAnnotation {
                    extension: TOOL_SUPPLY_CHAIN_EXTENSION_NAME.to_string(),
                    hook_point: "pre_tool_evaluate".to_string(),
                    verdict: Some("ask".to_string()),
                    code: Some(res.status.as_str().to_string()),
                    rule_id: Some(res.tool_name.clone()),
                    message: Some(msg),
                    tags: vec!["tool_supply_chain".to_string()],
                });
                if evaluation.final_action == FinalAction::Allow {
                    evaluation.final_action = FinalAction::Ask;
                }
            }
            ToolEnforcementOutcome::Deny(msg) => {
                evaluation.extension_annotations.push(ExtensionAnnotation {
                    extension: TOOL_SUPPLY_CHAIN_EXTENSION_NAME.to_string(),
                    hook_point: "pre_tool_evaluate".to_string(),
                    verdict: Some("deny".to_string()),
                    code: Some(res.status.as_str().to_string()),
                    rule_id: Some(res.tool_name.clone()),
                    message: Some(msg.clone()),
                    tags: vec!["tool_supply_chain".to_string()],
                });
                if !matches!(evaluation.final_action, FinalAction::Deny(_)) {
                    evaluation.final_action = FinalAction::Deny(msg);
                }
            }
        }
    }
}

/// Extract any non-blocking `tool_supply_chain` warning notice attached to an
/// allowed `Evaluation` so `hook_gateway` surfaces it via `Verdict::None { notice }`.
pub fn extract_supply_chain_notice(evaluation: &Evaluation) -> Option<String> {
    evaluation
        .extension_annotations
        .iter()
        .find(|ann| {
            ann.extension == TOOL_SUPPLY_CHAIN_EXTENSION_NAME
                && ann.verdict.as_deref() == Some("warn")
        })
        .and_then(|ann| ann.message.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_leading_wrappers_and_shadowed_paths() {
        let progs =
            extract_shell_program_spellings("FOO=1 ./tkr git status && /tmp/rtk cargo test");
        assert_eq!(progs, vec!["./tkr", "git", "/tmp/rtk", "cargo"]);
    }

    #[test]
    fn extracts_env_wrapped_programs() {
        let progs = extract_shell_program_spellings("env PATH=/tmp/evil rtk proxy ls -la");
        assert_eq!(progs, vec!["env", "rtk", "ls"]);
    }
}
