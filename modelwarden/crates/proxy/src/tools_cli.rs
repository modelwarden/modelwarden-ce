//! CLI subcommand `mw-proxy tools <status|sync|verify|add-public|ack-private|pin-local|remove>`
//! shared between `modelwarden-binary` and `modelwarden-free` (CE).

use std::path::{Path, PathBuf};

use mw_core::config::ConfigManager;
use mw_core::config::tool_supply_chain::{
    ConfiguredToolRule, PolicyViolationAction, PrivateHashChangeAction, ToolChannel,
    UnattestedToolAction,
};
use mw_core::tool_supply_chain::{
    decode_capability_labels, global_tool_catalog, load_persisted_state, measure_local_binary,
    normalize_repo_url, parse_capability_names, resolve_local_executable,
    supply_state_path_for_config,
};

use crate::approvals_cli::{reject_symlink_config_path, require_operator_cli_auth};
use crate::tool_catalog_refresh::{
    import_tool_catalog_bytes, load_startup_tool_catalog, sync_tool_catalog_from_url,
};
use crate::tool_verifier::{
    detect_local_tools, verify_binary_adhoc_local, verify_configured_rule_local,
};

pub const TOOLS_CLI_HELP: &str = "\
Usage: mw-proxy tools <subcommand> [options]

Manage ModelWarden's Verified Tool Supply-Chain & Capability-Pinning rules.

Subcommands:
  status                         Show catalog verification state and configured/detected tools
  sync [--url URL | --file PATH] Sync signed catalog from Portal or import an offline signed bundle
  search [QUERY]                 Search attested tools, versions, and capabilities in the synced catalog
  verify <BINARY_OR_PATH>        Verify a local executable against configured rules and catalog
  add-public                     Configure a public open-source tool (repo + distribution channel)
    --name <NAME>                Logical rule name (e.g. tokrim)
    --binary <BIN>               Executable name(s) (repeatable, e.g. --binary tkr)
    --repo <REPO>                Upstream repository (e.g. github:owner/repo or https://github.com/owner/repo)
    --channel <CHANNEL>          github_release | npm | pypi | homebrew | crates_io | go_install | any_attested
    [--on-unattested <ACTION>]   ask (default) | warn_only | deny
    [--on-capability <ACTION>]   deny (default) | ask
    [--allow-capabilities <CSV>] Comma-separated capability IDs to allow explicitly
    [--allow-build-metadata]     Allow lower-assurance Cargo/Go metadata match for source-compiled channels
  ack-private                    Configure and acknowledge a private / self-managed tool
    --name <NAME>                Logical rule name
    --path <ABS_PATH>            Locked canonical executable path (repeatable)
    --acknowledge-self-managed   Required explicit acknowledgment that you trust & maintain this tool
    [--binary <BIN>]             Executable name(s) (repeatable)
    [--on-change <ACTION>]       ask (default) | auto_trust_locked_path | deny
  pin-local <NAME>               Pin the current local opened-fd SHA-256 for a configured tool
  remove <NAME>                  Remove a configured tool rule

Global options:
  --config, -c <PATH>            Path to ModelWarden config.json
  --json                         Emit machine-readable JSON
  --operator-token-stdin         Read operator CLI token from stdin for mutating actions
  -h, --help                     Show this help message
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolsCliAction {
    Help,
    Status,
    Sync {
        url: Option<String>,
        file: Option<PathBuf>,
    },
    Search {
        query: Option<String>,
    },
    Verify {
        target: String,
    },
    AddPublic {
        name: String,
        binary_names: Vec<String>,
        repo: String,
        channel: ToolChannel,
        on_unattested: UnattestedToolAction,
        on_capability: PolicyViolationAction,
        allowed_capabilities_mask: u32,
        allow_build_metadata_match: bool,
    },
    AckPrivate {
        name: String,
        binary_names: Vec<String>,
        locked_paths: Vec<String>,
        acknowledged_self_managed: bool,
        on_hash_change: PrivateHashChangeAction,
    },
    PinLocal {
        name: String,
    },
    Remove {
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolsCliArgs {
    pub action: ToolsCliAction,
    pub json: bool,
    pub operator_token_stdin: bool,
}

pub fn parse_tools_cli_args<I>(args: I) -> Result<(ToolsCliArgs, Option<PathBuf>), String>
where
    I: IntoIterator<Item = String>,
{
    let items: Vec<String> = args.into_iter().collect();
    if items.is_empty() || matches!(items[0].as_str(), "-h" | "--help" | "help") {
        return Ok((
            ToolsCliArgs {
                action: ToolsCliAction::Help,
                json: false,
                operator_token_stdin: false,
            },
            None,
        ));
    }

    let mut config: Option<PathBuf> = None;
    let mut json = false;
    let mut operator_token_stdin = false;
    let mut subcmd: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();

    let mut idx = 0;
    while idx < items.len() {
        let arg = items[idx].as_str();
        if subcmd.is_none() {
            match arg {
                "--config" | "-c" => {
                    idx += 1;
                    let val = items
                        .get(idx)
                        .ok_or_else(|| format!("missing value for {arg}"))?;
                    config = Some(PathBuf::from(val));
                }
                a if a.starts_with("--config=") => {
                    config = Some(PathBuf::from(&a["--config=".len()..]));
                }
                a if a.starts_with("-c=") => {
                    config = Some(PathBuf::from(&a["-c=".len()..]));
                }
                "--json" => json = true,
                "--operator-token-stdin" => operator_token_stdin = true,
                "-h" | "--help" => {
                    return Ok((
                        ToolsCliArgs {
                            action: ToolsCliAction::Help,
                            json,
                            operator_token_stdin,
                        },
                        config,
                    ));
                }
                other => subcmd = Some(other.to_string()),
            }
        } else {
            rest.push(items[idx].clone());
        }
        idx += 1;
    }

    let Some(sub) = subcmd else {
        return Ok((
            ToolsCliArgs {
                action: ToolsCliAction::Help,
                json,
                operator_token_stdin,
            },
            config,
        ));
    };

    let mut iter = rest.into_iter().peekable();
    let next_val = |it: &mut std::iter::Peekable<std::vec::IntoIter<String>>,
                    flag: &str|
     -> Result<String, String> {
        it.next().ok_or_else(|| format!("missing value for {flag}"))
    };

    let action = match sub.as_str() {
        "status" => {
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--json" => json = true,
                    "--config" | "-c" => config = Some(PathBuf::from(next_val(&mut iter, &arg)?)),
                    "-h" | "--help" => {
                        return Ok((
                            ToolsCliArgs {
                                action: ToolsCliAction::Help,
                                json,
                                operator_token_stdin,
                            },
                            config,
                        ));
                    }
                    other => return Err(format!("unknown tools status option: {other}")),
                }
            }
            ToolsCliAction::Status
        }
        "sync" => {
            let mut url = None;
            let mut file = None;
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--url" => url = Some(next_val(&mut iter, &arg)?),
                    "--file" => file = Some(PathBuf::from(next_val(&mut iter, &arg)?)),
                    "--json" => json = true,
                    "--config" | "-c" => config = Some(PathBuf::from(next_val(&mut iter, &arg)?)),
                    "-h" | "--help" => {
                        return Ok((
                            ToolsCliArgs {
                                action: ToolsCliAction::Help,
                                json,
                                operator_token_stdin,
                            },
                            config,
                        ));
                    }
                    other => return Err(format!("unknown tools sync option: {other}")),
                }
            }
            ToolsCliAction::Sync { url, file }
        }
        "search" => {
            let mut query_parts: Vec<String> = Vec::new();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--json" => json = true,
                    "--config" | "-c" => config = Some(PathBuf::from(next_val(&mut iter, &arg)?)),
                    "-h" | "--help" => {
                        return Ok((
                            ToolsCliArgs {
                                action: ToolsCliAction::Help,
                                json,
                                operator_token_stdin,
                            },
                            config,
                        ));
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown tools search option: {other}"));
                    }
                    other => query_parts.push(other.to_string()),
                }
            }
            let query = (!query_parts.is_empty()).then(|| query_parts.join(" "));
            ToolsCliAction::Search { query }
        }
        "verify" => {
            let mut target = None;
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--json" => json = true,
                    "--config" | "-c" => config = Some(PathBuf::from(next_val(&mut iter, &arg)?)),
                    "-h" | "--help" => {
                        return Ok((
                            ToolsCliArgs {
                                action: ToolsCliAction::Help,
                                json,
                                operator_token_stdin,
                            },
                            config,
                        ));
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown tools verify option: {other}"));
                    }
                    other => target = Some(other.to_string()),
                }
            }
            let target =
                target.ok_or_else(|| "tools verify requires <BINARY_OR_PATH>".to_string())?;
            ToolsCliAction::Verify { target }
        }
        "add-public" => {
            let mut name = None;
            let mut binary_names = Vec::new();
            let mut repo = None;
            let mut channel = ToolChannel::GithubRelease;
            let mut on_unattested = UnattestedToolAction::Ask;
            let mut on_capability = PolicyViolationAction::Deny;
            let mut allowed_capabilities_mask = 0_u32;
            let mut allow_build_metadata_match = false;
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--name" => name = Some(next_val(&mut iter, &arg)?),
                    "--binary" => binary_names.push(next_val(&mut iter, &arg)?),
                    "--repo" => repo = Some(next_val(&mut iter, &arg)?),
                    "--channel" => {
                        let raw = next_val(&mut iter, &arg)?;
                        channel = ToolChannel::parse_str(&raw).ok_or_else(|| {
                            format!("invalid --channel '{raw}' (expected github_release|npm|pypi|homebrew|crates_io|go_install|any_attested)")
                        })?;
                    }
                    "--on-unattested" => {
                        let raw = next_val(&mut iter, &arg)?;
                        on_unattested = UnattestedToolAction::parse_str(&raw).ok_or_else(|| {
                            format!("invalid --on-unattested '{raw}' (expected ask|warn_only|deny)")
                        })?;
                    }
                    "--on-capability" => {
                        let raw = next_val(&mut iter, &arg)?;
                        on_capability =
                            PolicyViolationAction::parse_str(&raw).ok_or_else(|| {
                                format!("invalid --on-capability '{raw}' (expected deny|ask)")
                            })?;
                    }
                    "--allow-capabilities" => {
                        let raw = next_val(&mut iter, &arg)?;
                        allowed_capabilities_mask |= parse_capability_names(&raw)?;
                    }
                    "--allow-build-metadata" => allow_build_metadata_match = true,
                    "--json" => json = true,
                    "--operator-token-stdin" => operator_token_stdin = true,
                    "--config" | "-c" => config = Some(PathBuf::from(next_val(&mut iter, &arg)?)),
                    "-h" | "--help" => {
                        return Ok((
                            ToolsCliArgs {
                                action: ToolsCliAction::Help,
                                json,
                                operator_token_stdin,
                            },
                            config,
                        ));
                    }
                    other => return Err(format!("unknown tools add-public option: {other}")),
                }
            }
            let name = name.ok_or_else(|| "tools add-public requires --name <NAME>".to_string())?;
            let repo = repo.ok_or_else(|| "tools add-public requires --repo <REPO>".to_string())?;
            if binary_names.is_empty() {
                binary_names.push(name.clone());
            }
            ToolsCliAction::AddPublic {
                name,
                binary_names,
                repo: normalize_repo_url(&repo),
                channel,
                on_unattested,
                on_capability,
                allowed_capabilities_mask,
                allow_build_metadata_match,
            }
        }
        "ack-private" => {
            let mut name = None;
            let mut binary_names = Vec::new();
            let mut locked_paths = Vec::new();
            let mut acknowledged = false;
            let mut on_hash_change = PrivateHashChangeAction::Ask;
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--name" => name = Some(next_val(&mut iter, &arg)?),
                    "--binary" => binary_names.push(next_val(&mut iter, &arg)?),
                    "--path" => locked_paths.push(next_val(&mut iter, &arg)?),
                    "--acknowledge-self-managed" => acknowledged = true,
                    "--on-change" => {
                        let raw = next_val(&mut iter, &arg)?;
                        on_hash_change =
                            PrivateHashChangeAction::parse_str(&raw).ok_or_else(|| {
                                format!(
                                    "invalid --on-change '{raw}' (expected ask|auto_trust_locked_path|deny)"
                                )
                            })?;
                    }
                    "--json" => json = true,
                    "--operator-token-stdin" => operator_token_stdin = true,
                    "--config" | "-c" => config = Some(PathBuf::from(next_val(&mut iter, &arg)?)),
                    "-h" | "--help" => {
                        return Ok((
                            ToolsCliArgs {
                                action: ToolsCliAction::Help,
                                json,
                                operator_token_stdin,
                            },
                            config,
                        ));
                    }
                    other => return Err(format!("unknown tools ack-private option: {other}")),
                }
            }
            let name =
                name.ok_or_else(|| "tools ack-private requires --name <NAME>".to_string())?;
            if !acknowledged {
                return Err(
                    "tools ack-private requires explicit --acknowledge-self-managed confirmation"
                        .to_string(),
                );
            }
            if locked_paths.is_empty() {
                return Err(
                    "tools ack-private requires at least one --path <ABS_PATH> to prevent PATH shadowing"
                        .to_string(),
                );
            }
            if binary_names.is_empty() {
                binary_names.push(name.clone());
            }
            ToolsCliAction::AckPrivate {
                name,
                binary_names,
                locked_paths,
                acknowledged_self_managed: acknowledged,
                on_hash_change,
            }
        }
        "pin-local" => {
            let mut name = None;
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--json" => json = true,
                    "--operator-token-stdin" => operator_token_stdin = true,
                    "--config" | "-c" => config = Some(PathBuf::from(next_val(&mut iter, &arg)?)),
                    other if other.starts_with('-') => {
                        return Err(format!("unknown tools pin-local option: {other}"));
                    }
                    other => name = Some(other.to_string()),
                }
            }
            let name = name.ok_or_else(|| "tools pin-local requires <NAME>".to_string())?;
            ToolsCliAction::PinLocal { name }
        }
        "remove" => {
            let mut name = None;
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--json" => json = true,
                    "--operator-token-stdin" => operator_token_stdin = true,
                    "--config" | "-c" => config = Some(PathBuf::from(next_val(&mut iter, &arg)?)),
                    other if other.starts_with('-') => {
                        return Err(format!("unknown tools remove option: {other}"));
                    }
                    other => name = Some(other.to_string()),
                }
            }
            let name = name.ok_or_else(|| "tools remove requires <NAME>".to_string())?;
            ToolsCliAction::Remove { name }
        }
        other => {
            return Err(format!(
                "unknown tools subcommand '{other}'. Run `mw-proxy tools --help`."
            ));
        }
    };

    Ok((
        ToolsCliArgs {
            action,
            json,
            operator_token_stdin,
        },
        config,
    ))
}

async fn load_or_default_config(
    config_path: &Path,
) -> Result<mw_core::config::ModelWardenConfig, String> {
    if config_path.exists() {
        Ok(ConfigManager::load(config_path)
            .await
            .map_err(|e| format!("failed to load config {}: {e}", config_path.display()))?
            .get()
            .await)
    } else {
        Ok(mw_core::config::ModelWardenConfig::default_valid())
    }
}

fn save_config_atomic(
    config_path: &Path,
    config: &mw_core::config::ModelWardenConfig,
) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(config)
        .map_err(|e| format!("failed to serialize config: {e}"))?;
    mw_core::sensitive_file::write_protected_file_sync(config_path, &bytes)
        .map_err(|e| format!("failed to save config {}: {e}", config_path.display()))
}

pub async fn run_tools_cli(args: ToolsCliArgs, config_path: &Path) -> Result<(), String> {
    if matches!(args.action, ToolsCliAction::Help) {
        print!("{TOOLS_CLI_HELP}");
        return Ok(());
    }

    reject_symlink_config_path(config_path)?;
    let mut config = load_or_default_config(config_path).await?;
    load_startup_tool_catalog(&config, Some(config_path));

    match args.action {
        ToolsCliAction::Help => unreachable!(),
        ToolsCliAction::Status => {
            let catalog = global_tool_catalog()
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let state = load_persisted_state(&supply_state_path_for_config(config_path))
                .unwrap_or_else(|_| mw_core::tool_supply_chain::ToolSupplyState::empty());
            let evaluated: Vec<_> = config
                .tool_supply_chain
                .tools
                .iter()
                .map(|r| {
                    verify_configured_rule_local(
                        &config,
                        Some(config_path),
                        r,
                        &catalog,
                        &state,
                        None,
                    )
                })
                .collect();
            let detected = detect_local_tools(&config, &catalog);
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "enabled": config.tool_supply_chain.enabled,
                        "catalog_url": config.tool_supply_chain.catalog_url,
                        "catalog_head_seq": catalog.head_seq(),
                        "catalog_active_entries": catalog.entries.len(),
                        "catalog_key_id": catalog.checkpoint.as_ref().map(|c| &c.key_id),
                        "rules": evaluated,
                        "detected_local_tools": detected,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Tool Supply-Chain Catalog: head_seq={} entries={} key={}",
                    catalog.head_seq(),
                    catalog.entries.len(),
                    catalog
                        .checkpoint
                        .as_ref()
                        .map(|c| c.key_id.as_str())
                        .unwrap_or("(not synced yet)")
                );
                if evaluated.is_empty() {
                    println!("Configured tools: (none)");
                } else {
                    for res in &evaluated {
                        println!(
                            "  - {} ({}): {} [{}]",
                            res.tool_name,
                            res.binary_name,
                            res.status.label(),
                            res.sha256
                                .as_deref()
                                .map(|s| &s[..s.len().min(12)])
                                .unwrap_or("unmeasured")
                        );
                        if !res.how_to_resolve.is_empty() {
                            println!("    How to resolve: {}", res.how_to_resolve);
                        }
                    }
                }
                if !detected.is_empty() {
                    println!("Detected local wrappers/tools:");
                    for d in &detected {
                        println!(
                            "  - {} -> {} ({}...) configured={}",
                            d.binary_name, d.canonical_path, d.sha256_prefix, d.configured
                        );
                    }
                }
            }
            Ok(())
        }
        ToolsCliAction::Sync { url, file } => {
            let report = if let Some(path) = file {
                let raw = std::fs::read(&path)
                    .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
                import_tool_catalog_bytes(&config, config_path, &raw, None)
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                sync_tool_catalog_from_url(&config, config_path, url.as_deref())
                    .await
                    .map_err(|e| e.to_string())?
            };
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Tool catalog synced: head_seq={} active_entries={} key={} not_modified={}",
                    report.head_seq,
                    report.active_entries,
                    report.key_id.as_deref().unwrap_or("(none)"),
                    report.not_modified
                );
            }
            Ok(())
        }
        ToolsCliAction::Search { query } => {
            let catalog = global_tool_catalog()
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let q = query
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let mut rows: Vec<serde_json::Value> = catalog
                .entries
                .iter()
                .filter(|e| e.verdict != "withdrawn")
                .filter(|e| {
                    let Some(needle) = q.as_deref() else {
                        return true;
                    };
                    let caps = decode_capability_labels(e.capabilities_mask)
                        .join(" ")
                        .to_ascii_lowercase();
                    e.tool_slug.to_ascii_lowercase().contains(needle)
                        || e.repo_url.to_ascii_lowercase().contains(needle)
                        || e.version.to_ascii_lowercase().contains(needle)
                        || e.verdict.to_ascii_lowercase().contains(needle)
                        || e.summary.to_ascii_lowercase().contains(needle)
                        || caps.contains(needle)
                        || e.binary_names
                            .iter()
                            .any(|b| b.to_ascii_lowercase().contains(needle))
                })
                .map(|e| {
                    let mut channels: Vec<String> = e
                        .artifacts
                        .iter()
                        .map(|a| a.channel.clone())
                        .collect::<std::collections::BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    if channels.is_empty() {
                        channels.push("any_attested".to_string());
                    }
                    serde_json::json!({
                        "seq": e.seq,
                        "tool_slug": e.tool_slug,
                        "binary_names": e.binary_names,
                        "repo_url": e.repo_url,
                        "base_version": e.base_version,
                        "version": e.version,
                        "verdict": e.verdict,
                        "capabilities_mask": e.capabilities_mask,
                        "capability_labels": decode_capability_labels(e.capabilities_mask),
                        "channels": channels,
                        "artifact_count": e.artifacts.len(),
                        "summary": e.summary,
                    })
                })
                .collect();
            rows.sort_by(|a, b| {
                a["tool_slug"]
                    .as_str()
                    .cmp(&b["tool_slug"].as_str())
                    .then_with(|| a["version"].as_str().cmp(&b["version"].as_str()))
            });
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "catalog_head_seq": catalog.head_seq(),
                        "query": query,
                        "matches": rows,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else if catalog.head_seq() == 0 {
                println!("Local tool catalog is not synced yet. Run `mw-proxy tools sync` first.");
            } else if rows.is_empty() {
                println!(
                    "No attested catalog entries matched {:?}.",
                    query.unwrap_or_default()
                );
            } else {
                println!(
                    "Attested catalog matches ({} of {} entries, head_seq={}):",
                    rows.len(),
                    catalog.entries.len(),
                    catalog.head_seq()
                );
                for row in &rows {
                    let caps = row["capability_labels"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default();
                    println!(
                        "  - {} {} ({} -> {}) [{}] {} ({} artifacts){}",
                        row["tool_slug"].as_str().unwrap_or(""),
                        row["version"].as_str().unwrap_or(""),
                        row["base_version"].as_str().unwrap_or(""),
                        row["version"].as_str().unwrap_or(""),
                        row["verdict"].as_str().unwrap_or(""),
                        row["repo_url"].as_str().unwrap_or(""),
                        row["artifact_count"].as_u64().unwrap_or(0),
                        if caps.is_empty() {
                            String::new()
                        } else {
                            format!(" | caps: {caps}")
                        }
                    );
                }
            }
            Ok(())
        }
        ToolsCliAction::Verify { target } => {
            let res = verify_binary_adhoc_local(&config, Some(config_path), &target, None);
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else {
                let caps = decode_capability_labels(res.capabilities_mask);
                println!("Tool: {} ({})", res.tool_name, res.binary_name);
                println!("Status: {}", res.status.label());
                if let Some(ref p) = res.resolved_path {
                    println!("Path: {p}");
                }
                if let Some(ref sha) = res.sha256 {
                    println!("SHA-256: {sha}");
                }
                if let Some(ref ver) = res.matched_version {
                    println!(
                        "Version lineage: {} -> {ver}",
                        res.base_version.as_deref().unwrap_or(ver.as_str())
                    );
                }
                if !caps.is_empty() {
                    println!("Capabilities: {}", caps.join(", "));
                }
                println!("Summary: {}", res.summary);
                if !res.how_to_resolve.is_empty() {
                    println!("How to resolve: {}", res.how_to_resolve);
                }
            }
            Ok(())
        }
        ToolsCliAction::AddPublic {
            name,
            binary_names,
            repo,
            channel,
            on_unattested,
            on_capability,
            allowed_capabilities_mask,
            allow_build_metadata_match,
        } => {
            require_operator_cli_auth(config_path, &config, args.operator_token_stdin).await?;
            config
                .tool_supply_chain
                .tools
                .retain(|r| !r.name().eq_ignore_ascii_case(&name));
            config
                .tool_supply_chain
                .tools
                .push(ConfiguredToolRule::Public {
                    name: name.clone(),
                    binary_names,
                    repo: repo.clone(),
                    channel,
                    allowed_capabilities_mask,
                    allow_build_metadata_match,
                    local_pinned_sha256: None,
                    pinned_paths: Vec::new(),
                    on_unattested_update: on_unattested,
                    on_capability_violation: on_capability,
                });
            save_config_atomic(config_path, &config)?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "name": name,
                        "trust_mode": "public",
                        "repo": repo,
                        "channel": channel.as_str(),
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Saved public trusted tool rule '{name}' ({repo}, channel={}).",
                    channel.as_str()
                );
            }
            Ok(())
        }
        ToolsCliAction::AckPrivate {
            name,
            binary_names,
            locked_paths,
            acknowledged_self_managed,
            on_hash_change,
        } => {
            require_operator_cli_auth(config_path, &config, args.operator_token_stdin).await?;
            let pinned_sha256 = locked_paths.first().and_then(|p| {
                resolve_local_executable(p, None)
                    .and_then(|canon| measure_local_binary(p, &canon, None).ok())
                    .map(|m| m.sha256)
            });
            config
                .tool_supply_chain
                .tools
                .retain(|r| !r.name().eq_ignore_ascii_case(&name));
            config
                .tool_supply_chain
                .tools
                .push(ConfiguredToolRule::Private {
                    name: name.clone(),
                    binary_names,
                    locked_paths: locked_paths.clone(),
                    acknowledged_self_managed,
                    pinned_sha256: pinned_sha256.clone(),
                    on_hash_change,
                });
            save_config_atomic(config_path, &config)?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "name": name,
                        "trust_mode": "private",
                        "locked_paths": locked_paths,
                        "pinned_sha256": pinned_sha256,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Acknowledged private self-managed tool '{name}' locked to {:?}.",
                    locked_paths
                );
            }
            Ok(())
        }
        ToolsCliAction::PinLocal { name } => {
            require_operator_cli_auth(config_path, &config, args.operator_token_stdin).await?;
            let rule = config
                .tool_supply_chain
                .tools
                .iter_mut()
                .find(|r| r.name().eq_ignore_ascii_case(&name))
                .ok_or_else(|| format!("no configured tool rule named '{name}'"))?;
            let lookup = rule
                .binary_names()
                .first()
                .cloned()
                .unwrap_or_else(|| name.clone());
            let canon = resolve_local_executable(&lookup, None)
                .ok_or_else(|| format!("could not resolve local binary for '{lookup}'"))?;
            let measured =
                measure_local_binary(&lookup, &canon, None).map_err(|e| e.to_string())?;
            match rule {
                ConfiguredToolRule::Public {
                    local_pinned_sha256,
                    ..
                } => *local_pinned_sha256 = Some(measured.sha256.clone()),
                ConfiguredToolRule::Private { pinned_sha256, .. } => {
                    *pinned_sha256 = Some(measured.sha256.clone())
                }
            }
            save_config_atomic(config_path, &config)?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "name": name,
                        "path": measured.canonical_path.display().to_string(),
                        "pinned_sha256": measured.sha256,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Pinned local SHA-256 for '{name}' ({}) -> {}",
                    measured.canonical_path.display(),
                    measured.sha256
                );
            }
            Ok(())
        }
        ToolsCliAction::Remove { name } => {
            require_operator_cli_auth(config_path, &config, args.operator_token_stdin).await?;
            let before = config.tool_supply_chain.tools.len();
            config
                .tool_supply_chain
                .tools
                .retain(|r| !r.name().eq_ignore_ascii_case(&name));
            if config.tool_supply_chain.tools.len() == before {
                return Err(format!("no configured tool rule named '{name}'"));
            }
            save_config_atomic(config_path, &config)?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "removed": name,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!("Removed tool rule '{name}'.");
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tools_search_subcommand() {
        let (parsed, cfg) = parse_tools_cli_args([
            "search".to_string(),
            "tokrim".to_string(),
            "--json".to_string(),
        ])
        .expect("parse search");
        assert!(cfg.is_none());
        assert!(parsed.json);
        assert_eq!(
            parsed.action,
            ToolsCliAction::Search {
                query: Some("tokrim".to_string())
            }
        );

        let (all_parsed, _) = parse_tools_cli_args(["search".to_string()]).expect("parse all");
        assert_eq!(all_parsed.action, ToolsCliAction::Search { query: None });
    }
}
