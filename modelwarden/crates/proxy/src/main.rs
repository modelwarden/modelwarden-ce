use std::future::{Future, IntoFuture};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use mw_core::kill_switch::KillSwitchSource;
use mw_core::{
    config::{ConfigManager, ProxyTlsConfig},
    kill_switch::KillSwitchState,
};
use std::sync::Arc;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

/// jemalloc global allocator: unix
/// only — MSVC has no jemalloc port, other targets keep the system allocator.
/// Tuning (decay + background thread) is applied programmatically in
/// `apply_jemalloc_tuning()`; narenas is baked at build time via the tracked
/// `.cargo/config.toml` `[env]` entry (init-time-only knob).
#[cfg(unix)]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Worker stack size for the main runtime thread so deep debug futures never
/// hit 1 MiB main-thread limits on Windows or constrained environments.
const MAIN_THREAD_STACK_BYTES: usize = 8 * 1024 * 1024;

fn main() {
    let worker = std::thread::Builder::new()
        .name("main".to_string())
        .stack_size(MAIN_THREAD_STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("Failed building the Runtime")
                .block_on(async_main())
        });
    match worker {
        Ok(worker) => {
            if let Err(panic) = worker.join() {
                std::panic::resume_unwind(panic);
            }
        }
        Err(error) => {
            eprintln!("mw-proxy: cannot start the main thread: {error}");
            std::process::exit(1);
        }
    }
}

async fn async_main() {
    // Release inspection reads these sentinels from the final binary; an
    // opaque use keeps every linker from discarding them.
    std::hint::black_box(mw_core::release_sentinels::FORBIDDEN_FEATURE_SENTINELS);
    if let Err(error) = run().await {
        eprintln!("mw-proxy: {error}");
        std::process::exit(1);
    }
}

/// jemalloc tuning: decay keys live under `arenas.*` defaults +
/// `arena.0.*` (bare root `dirty_decay_ms` keys do not exist in the 5.3 ctl
/// namespace). Order: decay BEFORE background_thread (macOS: before the decay
/// ticker, its stand-in). muzzy 0 = eager MADV_DONTNEED return (skips the
/// MADV_FREE sit-high stage; the bundled 5.3.1 default is already 0 — asserted
/// here so a future bump is a deliberate choice, not a silent regression).
///
/// Linux retains the established compatibility behavior: individual ctl
/// failures are logged and startup continues. The supported macOS builds use
/// these controls as a release contract, so any missing or mismatched required
/// control stops the serving path before it accepts traffic.
#[cfg(unix)]
fn apply_jemalloc_tuning() -> Result<(), String> {
    use tikv_jemalloc_ctl as ctl;

    fn raw_write(
        key: &[u8],
        value: libc::ssize_t,
        label: &'static str,
        failures: &mut Vec<&'static str>,
    ) {
        // SAFETY: mallctl writes of documented ssize_t keys.
        unsafe {
            match ctl::raw::write(key, value) {
                Ok(()) => tracing::info!(key = label, value, "jemalloc tuning write"),
                Err(error) => {
                    tracing::warn!(key = label, %error, "jemalloc tuning write failed");
                    failures.push(label);
                }
            }
        }
    }

    fn raw_read(
        key: &[u8],
        label: &'static str,
        failures: &mut Vec<&'static str>,
    ) -> Option<libc::ssize_t> {
        // SAFETY: mallctl read of documented ssize_t key.
        unsafe {
            match ctl::raw::read::<libc::ssize_t>(key) {
                Ok(value) => {
                    tracing::info!(key = label, value, "jemalloc tuning read-back");
                    Some(value)
                }
                Err(error) => {
                    tracing::warn!(key = label, %error, "jemalloc tuning read-back failed");
                    failures.push(label);
                    None
                }
            }
        }
    }

    fn require_value(
        actual: Option<libc::ssize_t>,
        expected: libc::ssize_t,
        label: &'static str,
        failures: &mut Vec<&'static str>,
    ) {
        if actual.is_some() && actual != Some(expected) {
            tracing::warn!(
                key = label,
                ?actual,
                expected,
                "jemalloc tuning read-back mismatch"
            );
            failures.push(label);
        }
    }

    let mut failures = Vec::new();
    raw_write(
        b"arenas.dirty_decay_ms\0",
        10_000,
        "arenas.dirty_decay_ms",
        &mut failures,
    );
    raw_write(
        b"arenas.muzzy_decay_ms\0",
        0,
        "arenas.muzzy_decay_ms",
        &mut failures,
    );
    raw_write(
        b"arena.0.dirty_decay_ms\0",
        10_000,
        "arena.0.dirty_decay_ms",
        &mut failures,
    );
    raw_write(
        b"arena.0.muzzy_decay_ms\0",
        0,
        "arena.0.muzzy_decay_ms",
        &mut failures,
    );

    if !cfg!(target_os = "macos") {
        match ctl::background_thread::write(true) {
            Ok(()) => tracing::info!("jemalloc background_thread enabled"),
            Err(error) => {
                tracing::warn!(%error, "jemalloc background_thread enable failed");
                failures.push("background_thread.write");
            }
        }
        match ctl::background_thread::read() {
            Ok(true) => tracing::info!(state = true, "jemalloc background_thread read-back"),
            Ok(false) => {
                tracing::warn!(
                    state = false,
                    "jemalloc background_thread read-back mismatch"
                );
                failures.push("background_thread.read");
            }
            Err(error) => {
                tracing::warn!(%error, "jemalloc background_thread read-back failed");
                failures.push("background_thread.read");
            }
        }
    }

    match ctl::opt::narenas::read() {
        Ok(n) if n == 4 => tracing::info!(narenas = n, "jemalloc narenas bake confirmed"),
        Ok(n) => {
            tracing::warn!(
                narenas = n,
                expected = 4,
                "jemalloc narenas NOT 4 — [env] bake missing from this build"
            );
            failures.push("opt.narenas");
        }
        Err(error) => {
            tracing::warn!(%error, "jemalloc opt.narenas read-back failed");
            failures.push("opt.narenas");
        }
    }

    let arenas_dirty = raw_read(
        b"arenas.dirty_decay_ms\0",
        "arenas.dirty_decay_ms.read",
        &mut failures,
    );
    require_value(
        arenas_dirty,
        10_000,
        "arenas.dirty_decay_ms.value",
        &mut failures,
    );
    let arenas_muzzy = raw_read(
        b"arenas.muzzy_decay_ms\0",
        "arenas.muzzy_decay_ms.read",
        &mut failures,
    );
    require_value(
        arenas_muzzy,
        0,
        "arenas.muzzy_decay_ms.value",
        &mut failures,
    );
    let arena0_dirty = raw_read(
        b"arena.0.dirty_decay_ms\0",
        "arena.0.dirty_decay_ms.read",
        &mut failures,
    );
    require_value(
        arena0_dirty,
        10_000,
        "arena.0.dirty_decay_ms.value",
        &mut failures,
    );
    let arena0_muzzy = raw_read(
        b"arena.0.muzzy_decay_ms\0",
        "arena.0.muzzy_decay_ms.read",
        &mut failures,
    );
    require_value(
        arena0_muzzy,
        0,
        "arena.0.muzzy_decay_ms.value",
        &mut failures,
    );

    finish_jemalloc_tuning(cfg!(target_os = "macos"), &failures)
}

#[cfg(unix)]
fn finish_jemalloc_tuning(strict_platform: bool, failures: &[&'static str]) -> Result<(), String> {
    if strict_platform && !failures.is_empty() {
        return Err(format!(
            "jemalloc runtime contract unavailable: {}",
            failures.join(", ")
        ));
    }
    Ok(())
}

/// Port 0 would let the OS pick the port at bind time, but the router, the dashboard's client snippets and the
/// discovery file are built before the listener binds and need the real address. Refuse it with a clear message.
fn reject_unassigned_listen_port(port: u16) -> Result<(), String> {
    if port == 0 {
        return Err("listen port 0 (OS-assigned) is not supported: client snippets, plugin downloads and the client discovery file need the real port before the listener binds; choose a fixed --port or proxy.port".into());
    }
    Ok(())
}

fn install_configured_tls_provider(post_quantum_key_exchange: bool) {
    if !mw_wrapper::tls::install_default_provider(post_quantum_key_exchange) {
        tracing::error!(
            requested_post_quantum = post_quantum_key_exchange,
            active_post_quantum = ?mw_wrapper::tls::default_provider_has_pqc(),
            "rustls default CryptoProvider was already installed with a conflicting post_quantum_key_exchange setting"
        );
    }
    if !post_quantum_key_exchange {
        tracing::warn!(
            "post-quantum TLS key exchange (FIPS 203 ML-KEM-768) is disabled via proxy.tls.post_quantum_key_exchange=false; TLS security is reduced to classical ECDHE only"
        );
    }
}

fn read_pqc_preference_from_config_file(path: &std::path::Path) -> bool {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|val| {
            val.pointer("/proxy/tls/post_quantum_key_exchange")
                .and_then(serde_json::Value::as_bool)
        })
        .unwrap_or(true)
}

fn install_tls_provider_from_optional_config(path: Option<&std::path::Path>) {
    let pqc = path
        .map(read_pqc_preference_from_config_file)
        .or_else(|| {
            mw_core::config_paths::config_file_path()
                .map(|p| read_pqc_preference_from_config_file(&p))
        })
        .unwrap_or(true);
    if !mw_wrapper::tls::install_default_provider(pqc) {
        eprintln!(
            "mw-proxy: ERROR: rustls default CryptoProvider was already installed with a conflicting post_quantum_key_exchange setting (requested={pqc}, active={:?})",
            mw_wrapper::tls::default_provider_has_pqc()
        );
    }
    if !pqc {
        eprintln!(
            "mw-proxy: WARNING: post-quantum TLS key exchange (FIPS 203 ML-KEM-768) is disabled via proxy.tls.post_quantum_key_exchange=false; TLS security is reduced to classical ECDHE only"
        );
    }
}

async fn run() -> Result<(), String> {
    let args = Args::parse(std::env::args().skip(1))?;
    if matches!(args.command, Command::Ha) {
        eprintln!("{}", mw_proxy::ha_ingress::HA_LICENSE_REQUIRED_MESSAGE);
        std::process::exit(1);
    }
    #[cfg(target_os = "macos")]
    if let Command::InstallerRestart(action) = args.command {
        return mw_proxy::macos_installer_restart::run(action)
            .await
            .map_err(|error| format!("installer-restart refused: {error}"));
    }
    if let Command::PackagePathCheck(phase) = &args.command {
        return mw_proxy::package_paths::check(*phase)
            .map_err(|error| format!("package-path-check refused: {error}"));
    }
    let background_run = matches!(
        &args.command,
        Command::Background(BackgroundArgs {
            action: BackgroundAction::Run,
        })
    );
    // Typed options needed to restart this instance with the same settings;
    // options only; the raw argv is never recorded.
    #[cfg(target_os = "macos")]
    let serve_options = mw_proxy::instance_manifest::ServeOptions {
        host: args.host.clone(),
        port: args.port,
        tui: args.tui,
        init: args.init,
    };
    if args.help {
        print_help();
        return Ok(());
    }

    if args.version {
        println!("ModelWarden Free Proxy v{}", env!("CARGO_PKG_VERSION"));
        println!("https://modelwarden.ai");
        return Ok(());
    }

    if let Command::Storage(action) = args.command.clone() {
        return run_storage_migration(args.config, action).await;
    }

    if let Command::Background(background) = args.command.clone()
        && background.action != BackgroundAction::Run
    {
        return run_background_command(background, args.config).await;
    }
    #[cfg(not(target_os = "macos"))]
    if matches!(
        args.command,
        Command::Background(BackgroundArgs {
            action: BackgroundAction::Run,
        })
    ) {
        return Err(
            "background execution is supported only on macOS in Community Edition".to_string(),
        );
    }

    if let Command::Doctor {
        action,
        password_stdin,
        strict,
        json,
    } = args.command.clone()
    {
        let path = match args.config.or_else(mw_core::config_paths::config_file_path) {
            Some(path) => path,
            None => default_config_path()?,
        };
        return match action {
            mw_proxy::doctor::DoctorAction::Check => mw_proxy::doctor::run_doctor_check(&path),
            mw_proxy::doctor::DoctorAction::Security => {
                mw_proxy::doctor::run_doctor_security(&path, strict, json)
            }
            mw_proxy::doctor::DoctorAction::RestoreLatestBackup => {
                let backup =
                    mw_proxy::doctor::restore_latest_backup(&path, chrono::Utc::now().timestamp())?;
                println!(
                    "Restored {} from backup {}",
                    path.display(),
                    backup.display()
                );
                Ok(())
            }
            mw_proxy::doctor::DoctorAction::AuthRecover => {
                let pw = if password_stdin {
                    Some(mw_proxy::doctor::read_password_from_stdin()?)
                } else {
                    None
                };
                match mw_proxy::doctor::recover_dashboard_auth(&path, pw, None, false)? {
                    Some(generated) => {
                        println!(
                            "Recovered protected operator authentication for {}.",
                            path.display()
                        );
                        println!(
                            "New temporary password (write it down, it will not be shown again): {generated}"
                        );
                    }
                    None => {
                        println!(
                            "Recovered protected operator authentication for {} using password from stdin.",
                            path.display()
                        );
                    }
                }
                Ok(())
            }
        };
    }

    if let Command::Init {
        preset,
        non_interactive,
        force,
    } = &args.command
    {
        let path = args.config.map(Ok).unwrap_or_else(default_config_path)?;
        let options = mw_proxy::init_wizard::InitOptions {
            config_path: path,
            preset: *preset,
            non_interactive: *non_interactive,
            force: *force,
        };
        return mw_proxy::init_wizard::run_init(&options);
    }

    if let Command::AuthOpenAiLogin(login) = args.command.clone() {
        return run_openai_auth_login(login).await;
    }

    if let Command::Mcp(mcp) = args.command.clone() {
        return run_mcp_gateway(mcp, args.config).await;
    }

    if let Command::McpPins(pins) = args.command.clone() {
        return run_mcp_pins_cli(pins, args.config).await;
    }

    if let Command::Tools(tools) = args.command.clone() {
        let path = match args.config.or_else(mw_core::config_paths::config_file_path) {
            Some(path) => path,
            None => default_config_path()?,
        };
        return mw_proxy::tools_cli::run_tools_cli(tools, &path).await;
    }

    if let Command::Session(session) = args.command.clone() {
        let path = match args.config.or_else(mw_core::config_paths::config_file_path) {
            Some(path) => path,
            None => default_config_path()?,
        };
        return mw_proxy::session_cli::run_session_cli(session, &path).await;
    }

    if let Command::Approvals(approvals) = args.command.clone() {
        let path = match args.config.or_else(mw_core::config_paths::config_file_path) {
            Some(path) => path,
            None => default_config_path()?,
        };
        return mw_proxy::approvals_cli::run_cli_command(
            &path,
            approvals.action,
            approvals.json,
            approvals.operator_token_stdin,
        )
        .await;
    }

    if let Command::ValidateConfig(path) = args.command.clone() {
        return run_validate_config(&path).await;
    }

    if args.command == Command::ModelsDevImport {
        return run_models_dev_import(args.config).await;
    }

    if let Command::Check { command, tool } = &args.command {
        let path = match args
            .config
            .clone()
            .or_else(mw_core::config_paths::config_file_path)
        {
            Some(path) => path,
            None => default_config_path()?,
        };
        let result = mw_proxy::command_check::check(&path, command, tool).await?;
        println!(
            "{}",
            serde_json::to_string_pretty(&result).map_err(|_| "Could not encode the check")?
        );
        return Ok(());
    }

    if let Command::CheckAllocation {
        command,
        route,
        tool,
    } = args.command
    {
        let path = args.config.map(Ok).unwrap_or_else(default_config_path)?;
        let result = mw_proxy::allocations_inspect::check(&path, &command, route.as_deref(), &tool)
            .await
            .map_err(|error| error.to_string())?;
        println!(
            "{}",
            serde_json::to_string_pretty(&result)
                .map_err(|_| "Could not encode allocation inspection")?
        );
        return Ok(());
    }

    use tracing_subscriber::prelude::*;
    let (error_capture_layer, mut error_capture) = mw_proxy::error_capture::layer();
    // RUST_LOG (or INFO) until the configuration is read; then logging.console_output and
    // logging.level decide, unless RUST_LOG is set.
    let console_filter = mw_proxy::console_log::layer(console_log_filter(
        std::env::var("RUST_LOG").ok().as_deref(),
    ));
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_filter(console_filter))
        .with(error_capture_layer)
        .init();
    // Console output off means off from the first line: read just the saved logging settings
    // before anything is logged. The full load below applies them again.
    if !args.tui
        && let Ok(path) = args
            .config
            .clone()
            .map(Ok)
            .unwrap_or_else(default_config_path)
    {
        mw_proxy::console_log::apply_from_file(&path);
    }

    // jemalloc decay tuning: before ANY serving path, and AFTER subscriber
    // init so tuning read-backs/warnings are actually emitted (a global
    // subscriber set earlier would break the gateway's stderr-only
    // subscriber, hence per-path init → tune).
    #[cfg(unix)]
    apply_jemalloc_tuning()?;

    let config_path = if args.tui {
        let (_, path) = mw_proxy::tui_config::run_tui_wizard(args.config.as_deref())
            .map_err(|e| format!("TUI wizard failed: {e}"))?;
        path
    } else if let Some(path) = args.config.clone() {
        path
    } else {
        default_config_path()?
    };

    // The judge never reads this process's own configuration directory.
    mw_proxy::protect_active_config_path(&config_path);
    let (manager, startup_config) = if tokio::fs::try_exists(&config_path)
        .await
        .map_err(|e| format!("IO error checking config: {e}"))?
    {
        mw_proxy::migrate_before_load(&config_path)?;
        ConfigManager::load_with_snapshot(&config_path)
            .await
            .map_err(|e| {
                format!(
                    "failed to load config {}: {e}. Run `mw-proxy doctor --check --config {}` to diagnose or `mw-proxy doctor --restore-latest-backup --config {}` to recover.",
                    config_path.display(),
                    config_path.display(),
                    config_path.display()
                )
            })?
    } else {
        if args.init || args.config.is_none() {
            println!(
                "Config not found at {}. Creating default config...",
                config_path.display()
            );
            if let Some(parent) = config_path.parent()
                && !parent.as_os_str().is_empty()
            {
                #[cfg(target_os = "macos")]
                if background_run {
                    create_background_config_directory(parent).map_err(|e| {
                        format!("failed to create protected background config dir: {e}")
                    })?;
                } else {
                    tokio::fs::create_dir_all(parent)
                        .await
                        .map_err(|e| format!("failed to create config dir: {e}"))?;
                }
                #[cfg(not(target_os = "macos"))]
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(|e| format!("failed to create config dir: {e}"))?;
            }
            ConfigManager::create_default_if_absent(&config_path)
                .await
                .map_err(|e| format!("failed to create default config: {e}"))?;
            ConfigManager::load_with_snapshot(&config_path)
                .await
                .map_err(|e| format!("failed to load config {}: {e}", config_path.display()))?
        } else {
            return Err(format!(
                "config file not found: {}. Use --init to create one or --tui to configure interactively.",
                config_path.display()
            ));
        }
    };

    #[cfg(target_os = "macos")]
    let mut background_instance = if background_run {
        let executable = std::fs::canonicalize(
            std::env::current_exe()
                .map_err(|error| format!("failed to resolve the current executable: {error}"))?,
        )
        .map_err(|error| format!("failed to canonicalize the current executable: {error}"))?;
        let spec = mw_proxy::background::Spec::new(executable, config_path.clone());
        Some(
            mw_proxy::background_runtime::publish_starting(&spec)
                .map_err(|error| format!("failed to publish background startup state: {error}"))?,
        )
    } else {
        None
    };
    #[cfg(not(target_os = "macos"))]
    let _ = background_run;

    let config = manager.get().await;
    mw_proxy::console_log::apply(&config.logging);
    install_configured_tls_provider(config.proxy.tls.post_quantum_key_exchange);
    // Hydrate learned thinking profiles (state file lives next to config).
    mw_core::thinking_learned::global_learned_thinking_store()
        .load_from_path(&config_path.with_file_name("learned-thinking-profiles.json"));
    // Hydrate remembered provider facts (C5; state file lives next to config).
    // The path is attached even when persistence is off so a later Runtime
    // enable writes beside the config; reads/writes stay gated by the setting.
    {
        let facts_path = config_path.with_file_name(mw_core::model_facts::FILE_NAME);
        let store = mw_core::model_facts::global_model_facts_store();
        store.set_path(&facts_path);
        if config.proxy.persist_discovered_facts {
            store.load_from_path(&facts_path);
        }
    }
    // Hydrate learned wire transports (state file lives next
    // to config). Corrupt/truncated files log + start empty inside
    // `load_from_path`.
    mw_proxy::learned_transports::global_learned_transports()
        .load_from_path(&config_path.with_file_name(mw_proxy::learned_transports::FILE_NAME));
    // Hydrate the models.dev advertisement catalog (state file lives next to
    // config; corrupt/invalid files log + start empty — all inside
    // `load_from_path`, which re-runs the import validator).
    {
        let catalog_path = config_path.with_file_name(mw_core::models_dev::FILE_NAME);
        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap_or_else(|error| error.into_inner()) =
            mw_core::models_dev::load_from_path(&catalog_path);
    }
    let listen_host = args.host.unwrap_or_else(|| config.proxy.host.clone());
    mw_proxy::free_config::validate_startup(&config, &listen_host)
        .map_err(|errors| errors.join("\n"))?;

    let listen_port = args.port.unwrap_or(config.proxy.port);
    reject_unassigned_listen_port(listen_port)?;
    let addr = SocketAddr::new(
        listen_host
            .parse()
            .map_err(|e| format!("invalid listen host: {e}"))?,
        listen_port,
    );
    let router_build = mw_proxy::server::build_router_with_config_path_and_listener(
        manager.config_handle(),
        config_path.clone(),
        &listen_host,
    );
    error_capture
        .attach(&router_build.error_store)
        .map_err(|error| format!("failed to start diagnostic capture: {error}"))?;
    if !router_build.client_key_ready {
        return Err("Proxy client authentication could not be initialized; check the configured credential source.".into());
    }
    if !router_build.operator_auth_ready {
        return Err("Operator authentication could not be initialized; check the configured credential source.".into());
    }
    if !router_build.wrapper_credentials_ready {
        return Err(
            "Wrapper credentials could not be initialized; check the configured credential source."
                .into(),
        );
    }

    // Hydrate persisted judge learning & field-facts sidecars (next to config).
    {
        let creds = router_build.provider_credentials.snapshot();
        let chain_keys = mw_proxy::judge_learning_runtime::effective_chain_keys_with_credentials(
            &config, &creds,
        );
        let learning_store = mw_core::judge_learning::global_learned_store();
        let sidecar = mw_proxy::judge_learning_runtime::sidecar_path(&config_path);
        let now = chrono::Utc::now().timestamp();
        mw_proxy::judge_learning_runtime::load_learning_from_sidecar(
            learning_store,
            Some(sidecar.as_path()),
            &chain_keys,
            now,
            Some(router_build.error_store.as_ref()),
        )
        .await;
        let facts_sidecar =
            mw_proxy::judge_learning_runtime::field_facts_sidecar_path(&config_path);
        mw_proxy::judge_learning_runtime::load_field_facts_from_sidecar(
            mw_core::request_fields::FieldFacts::global(),
            Some(facts_sidecar.as_path()),
            Some(router_build.error_store.as_ref()),
        )
        .await;
        let writer_errors = router_build.error_store.clone();
        tokio::spawn(mw_proxy::judge_learning_runtime::run_persistence_writer(
            learning_store,
            Some(sidecar),
            writer_errors,
        ));
    }

    error_capture.install_panic_hook(router_build.total_panics.clone());
    // Allocation failures leave this local subsystem unavailable while the
    // proxy keeps serving. The runtime records a safe, actionable Errors entry;
    // an unready writer must never overwrite the unreadable sidecar.
    if let Ok(prepared) = router_build
        .allocations_runtime
        .prepare_config(config.allocations.clone(), chrono::Utc::now())
        .await
    {
        let _ = router_build.allocations_runtime.commit_config(prepared);
    }
    register_sigusr1_handler(router_build.kill_switch.clone())
        .map_err(|e| format!("failed to register SIGUSR1 kill switch handler: {e}"))?;
    // Local config-file watcher: validated hot-apply of direct config
    // edits + protected-file tamper alerts. config_watch.enabled=false
    // never spawns the task.
    mw_proxy::config_watcher::spawn_config_watcher(
        router_build.state.clone(),
        config_path.clone(),
        startup_config,
    )
    .await;
    // Pending asks reach the owner's desktop as one notification (plan H1-D).
    // Started here, by the executable only, so tests never post one.

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind {addr}: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|error| format!("failed to read the bound listener address: {error}"))?;
    mw_core::egress::register_self_listener(addr);
    let acceptor = if config.proxy.tls.enabled {
        Some(tls_acceptor(&config.proxy.tls).await?)
    } else {
        None
    };
    router_build
        .start_bound_listener(addr, acceptor.is_some())
        .await
        .map_err(|error| format!("failed to admit the bound listener: {error}"))?;

    let app = serving_session_cookie_policy(router_build.router, acceptor.as_ref());
    // Publish the instance only after the listener is owned.
    #[cfg(target_os = "macos")]
    let _instance_manifest = match mw_proxy::instance_manifest::publish_current(
        &config_path,
        addr,
        &serve_options,
        if background_run {
            mw_proxy::instance_manifest::LaunchMode::BackgroundRun
        } else {
            mw_proxy::instance_manifest::LaunchMode::Serve
        },
    ) {
        Ok(published) => Some(published),
        Err(error) => {
            tracing::warn!(%error, "instance record not published; upgrade restart may be unavailable");
            None
        }
    };
    #[cfg(target_os = "macos")]
    if let Some(instance) = background_instance.as_mut() {
        instance
            .mark_running()
            .map_err(|error| format!("failed to publish background running state: {error}"))?;
    }
    let mut allocations_writer = router_build.allocations_runtime.start_persistence_writer();

    let serve_result = if let Some(acceptor) = acceptor {
        let dynamic_acceptor = mw_proxy::tls_listener::DynamicTlsAcceptor::new(acceptor);
        router_build
            .state
            .attach_tls_acceptor(dynamic_acceptor.clone());
        tracing::info!(%addr, "mw-proxy listening with TLS");
        let (shutdown_started, shutdown_observer) = oneshot::channel();
        let shutdown = shutdown_signal(shutdown_started);
        use axum::serve::ListenerExt as _;
        let tls_listener = mw_proxy::tls_listener::TlsListener::new(
            listener,
            dynamic_acceptor,
            mw_proxy::tls_listener::TLS_HANDSHAKE_TIMEOUT,
            mw_proxy::tls_listener::MAX_CONCURRENT_TLS_HANDSHAKES,
        )
        .map_err(|error| format!("failed to initialize TLS listener: {error}"))?;
        let server = axum::serve(
            tls_listener.tap_io(|_| {}),
            app.into_make_service_with_connect_info::<mw_proxy::response::PeerConnectAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .into_future();
        await_bounded_server_drain(server, shutdown_observer, SERVER_DRAIN_TIMEOUT).await
    } else {
        tracing::info!(%addr, "mw-proxy listening");
        let (shutdown_started, shutdown_observer) = oneshot::channel();
        let shutdown = shutdown_signal(shutdown_started);
        let server = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<mw_proxy::response::PeerConnectAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .into_future();
        await_bounded_server_drain(server, shutdown_observer, SERVER_DRAIN_TIMEOUT).await
    };

    // The server has drained in-flight requests. Settle admitted leakage
    // diagnostics before Errors/Trace persistence captures shutdown failures.
    router_build
        .leakage_delivery
        .shutdown(std::time::Duration::from_secs(5))
        .await;

    match tokio::time::timeout(
        FINAL_STATE_FLUSH_TIMEOUT,
        router_build.allocations_runtime.stop_and_flush(),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::error!(%error, "allocation state final flush failed during shutdown")
        }
        Err(_) => tracing::error!(
            timeout_secs = FINAL_STATE_FLUSH_TIMEOUT.as_secs(),
            "allocation state final flush timed out; forced shutdown may lose recent facts"
        ),
    }
    match tokio::time::timeout(FINAL_WRITER_JOIN_TIMEOUT, &mut allocations_writer).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::error!(%error, "allocation persistence writer failed during shutdown")
        }
        Err(_) => {
            tracing::error!(
                timeout_secs = FINAL_WRITER_JOIN_TIMEOUT.as_secs(),
                "allocation persistence writer did not stop before the shutdown deadline"
            );
            allocations_writer.abort();
            let _ = allocations_writer.await;
        }
    }

    let shutdown_sidecar = mw_proxy::judge_learning_runtime::sidecar_path(&config_path);
    let shutdown_facts_sidecar =
        mw_proxy::judge_learning_runtime::field_facts_sidecar_path(&config_path);
    let shutdown_errors = router_build.error_store.clone();
    let diagnostics_flushed = run_blocking_with_deadline(
        "local diagnostic capture checkpoint",
        FINAL_BLOCKING_CHECKPOINT_TIMEOUT,
        move || {
            let learning_store = mw_core::judge_learning::global_learned_store();
            let empty_keep = std::collections::BTreeSet::new();
            mw_proxy::judge_learning_runtime::flush_learning_sidecar(
                learning_store,
                Some(shutdown_sidecar.as_path()),
                &empty_keep,
                Some(shutdown_errors.as_ref()),
            );
            mw_proxy::judge_learning_runtime::flush_field_facts_sidecar(
                mw_core::request_fields::FieldFacts::global(),
                Some(shutdown_facts_sidecar.as_path()),
                Some(shutdown_errors.as_ref()),
            );
            if let Err(error) = error_capture.flush() {
                eprintln!("mw-proxy: diagnostic capture checkpoint failed: {error}");
            }
        },
    )
    .await;
    if !diagnostics_flushed {
        tracing::error!("local diagnostic capture did not finish before shutdown");
    }
    #[cfg(target_os = "macos")]
    let background_stop_result = match background_instance.as_mut() {
        Some(instance) => instance
            .mark_stopped()
            .map_err(|error| format!("failed to publish background stopped state: {error}")),
        None => Ok(()),
    };
    #[cfg(not(target_os = "macos"))]
    let background_stop_result: Result<(), String> = Ok(());

    match (serve_result, background_stop_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(server_error), Ok(())) => Err(server_error),
        (Ok(()), Err(observation_error)) => Err(observation_error),
        (Err(server_error), Err(observation_error)) => {
            Err(format!("{server_error}; {observation_error}"))
        }
    }
}

/// The configuration file used when no `--config` is given.
fn default_config_path() -> Result<PathBuf, String> {
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    if let Some(path) = mw_core::config_paths::config_file_path() {
        return Ok(path);
    }
    mw_core::config_paths::runtime_paths()
        .map(|paths| paths.config_dir.join("config.json"))
        .map_err(|error| format!("failed to resolve default config path: {error}"))
}

fn console_log_filter(raw: Option<&str>) -> tracing_subscriber::filter::Targets {
    match raw {
        Some(raw) => raw.parse().unwrap_or_else(|_| {
            eprintln!("mw-proxy: ignoring invalid RUST_LOG filter");
            tracing_subscriber::filter::Targets::default()
        }),
        None => tracing_subscriber::filter::Targets::new().with_default(tracing::Level::INFO),
    }
}

const SERVER_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
const FINAL_STATE_FLUSH_TIMEOUT: Duration = Duration::from_secs(10);
const FINAL_WRITER_JOIN_TIMEOUT: Duration = Duration::from_secs(5);
const FINAL_BLOCKING_CHECKPOINT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
enum ShutdownStart {
    Requested(mw_proxy::platform_shutdown::ShutdownReason),
    ListenerFailed(String),
}

/// Resolves when the platform console asks the process to stop so axum can
/// finish in-flight requests. The observer starts the bounded drain clock at
/// the exact shutdown boundary instead of at server startup.
async fn shutdown_signal(started: oneshot::Sender<ShutdownStart>) {
    let event = match mw_proxy::platform_shutdown::wait_for_shutdown().await {
        Ok(reason) => {
            tracing::info!(%reason, "shutdown signal received");
            ShutdownStart::Requested(reason)
        }
        Err(error) => {
            tracing::error!(%error, "shutdown signal listener failed");
            ShutdownStart::ListenerFailed(error.to_string())
        }
    };
    let _ = started.send(event);
}

async fn await_bounded_server_drain<F, E>(
    server: F,
    mut shutdown_started: oneshot::Receiver<ShutdownStart>,
    timeout: Duration,
) -> Result<(), String>
where
    F: Future<Output = Result<(), E>>,
    E: std::fmt::Display,
{
    let mut server = Box::pin(server);
    tokio::select! {
        biased;
        result = &mut server => result.map_err(|error| format!("server error: {error}")),
        event = &mut shutdown_started => {
            match event {
                Ok(ShutdownStart::Requested(reason)) => {
                    tracing::info!(%reason, timeout_secs = timeout.as_secs(), "bounded server drain started");
                }
                Ok(ShutdownStart::ListenerFailed(error)) => {
                    tracing::error!(%error, timeout_secs = timeout.as_secs(), "server drain started after shutdown-listener failure");
                }
                Err(_) => {
                    return Err("shutdown coordination ended before the server stopped".to_string());
                }
            }
            match tokio::time::timeout(timeout, &mut server).await {
                Ok(result) => result.map_err(|error| format!("server error: {error}")),
                Err(_) => {
                    tracing::error!(
                        timeout_secs = timeout.as_secs(),
                        "server graceful drain timed out; dropping active connections"
                    );
                    Err(format!(
                        "server graceful drain exceeded {} seconds; active connections were terminated",
                        timeout.as_secs()
                    ))
                }
            }
        }
    }
}

async fn run_blocking_with_deadline<F>(label: &'static str, timeout: Duration, work: F) -> bool
where
    F: FnOnce() + Send + 'static,
{
    let (finished_tx, finished_rx) = oneshot::channel();
    let spawn = std::thread::Builder::new()
        .name("mw-shutdown".to_string())
        .spawn(move || {
            work();
            let _ = finished_tx.send(());
        });
    if let Err(error) = spawn {
        tracing::error!(%error, %label, "failed to start shutdown checkpoint worker");
        return false;
    }
    match tokio::time::timeout(timeout, finished_rx).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) => {
            tracing::error!(%label, "shutdown checkpoint worker exited without completion notice");
            false
        }
        Err(_) => {
            tracing::error!(%label, timeout_secs = timeout.as_secs(), "shutdown checkpoint timed out");
            false
        }
    }
}

fn serving_session_cookie_policy(
    app: axum::Router,
    acceptor: Option<&TlsAcceptor>,
) -> axum::Router {
    if acceptor.is_some() {
        app.layer(axum::Extension(
            mw_proxy::peer_cluster::InboundTlsTransport(true),
        ))
        .layer(axum::middleware::map_response(
            mw_proxy::secure_session_cookie,
        ))
    } else {
        app
    }
}

async fn tls_acceptor(tls: &ProxyTlsConfig) -> Result<TlsAcceptor, String> {
    mw_proxy::tls_listener::build_tls_acceptor(tls).await
}

#[cfg(target_os = "macos")]
fn create_background_config_directory(path: &std::path::Path) -> std::io::Result<()> {
    // The LaunchAgent installer creates and verifies this leaf before writing
    // the plist. Revalidate it in the child and fail closed if the helper was
    // bypassed, an ancestor changed, or an unsafe existing directory is used.
    // The native protected backend opens every ancestor without following
    // links and creates only the final private directory.
    mw_core::sensitive_file::create_private_directory(path)
}

async fn run_openai_auth_login(args: AuthOpenAiLoginArgs) -> Result<(), String> {
    install_tls_provider_from_optional_config(None);
    let session = mw_proxy::provider_auth::prepare_openai_oauth_login(
        mw_proxy::provider_auth::OpenAiOAuthLoginConfig {
            credential_ref: args.credential_ref,
            client_id: args.client_id,
            client_secret: args.client_secret,
            authorize_url: args.authorize_url,
            token_url: args.token_url,
            scopes: args.scopes,
            callback_port: args.callback_port,
            timeout_secs: args.timeout_secs,
            store_dir: None,
            use_chatgpt_defaults: false,
            force_overwrite: false,
        },
    )
    .await?;
    println!("Open this URL to authorize OpenAI OAuth:");
    println!("{}", session.authorization_url());
    println!("Waiting for callback at {}", session.redirect_uri());
    // The token exchange carries the code and the PKCE verifier: it never
    // follows a redirect.
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| format!("failed to build OpenAI OAuth token client: {error}"))?;
    let result = session.complete(client).await?;
    println!(
        "Saved OpenAI OAuth credential to {}",
        result.credential_path.display()
    );
    if let Some(expires_at) = result.credential.expires_at {
        println!("Access token expires_at: {expires_at}");
    }
    Ok(())
}

async fn check_protected_config_exists(config_path: &Path) -> Result<bool, String> {
    let path = config_path.to_path_buf();
    let result = tokio::task::spawn_blocking(move || {
        mw_core::sensitive_file::open_protected_file(
            &path,
            mw_core::sensitive_file::ProtectedFileAccess::ReadOnly,
        )
        .map(|_| ())
    })
    .await
    .map_err(|_| "IO worker failed checking config path".to_string())?;
    match result {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!(
            "failed to access config {}: {error}",
            config_path.display()
        )),
    }
}

/// `models-dev import` — fetch, validate, and persist the models.dev
/// advertisement catalog beside the config file (same path the proxy uses
/// for hydration). Prints the imported counts; exits non-zero with the
/// error details on failure.
async fn run_models_dev_import(config_path: Option<PathBuf>) -> Result<(), String> {
    let config_path = config_path.map(Ok).unwrap_or_else(default_config_path)?;
    install_tls_provider_from_optional_config(Some(&config_path));
    let store_path = config_path.with_file_name(mw_core::models_dev::FILE_NAME);
    let catalog = mw_core::models_dev::import()
        .await
        .map_err(|error| format!("models.dev import failed: {error}"))?;
    mw_core::models_dev::persist(&catalog, &store_path).map_err(|error| {
        format!(
            "failed to persist models.dev catalog to {}: {error}",
            store_path.display()
        )
    })?;
    let models = catalog
        .providers
        .values()
        .map(|entry| entry.models.len())
        .sum::<usize>();
    println!(
        "imported models.dev catalog: {} providers, {models} models (fetched_at {})",
        catalog.providers.len(),
        catalog.fetched_at
    );
    Ok(())
}

#[cfg(unix)]
fn register_sigusr1_handler(kill_switch: Arc<KillSwitchState>) -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};

    // SIGUSR1 activates the signal-source kill switch. SIGUSR2 deactivates it,
    // so a misfire (or a deliberate panic-button press during testing) can be
    // cleared without a proxy restart.
    let mut activate = signal(SignalKind::user_defined1())?;
    let activate_kill_switch = kill_switch.clone();
    tokio::spawn(async move {
        while activate.recv().await.is_some() {
            activate_kill_switch
                .set_source(KillSwitchSource::Signal, true)
                .await;
        }
    });

    let mut deactivate = signal(SignalKind::user_defined2())?;
    tokio::spawn(async move {
        while deactivate.recv().await.is_some() {
            kill_switch
                .set_source(KillSwitchSource::Signal, false)
                .await;
        }
    });

    Ok(())
}

#[cfg(not(unix))]
fn register_sigusr1_handler(_kill_switch: Arc<KillSwitchState>) -> std::io::Result<()> {
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Args {
    command: Command,
    config: Option<PathBuf>,
    host: Option<String>,
    port: Option<u16>,
    help: bool,
    version: bool,
    init: bool,
    tui: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Serve,
    #[cfg(target_os = "macos")]
    InstallerRestart(mw_proxy::macos_installer_restart::Action),
    PackagePathCheck(mw_proxy::package_paths::PackagePathPhase),
    Background(BackgroundArgs),
    CheckAllocation {
        command: String,
        route: Option<String>,
        tool: String,
    },
    /// `check [--config <path>] [--tool <name>] <command>`: what the
    /// heuristics and arbitration decide for one command (`command_check`);
    /// read-only, no judge, no audit, never serves.
    Check {
        command: String,
        tool: String,
    },
    AuthOpenAiLogin(AuthOpenAiLoginArgs),
    Init {
        preset: Option<mw_core::config::PresetId>,
        non_interactive: bool,
        force: bool,
    },
    Doctor {
        action: mw_proxy::doctor::DoctorAction,
        password_stdin: bool,
        strict: bool,
        json: bool,
    },
    ModelsDevImport,
    Storage(StorageAction),
    Mcp(McpArgs),
    McpPins(McpPinsArgs),
    Tools(mw_proxy::tools_cli::ToolsCliArgs),
    Session(Option<mw_proxy::session_cli::SessionCliArgs>),
    Approvals(ApprovalsCliArgs),
    ValidateConfig(PathBuf),
    /// `ha ...`: commercial Pro/Enterprise multi-proxy HA ingress (refused in CE).
    Ha,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ApprovalsCliArgs {
    action: mw_proxy::approvals_cli::CliAction,
    json: bool,
    operator_token_stdin: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StorageAction {
    Plan,
    Apply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BackgroundArgs {
    action: BackgroundAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackgroundAction {
    Install,
    Run,
    Start,
    Stop,
    Status,
    Uninstall,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct McpArgs {
    server: Option<String>,
    child: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum McpPinsAction {
    List {
        server: Option<String>,
    },
    Approve {
        server: String,
        tool: Option<String>,
        all: bool,
        digest: Option<String>,
    },
    Reset {
        server: String,
        tool: Option<String>,
        all: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct McpPinsArgs {
    action: McpPinsAction,
    json: bool,
    operator_token_stdin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuthOpenAiLoginArgs {
    credential_ref: String,
    client_id: String,
    client_secret: Option<String>,
    authorize_url: String,
    token_url: String,
    scopes: Vec<String>,
    callback_port: Option<u16>,
    timeout_secs: u64,
}

impl Args {
    fn parse<I>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = String>,
    {
        let args = args.into_iter().collect::<Vec<_>>();
        #[cfg(target_os = "macos")]
        if args.first().is_some_and(|arg| arg == "installer-restart") {
            let action = match args.get(1).map(String::as_str) {
                Some("commit") if args.len() == 2 => {
                    mw_proxy::macos_installer_restart::Action::Commit
                }
                Some("worker") if args.len() == 2 => {
                    mw_proxy::macos_installer_restart::Action::Worker
                }
                _ => {
                    return Err(
                        "installer-restart accepts only a fixed action, without overrides".into(),
                    );
                }
            };
            return Ok(Self {
                command: Command::InstallerRestart(action),
                config: None,
                host: None,
                port: None,
                help: false,
                version: false,
                init: false,
                tui: false,
            });
        }
        if args.first().is_some_and(|arg| arg == "package-path-check") {
            return parse_package_path_command(args.into_iter().skip(1));
        }
        if args.first().is_some_and(|arg| arg == "ha") {
            return parse_ha_command(args.into_iter().skip(1));
        }

        let mut storage_index = 0;
        while matches!(
            args.get(storage_index).map(String::as_str),
            Some("--config" | "-c")
        ) && args.get(storage_index + 1).is_some()
        {
            storage_index += 2;
        }
        if args.get(storage_index).is_some_and(|arg| arg == "storage") {
            return parse_storage_command(
                args[..storage_index]
                    .iter()
                    .cloned()
                    .chain(args[storage_index + 1..].iter().cloned()),
            );
        }
        if args.first().is_some_and(|arg| arg == "init") {
            return parse_init_command(args.into_iter().skip(1));
        }
        if args.first().is_some_and(|arg| arg == "models-dev") {
            return parse_models_dev_command(args.into_iter().skip(1));
        }
        if args.first().is_some_and(|arg| arg == "check") {
            return parse_check_command(args.into_iter().skip(1));
        }
        if args.first().is_some_and(|arg| arg == "background") {
            return parse_background_command(args.into_iter().skip(1));
        }
        if args.first().is_some_and(|arg| arg == "auth") {
            return parse_auth_command(args.into_iter().skip(1));
        }
        if args.first().is_some_and(|arg| arg == "doctor") {
            return parse_doctor_command(args.into_iter().skip(1));
        }
        if args.first().is_some_and(|arg| arg == "mcp") {
            return parse_mcp_command(args.into_iter().skip(1));
        }
        if args.first().is_some_and(|arg| arg == "tools") {
            let (tools_args, cfg) =
                mw_proxy::tools_cli::parse_tools_cli_args(args.into_iter().skip(1))?;
            return Ok(Args {
                command: Command::Tools(tools_args),
                config: cfg,
                host: None,
                port: None,
                help: false,
                version: false,
                init: false,
                tui: false,
            });
        }
        if args
            .get(storage_index)
            .is_some_and(|arg| matches!(arg.as_str(), "session" | "sessions"))
        {
            let mut leading_config: Option<PathBuf> = None;
            let mut i = 0;
            while i + 1 < storage_index {
                if matches!(args[i].as_str(), "--config" | "-c") {
                    leading_config = Some(PathBuf::from(&args[i + 1]));
                }
                i += 2;
            }
            let rest: Vec<String> = if args[storage_index] == "sessions" {
                std::iter::once("sessions".to_string())
                    .chain(args[storage_index + 1..].iter().cloned())
                    .collect()
            } else {
                args[storage_index + 1..].to_vec()
            };
            let (session_args, sub_cfg) = mw_proxy::session_cli::parse_session_cli_args(rest)?;
            if leading_config.is_some() && sub_cfg.is_some() {
                return Err("session accepts --config only once".into());
            }
            return Ok(Args {
                command: Command::Session(session_args),
                config: leading_config.or(sub_cfg),
                host: None,
                port: None,
                help: false,
                version: false,
                init: false,
                tui: false,
            });
        }
        if args
            .get(storage_index)
            .is_some_and(|arg| matches!(arg.as_str(), "approvals" | "approve" | "deny"))
        {
            return parse_approvals_cli_command(
                &args[..storage_index],
                args[storage_index].as_str(),
                args[storage_index + 1..].iter().cloned(),
            );
        }
        let mut config = None;
        let mut host = None;
        let mut port = None;
        let mut help = false;
        let mut version = false;
        let mut init = false;
        let mut init_preset: Option<mw_core::config::PresetId> = None;
        let mut tui = false;
        let mut check_allocation = None;
        let mut allocation_route = None;
        let mut allocation_tool = None;
        let mut validate_config: Option<PathBuf> = None;
        let mut iter = args.into_iter();

        while let Some(arg) = iter.next() {
            if let Some(raw) = parse_equals_flag(&arg, &["--validate-config="])? {
                validate_config = Some(PathBuf::from(raw));
                continue;
            }
            if let Some(raw) = parse_equals_flag(&arg, &["--preset="])? {
                init_preset = Some(mw_core::config::PresetId::parse(&raw).ok_or_else(|| {
                    format!(
                        "unknown preset '{raw}': expected recommended, battle-tested, relaxed, or paranoid"
                    )
                })?);
                continue;
            }
            match arg.as_str() {
                "--config" | "-c" => {
                    config = Some(PathBuf::from(next_value(&mut iter, &arg)?));
                }
                "--validate-config" => {
                    validate_config = Some(PathBuf::from(next_value(&mut iter, &arg)?));
                }
                "--host" => {
                    host = Some(next_value(&mut iter, &arg)?);
                }
                "--port" => {
                    let raw = next_value(&mut iter, &arg)?;
                    port = Some(
                        raw.parse()
                            .map_err(|e| format!("invalid --port value {raw}: {e}"))?,
                    );
                }
                "--init" => init = true,
                "--preset" => {
                    let raw = next_value(&mut iter, &arg)?;
                    init_preset = Some(mw_core::config::PresetId::parse(&raw).ok_or_else(|| {
                        format!(
                            "unknown preset '{raw}': expected recommended, battle-tested, relaxed, or paranoid"
                        )
                    })?);
                }
                "--check-allocation" => check_allocation = Some(next_value(&mut iter, &arg)?),
                "--route" => allocation_route = Some(next_value(&mut iter, &arg)?),
                "--tool" => allocation_tool = Some(next_value(&mut iter, &arg)?),
                "--tui" => tui = true,
                "--help" | "-h" => help = true,
                "--version" => version = true,
                other => return Err(format!("unknown argument: {other}")),
            }
        }

        if init_preset.is_some() && !init {
            return Err("--preset requires --init (or use `mw-proxy init --preset <name>`)".into());
        }
        if let Some(preset) = init_preset {
            return Ok(Self {
                command: Command::Init {
                    preset: Some(preset),
                    non_interactive: false,
                    force: false,
                },
                config,
                host: None,
                port: None,
                help,
                version,
                init: false,
                tui: false,
            });
        }
        if let Some(path) = validate_config {
            return Ok(Self {
                command: Command::ValidateConfig(path),
                config,
                host,
                port,
                help,
                version,
                init,
                tui,
            });
        }

        if check_allocation.is_none() && (allocation_route.is_some() || allocation_tool.is_some()) {
            return Err("--route and --tool require --check-allocation".into());
        }
        if check_allocation.is_some() && (init || tui || host.is_some() || port.is_some()) {
            return Err(
                "--check-allocation cannot be combined with serving or initialization options"
                    .into(),
            );
        }
        let command = match check_allocation {
            Some(command) => Command::CheckAllocation {
                command,
                route: allocation_route,
                tool: allocation_tool.unwrap_or_else(|| "bash".into()),
            },
            None => Command::Serve,
        };
        Ok(Self {
            command,
            config,
            host,
            port,
            help,
            version,
            init,
            tui,
        })
    }
}

fn parse_package_path_command<I>(args: I) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let mut args = args.into_iter();
    let phase = args
        .next()
        .ok_or_else(|| "package-path-check requires one phase".to_string())?
        .parse::<mw_proxy::package_paths::PackagePathPhase>()?;
    if args.next().is_some() {
        return Err(
            "package-path-check accepts only one fixed phase; no configuration or path overrides"
                .into(),
        );
    }
    Ok(Args {
        command: Command::PackagePathCheck(phase),
        config: None,
        host: None,
        port: None,
        help: false,
        version: false,
        init: false,
        tui: false,
    })
}

fn parse_background_command<I>(args: I) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let action = match iter.next().as_deref() {
        Some("install") => BackgroundAction::Install,
        Some("run") => BackgroundAction::Run,
        Some("start") => BackgroundAction::Start,
        Some("stop") => BackgroundAction::Stop,
        Some("status") => BackgroundAction::Status,
        Some("uninstall") => BackgroundAction::Uninstall,
        Some(other) => return Err(format!("unsupported background action: {other}")),
        None => {
            return Err(
                "missing background action; expected install, run, start, stop, status, or uninstall"
                    .to_string(),
            );
        }
    };
    let mut config = None;
    let mut init = false;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--config" | "-c" => {
                if config.is_some() {
                    return Err("background command accepts --config only once".to_string());
                }
                config = Some(PathBuf::from(next_value(&mut iter, &arg)?));
            }
            "--init" => {
                if init {
                    return Err("background command accepts --init only once".to_string());
                }
                init = true;
            }
            other => return Err(format!("unknown background argument: {other}")),
        }
    }
    if init && action != BackgroundAction::Run {
        return Err("background --init is valid only for the run action".to_string());
    }
    let config = config.ok_or_else(|| {
        "background command requires an explicit absolute --config <PATH>".to_string()
    })?;
    if !config.is_absolute()
        || config
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(
            "background command requires an absolute --config path without parent traversal"
                .to_string(),
        );
    }
    Ok(Args {
        command: Command::Background(BackgroundArgs { action }),
        config: Some(config),
        host: None,
        port: None,
        help: false,
        version: false,
        init,
        tui: false,
    })
}

fn parse_storage_command<I>(args: I) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let mut config = None;
    let mut action = None;
    let mut migrate = false;
    let mut help = false;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "migrate" if !migrate => migrate = true,
            "--plan" if action.is_none() => action = Some(StorageAction::Plan),
            "--apply" if action.is_none() => action = Some(StorageAction::Apply),
            "--config" | "-c" => {
                if config.is_some() {
                    return Err("storage migrate accepts --config only once".into());
                }
                config = Some(PathBuf::from(next_value(&mut iter, &arg)?));
            }
            "--help" | "-h" => help = true,
            "--plan" | "--apply" => {
                return Err("storage migrate accepts exactly one of --plan or --apply".into());
            }
            other => return Err(format!("unknown storage argument: {other}")),
        }
    }
    if !migrate && !help {
        return Err(
            "storage command requires `migrate` (run `mw-proxy storage --help` for usage)".into(),
        );
    }
    if !help && action.is_none() {
        return Err("storage migrate requires --plan or --apply".into());
    }
    let action = action.unwrap_or(StorageAction::Plan);
    Ok(Args {
        command: Command::Storage(action),
        config,
        host: None,
        port: None,
        help,
        version: false,
        init: false,
        tui: false,
    })
}

#[cfg(target_os = "macos")]
async fn run_background_command(
    background: BackgroundArgs,
    config_path: Option<PathBuf>,
) -> Result<(), String> {
    let config_path = config_path
        .ok_or_else(|| "background command requires an explicit --config path".to_string())?;
    let executable = std::env::current_exe()
        .map_err(|error| format!("failed to resolve the current executable: {error}"))?;
    let executable = std::fs::canonicalize(&executable)
        .map_err(|error| format!("failed to canonicalize the current executable: {error}"))?;
    let spec = mw_proxy::background::Spec::new(executable, config_path);
    let status = match background.action {
        BackgroundAction::Install => mw_proxy::background::install(&spec),
        BackgroundAction::Start => mw_proxy::background::start(&spec)
            .and_then(|started| background_status_with_observation(&spec, started)),
        BackgroundAction::Status => mw_proxy::background::status(&spec, None)
            .and_then(|native| background_status_with_observation(&spec, native)),
        BackgroundAction::Stop => {
            match mw_proxy::background::status(&spec, None)
                .and_then(|native| background_runtime_observation(&spec, &native))
            {
                Ok(observation) => mw_proxy::background::stop(&spec, observation.as_ref()).await,
                Err(error) => Err(error),
            }
        }
        BackgroundAction::Uninstall => {
            match mw_proxy::background::status(&spec, None)
                .and_then(|native| background_runtime_observation(&spec, &native))
            {
                Ok(observation) => {
                    mw_proxy::background::uninstall(&spec, observation.as_ref()).await
                }
                Err(error) => Err(error),
            }
        }
        BackgroundAction::Run => {
            return Err("background run is an internal serving action".to_string());
        }
    }
    .map_err(|error| format!("background {:?} failed: {error}", background.action))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&status)
            .map_err(|error| format!("failed to encode background status: {error}"))?
    );
    Ok(())
}

#[cfg(target_os = "macos")]
fn background_runtime_observation(
    spec: &mw_proxy::background::Spec,
    native: &mw_proxy::background::Status,
) -> Result<Option<mw_proxy::background::RuntimeObservation>, std::io::Error> {
    if native.running == Some(true) {
        mw_proxy::background_runtime::runtime_observation(spec)
    } else {
        Ok(None)
    }
}

#[cfg(target_os = "macos")]
fn background_status_with_observation(
    spec: &mw_proxy::background::Spec,
    native: mw_proxy::background::Status,
) -> Result<mw_proxy::background::Status, std::io::Error> {
    match background_runtime_observation(spec, &native)? {
        Some(observation) => mw_proxy::background::status(spec, Some(&observation)),
        None => Ok(native),
    }
}

#[cfg(not(target_os = "macos"))]
async fn run_background_command(
    background: BackgroundArgs,
    _config_path: Option<PathBuf>,
) -> Result<(), String> {
    let _ = background;
    Err("background execution is supported only on macOS in Community Edition".to_string())
}

/// `init [--config <PATH>] [--preset <recommended|battle-tested|relaxed|paranoid>] [--non-interactive] [--force]`
fn parse_init_command<I>(args: I) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let mut config = None;
    let mut preset = None;
    let mut non_interactive = false;
    let mut force = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if let Some(raw) = parse_equals_flag(&arg, &["--config=", "-c="])? {
            config = Some(PathBuf::from(raw));
        } else if let Some(raw) = parse_equals_flag(&arg, &["--preset="])? {
            preset = Some(mw_core::config::PresetId::parse(&raw).ok_or_else(|| {
                format!("unknown preset '{raw}': expected recommended, battle-tested, relaxed, or paranoid")
            })?);
        } else {
            match arg.as_str() {
                "--config" | "-c" => config = Some(PathBuf::from(next_value(&mut iter, &arg)?)),
                "--preset" => {
                    let raw = next_value(&mut iter, &arg)?;
                    preset = Some(mw_core::config::PresetId::parse(&raw).ok_or_else(|| {
                        format!(
                            "unknown preset '{raw}': expected recommended, battle-tested, relaxed, or paranoid"
                        )
                    })?);
                }
                "--non-interactive" => non_interactive = true,
                "--force" => force = true,
                "--help" | "-h" => {
                    return Ok(Args {
                        command: Command::Serve,
                        config: None,
                        host: None,
                        port: None,
                        help: true,
                        version: false,
                        init: false,
                        tui: false,
                    });
                }
                other => return Err(format!("unknown init argument: {other}")),
            }
        }
    }
    Ok(Args {
        command: Command::Init {
            preset,
            non_interactive,
            force,
        },
        config,
        host: None,
        port: None,
        help: false,
        version: false,
        init: false,
        tui: false,
    })
}

fn parse_check_command<I>(args: I) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let mut config = None;
    let mut tool = None;
    let mut command = None;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                return Ok(Args {
                    command: Command::Serve,
                    config: None,
                    host: None,
                    port: None,
                    help: true,
                    version: false,
                    init: false,
                    tui: false,
                });
            }
            "--config" | "-c" => config = Some(PathBuf::from(next_value(&mut iter, &arg)?)),
            "--tool" => tool = Some(next_value(&mut iter, &arg)?),
            "--" => {
                let rest: Vec<String> = iter.by_ref().collect();
                if command.is_some() || rest.len() != 1 {
                    return Err(
                        "check takes one quoted command, e.g. mw-proxy check \"rm -rf /\"".into(),
                    );
                }
                command = rest.into_iter().next();
            }
            other if other.starts_with('-') && command.is_none() => {
                return Err(format!("unknown check argument: {other}"));
            }
            _ if command.is_some() => {
                return Err(
                    "check takes one quoted command, e.g. mw-proxy check \"rm -rf /\"".into(),
                );
            }
            _ => command = Some(arg),
        }
    }
    let command = command
        .filter(|command| !command.trim().is_empty())
        .ok_or("check needs a command, e.g. mw-proxy check \"rm -rf /\"")?;
    Ok(Args {
        command: Command::Check {
            command,
            tool: tool.unwrap_or_else(|| "bash".into()),
        },
        config,
        host: None,
        port: None,
        help: false,
        version: false,
        init: false,
        tui: false,
    })
}

fn parse_models_dev_command<I>(args: I) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let action = iter
        .next()
        .ok_or_else(|| "missing models-dev action; expected: models-dev import".to_string())?;
    if matches!(action.as_str(), "--help" | "-h") {
        return Ok(Args {
            command: Command::Serve,
            config: None,
            host: None,
            port: None,
            help: true,
            version: false,
            init: false,
            tui: false,
        });
    }
    if action != "import" {
        return Err(format!("unsupported models-dev action: {action}"));
    }
    let mut config = None;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                return Ok(Args {
                    command: Command::Serve,
                    config: None,
                    host: None,
                    port: None,
                    help: true,
                    version: false,
                    init: false,
                    tui: false,
                });
            }
            "--config" | "-c" => config = Some(PathBuf::from(next_value(&mut iter, &arg)?)),
            other => return Err(format!("unknown models-dev import argument: {other}")),
        }
    }
    Ok(Args {
        command: Command::ModelsDevImport,
        config,
        host: None,
        port: None,
        help: false,
        version: false,
        init: false,
        tui: false,
    })
}

/// `mcp` subcommand — `mw-proxy mcp [--config <PATH>] [--server <NAME>] -- <child...>`
/// or `mw-proxy mcp pins <list|approve|reset> ...`.
fn parse_mcp_command<I>(args: I) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let items: Vec<String> = args.into_iter().collect();
    if items.first().is_some_and(|arg| arg == "pins") {
        return parse_mcp_pins_command(items.into_iter().skip(1), None);
    }
    let mut iter = items.into_iter();
    let mut config = None;
    let mut server = None;
    let mut child = Vec::new();
    let mut after_dashdash = false;
    while let Some(arg) = iter.next() {
        if after_dashdash {
            child.push(arg);
            continue;
        }
        if arg == "pins" && server.is_none() && child.is_empty() {
            return parse_mcp_pins_command(iter, config);
        }
        if let Some(raw) = parse_equals_flag(&arg, &["--config=", "-c="])? {
            config = Some(PathBuf::from(raw));
            continue;
        }
        match arg.as_str() {
            "--help" | "-h" => {
                return Ok(Args {
                    command: Command::Serve,
                    config: None,
                    host: None,
                    port: None,
                    help: true,
                    version: false,
                    init: false,
                    tui: false,
                });
            }
            "--" => after_dashdash = true,
            "--config" | "-c" => config = Some(PathBuf::from(next_value(&mut iter, &arg)?)),
            "--server" | "-s" => {
                let value = next_value(&mut iter, &arg)?;
                if value.trim().is_empty() {
                    return Err("--server requires a non-empty server name".to_string());
                }
                server = Some(value);
            }
            other => return Err(format!("unknown mcp argument: {other}")),
        }
    }
    if after_dashdash && child.is_empty() {
        return Err(
            "mcp gateway requires a child command after `--`: mw-proxy mcp [--config <PATH>] [--server <NAME>] -- <command...>"
                .to_string(),
        );
    }
    Ok(Args {
        command: Command::Mcp(McpArgs { server, child }),
        config,
        host: None,
        port: None,
        help: false,
        version: false,
        init: false,
        tui: false,
    })
}

fn parse_mcp_pins_command<I>(args: I, initial_config: Option<PathBuf>) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let Some(subcommand) = iter.next() else {
        return Err("mcp pins requires a subcommand: `list`, `approve`, or `reset`".to_string());
    };
    let mut config = initial_config;
    let mut server_flag: Option<String> = None;
    let mut digest_flag: Option<String> = None;
    let mut all = false;
    let mut json = false;
    let mut operator_token_stdin = false;
    let mut positional: Vec<String> = Vec::new();

    while let Some(arg) = iter.next() {
        if let Some(raw) = parse_equals_flag(&arg, &["--config=", "-c="])? {
            if config.is_some() {
                return Err("mcp pins accepts --config only once".to_string());
            }
            config = Some(PathBuf::from(raw));
            continue;
        }
        if let Some(raw) = parse_equals_flag(&arg, &["--server=", "-s="])? {
            if raw.trim().is_empty() {
                return Err("--server requires a non-empty server name".to_string());
            }
            server_flag = Some(raw);
            continue;
        }
        if let Some(raw) = parse_equals_flag(&arg, &["--digest="])? {
            digest_flag = Some(raw);
            continue;
        }
        match arg.as_str() {
            "--config" | "-c" => {
                if config.is_some() {
                    return Err("mcp pins accepts --config only once".to_string());
                }
                config = Some(PathBuf::from(next_value(&mut iter, &arg)?));
            }
            "--server" | "-s" => {
                let value = next_value(&mut iter, &arg)?;
                if value.trim().is_empty() {
                    return Err("--server requires a non-empty server name".to_string());
                }
                server_flag = Some(value);
            }
            "--digest" => {
                digest_flag = Some(next_value(&mut iter, &arg)?);
            }
            "--all" => all = true,
            "--json" => json = true,
            "--operator-token-stdin" => operator_token_stdin = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown mcp pins argument: {other}"));
            }
            other => positional.push(other.to_string()),
        }
    }

    let action = match subcommand.as_str() {
        "list" => {
            if all || digest_flag.is_some() || !positional.is_empty() {
                return Err(
                    "usage: mw-proxy mcp pins list [--config <PATH>] [--server <NAME>] [--json]"
                        .to_string(),
                );
            }
            McpPinsAction::List {
                server: server_flag,
            }
        }
        "approve" => {
            if server_flag.is_some() {
                return Err(
                    "usage: mw-proxy mcp pins approve <server> [<tool>|--all] [--digest <64-hex>] [--config <PATH>]"
                        .to_string(),
                );
            }
            let (server, tool) = match positional.as_slice() {
                [server] if all => (server.clone(), None),
                [server, tool] if !all => (server.clone(), Some(tool.clone())),
                _ => {
                    return Err(
                        "usage: mw-proxy mcp pins approve <server> [<tool>|--all] [--digest <64-hex>] [--config <PATH>]"
                            .to_string(),
                    );
                }
            };
            if all && digest_flag.is_some() {
                return Err("--digest cannot be combined with --all".to_string());
            }
            let digest = match digest_flag {
                Some(raw) => Some(mw_core::mcp_pins::normalize_sha256_hex(&raw).ok_or_else(
                    || "--digest must be a 64-character hex SHA-256 digest".to_string(),
                )?),
                None => None,
            };
            McpPinsAction::Approve {
                server,
                tool,
                all,
                digest,
            }
        }
        "reset" => {
            if server_flag.is_some() || digest_flag.is_some() {
                return Err(
                    "usage: mw-proxy mcp pins reset <server> [<tool>|--all] [--config <PATH>]"
                        .to_string(),
                );
            }
            let (server, tool) = match positional.as_slice() {
                [server] if all => (server.clone(), None),
                [server, tool] if !all => (server.clone(), Some(tool.clone())),
                _ => {
                    return Err(
                        "usage: mw-proxy mcp pins reset <server> [<tool>|--all] [--config <PATH>]"
                            .to_string(),
                    );
                }
            };
            McpPinsAction::Reset { server, tool, all }
        }
        other => {
            return Err(format!(
                "unknown mcp pins subcommand '{other}' (expected `list`, `approve`, or `reset`)"
            ));
        }
    };

    Ok(Args {
        command: Command::McpPins(McpPinsArgs {
            action,
            json,
            operator_token_stdin,
        }),
        config,
        host: None,
        port: None,
        help: false,
        version: false,
        init: false,
        tui: false,
    })
}

fn parse_approvals_cli_command<I>(leading: &[String], verb: &str, rest: I) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let mut config: Option<PathBuf> = None;
    let mut leading_iter = leading.iter().cloned();
    while let Some(arg) = leading_iter.next() {
        if let Some(raw) = parse_equals_flag(&arg, &["--config=", "-c="])? {
            if config.is_some() {
                return Err(format!("{verb} accepts --config only once"));
            }
            config = Some(PathBuf::from(raw));
            continue;
        }
        match arg.as_str() {
            "--config" | "-c" => {
                if config.is_some() {
                    return Err(format!("{verb} accepts --config only once"));
                }
                config = Some(PathBuf::from(next_value(&mut leading_iter, &arg)?));
            }
            other => {
                return Err(format!("{verb} does not accept leading option {other}"));
            }
        }
    }

    let mut json = false;
    let mut operator_token_stdin = false;
    let mut help = false;
    let mut reason: Option<String> = None;
    let mut once = false;
    let mut positional: Vec<String> = Vec::new();
    let mut iter = rest.into_iter();
    while let Some(arg) = iter.next() {
        if let Some(raw) = parse_equals_flag(&arg, &["--config=", "-c="])? {
            if config.is_some() {
                return Err(format!("{verb} accepts --config only once"));
            }
            config = Some(PathBuf::from(raw));
            continue;
        }
        if let Some(raw) = parse_equals_flag(&arg, &["--reason="])? {
            if verb == "approvals" {
                return Err("--reason is valid only with approve or deny".to_string());
            }
            if reason.is_some() {
                return Err(format!("{verb} accepts --reason only once"));
            }
            reason = Some(raw);
            continue;
        }
        match arg.as_str() {
            "--config" | "-c" => {
                if config.is_some() {
                    return Err(format!("{verb} accepts --config only once"));
                }
                config = Some(PathBuf::from(next_value(&mut iter, &arg)?));
            }
            "--reason" => {
                if verb == "approvals" {
                    return Err("--reason is valid only with approve or deny".to_string());
                }
                if reason.is_some() {
                    return Err(format!("{verb} accepts --reason only once"));
                }
                reason = Some(next_value(&mut iter, &arg)?);
            }
            "--once" => {
                if verb != "approve" {
                    return Err("--once is valid only with `approve`".to_string());
                }
                once = true;
            }
            "--json" => json = true,
            "--operator-token-stdin" => operator_token_stdin = true,
            "--help" | "-h" => help = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown {verb} argument: {other}"));
            }
            other => positional.push(other.to_string()),
        }
    }

    let action = match verb {
        "approvals" => {
            match positional.as_slice() {
                [] => {}
                [sub] if sub == "list" => {}
                [other] => return Err(format!("unsupported approvals subcommand: {other}")),
                _ => return Err("approvals accepts at most one subcommand (`list`)".to_string()),
            }
            mw_proxy::approvals_cli::CliAction::List
        }
        "approve" => {
            let target = match positional.as_slice() {
                [target] => target.clone(),
                [] if help => String::new(),
                [] => {
                    return Err(
                        "approve requires an approval id prefix or token: mw-proxy approve <ID_OR_TOKEN> [--reason <TEXT>] [--once]"
                            .to_string(),
                    );
                }
                _ => return Err("approve accepts a single <ID_OR_TOKEN> argument".to_string()),
            };
            mw_proxy::approvals_cli::CliAction::Approve {
                target,
                reason,
                once,
            }
        }
        "deny" => {
            let target = match positional.as_slice() {
                [target] => target.clone(),
                [] if help => String::new(),
                [] => {
                    return Err(
                        "deny requires an approval id prefix or token: mw-proxy deny <ID_OR_TOKEN> [--reason <TEXT>]"
                            .to_string(),
                    );
                }
                _ => return Err("deny accepts a single <ID_OR_TOKEN> argument".to_string()),
            };
            mw_proxy::approvals_cli::CliAction::Deny { target, reason }
        }
        _ => return Err(format!("unknown approvals verb: {verb}")),
    };

    Ok(Args {
        command: Command::Approvals(ApprovalsCliArgs {
            action,
            json,
            operator_token_stdin,
        }),
        config,
        host: None,
        port: None,
        help,
        version: false,
        init: false,
        tui: false,
    })
}

async fn run_validate_config(path: &Path) -> Result<(), String> {
    let raw = tokio::fs::read_to_string(path)
        .await
        .map_err(|error| format!("failed to read config {}: {error}", path.display()))?;
    let config: mw_core::config::ModelWardenConfig = serde_json::from_str(&raw)
        .map_err(|error| format!("failed to parse config {}: {error}", path.display()))?;
    mw_core::config::validate_config(&config)
        .map_err(|error| format!("config validation failed: {error}"))?;
    mw_proxy::free_config::validate_startup(&config, &config.proxy.host)
        .map_err(|errors| errors.join("\n"))?;
    println!("Configuration valid: {}", path.display());
    Ok(())
}

fn resolve_mcp_server(
    mcp: &McpArgs,
    servers: &[mw_core::config::McpServerConfig],
) -> Result<mw_core::config::McpServerConfig, String> {
    if let Some(requested_name) = mcp.server.as_deref() {
        if requested_name.trim().is_empty() {
            return Err("--server requires a non-empty server name".to_string());
        }
        if let Some(found) = servers.iter().find(|s| s.name == requested_name) {
            if mcp.child.is_empty() {
                return Ok(found.clone());
            }
            if found.transport.is_remote() {
                return Err(format!(
                    "MCP server '{requested_name}' uses a remote transport ({:?}) and cannot accept a `-- <command...>` argv override",
                    found.transport
                ));
            }
            return Ok(mw_core::config::McpServerConfig {
                command: mcp.child.clone(),
                command_refs: Default::default(),
                ..found.clone()
            });
        }
        if !mcp.child.is_empty() {
            return Ok(mw_core::config::McpServerConfig {
                name: requested_name.to_string(),
                command: mcp.child.clone(),
                ..Default::default()
            });
        }
        let available: Vec<&str> = servers.iter().map(|s| s.name.as_str()).collect();
        return if available.is_empty() {
            Err(format!(
                "MCP server '{requested_name}' not found (no mcp_gateway.servers configured); configure it or pass `-- <command...>`"
            ))
        } else {
            Err(format!(
                "MCP server '{requested_name}' not found in mcp_gateway.servers (configured: {})",
                available.join(", ")
            ))
        };
    }

    if !mcp.child.is_empty() {
        let base = servers
            .iter()
            .find(|server| server.name == "default")
            .cloned()
            .unwrap_or_default();
        return Ok(mw_core::config::McpServerConfig {
            name: "default".to_string(),
            command: mcp.child.clone(),
            command_refs: Default::default(),
            ..base
        });
    }

    match servers {
        [single] => Ok(single.clone()),
        [] => Err(
            "no MCP servers configured: add mcp_gateway.servers entries or run `mw-proxy mcp [--server <NAME>] -- <command>`"
                .to_string(),
        ),
        many => {
            let names: Vec<&str> = many.iter().map(|s| s.name.as_str()).collect();
            Err(format!(
                "{} MCP servers configured ({}); stdio serves one per process — select one with `mw-proxy mcp --server <NAME>` or `mw-proxy mcp -- <command>`",
                many.len(),
                names.join(", ")
            ))
        }
    }
}

/// Serve one configured MCP child over stdio. Tracing stays on stderr.
async fn run_mcp_gateway(mcp: McpArgs, config_path: Option<PathBuf>) -> Result<(), String> {
    init_stderr_tracing();

    // jemalloc decay tuning: gateway is a serving path too; runs after the
    // stderr subscriber is set so tuning logs are emitted (and never touch
    // the stdout JSON-RPC wire).
    #[cfg(unix)]
    apply_jemalloc_tuning()?;

    let config_path = config_path.map(Ok).unwrap_or_else(default_config_path)?;
    mw_proxy::approvals_cli::reject_symlink_config_path(&config_path)?;
    // The gateway's judge never reads this configuration directory.
    mw_proxy::protect_active_config_path(&config_path);
    if !check_protected_config_exists(&config_path).await? {
        return Err(format!(
            "config file not found: {}. Run `mw-proxy --init` first or pass --config.",
            config_path.display()
        ));
    }
    let manager = ConfigManager::load(&config_path)
        .await
        .map_err(|e| format!("failed to load config {}: {e}", config_path.display()))?;
    let config = mw_proxy::free_config::effective_config(&manager.get().await);
    install_configured_tls_provider(config.proxy.tls.post_quantum_key_exchange);
    mw_core::egress::reconfigure_global(
        config.proxy.tls.post_quantum_key_exchange,
        config.proxy.egress_proxy.clone(),
    );
    let sp_bootstrap = mw_proxy::init_self_protection_and_protected_files(&config, &config_path);
    if let Some(detail) = sp_bootstrap.anchor_outcome.error_message() {
        tracing::error!(
            status = ?sp_bootstrap.anchor_outcome.record.status,
            %detail,
            "Self-protection anchor integrity fault in standalone MCP gateway; failing closed"
        );
    }

    let server = resolve_mcp_server(&mcp, &config.mcp_gateway.servers)?;
    mw_proxy::tool_catalog_refresh::load_startup_tool_catalog(&config, Some(&config_path));
    if let Some(cmd_bin) = server.command.first().map(String::as_str) {
        match mw_proxy::tool_verifier::verify_mcp_server_command(
            &config,
            Some(&config_path),
            cmd_bin,
        ) {
            Ok(Some(notice)) => tracing::warn!(server = %server.name, "{notice}"),
            Ok(None) => {}
            Err(reason) => return Err(reason),
        }
    }

    tracing::info!(server = %server.name, "starting MCP stdio gateway");
    let gateway_config = config.mcp_gateway.clone();
    // SIGTERM/ctrl_c handling (mini-cascade MEDIUM fix): kill_on_drop alone
    // doesn't fire on default SIGTERM (no Drop runs) — the MCP child would
    // be orphaned holding its env allowlist. Trap the signal and drop the
    // session (kill_on_drop fires on the explicit child handle drop path).
    let kill_switch = std::sync::Arc::new(mw_core::kill_switch::KillSwitchState::new(
        &config.kill_switch,
    ));
    // Blind-review I3: shutdown signals (SIGINT/SIGTERM) are handled INSIDE
    // run_gateway via select! — the session (and child via kill_on_drop) is
    // dropped gracefully instead of process::exit skipping destructors.
    mw_proxy::mcp_gateway::run_gateway_with_diagnostics(
        config,
        gateway_config,
        server,
        kill_switch,
        config_path,
    )
    .await
}

/// Strip ANSI escape sequences (CSI/OSC) and control characters from untrusted
/// MCP server/tool/diff fields before printing human-readable CLI output (H41-18/H87-09).
fn sanitize_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch.is_control() {
            if matches!(ch, '\n' | '\r' | '\t') {
                out.push(' ');
            }
            continue;
        }
        out.push(ch);
    }
    out
}

async fn run_mcp_pins_cli(args: McpPinsArgs, config_path: Option<PathBuf>) -> Result<(), String> {
    let config_path = match config_path.or_else(mw_core::config_paths::config_file_path) {
        Some(path) => path,
        None => default_config_path()?,
    };
    mw_proxy::approvals_cli::reject_symlink_config_path(&config_path)?;
    let store_path = mw_core::mcp_pins::pin_store_path_for_config(&config_path);

    match args.action {
        McpPinsAction::List { server } => {
            let lockfile = mw_core::mcp_pins::McpPinStore::load(&store_path)
                .map_err(|err| format!("{err}"))?;
            let mut rows = Vec::new();
            for (srv, tools) in &lockfile.servers {
                if server.as_deref().is_some_and(|filter| filter != srv) {
                    continue;
                }
                for (tool_name, entry) in tools {
                    let status = if entry.pending_drift.is_some() {
                        if entry.pinned_digest.is_some() {
                            "drifted"
                        } else {
                            "unpinned_pending"
                        }
                    } else {
                        "pinned"
                    };
                    rows.push(serde_json::json!({
                        "server": srv,
                        "tool": tool_name,
                        "status": status,
                        "pinned_digest": entry.pinned_digest,
                        "source": entry.source,
                        "first_seen_at": entry.first_seen_at,
                        "approved_at": entry.approved_at,
                        "pending_drift": entry.pending_drift.as_ref().map(|d| serde_json::json!({
                            "observed_digest": d.observed_digest,
                            "detected_at": d.detected_at,
                            "diff": d.diff,
                            "diff_summary": d.diff.summary(),
                        })),
                    }));
                }
            }
            if args.json {
                let output = serde_json::json!({
                    "version": lockfile.version,
                    "store_path": store_path.display().to_string(),
                    "entries": rows,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&output).map_err(|e| e.to_string())?
                );
            } else if rows.is_empty() {
                println!("No MCP tool pins recorded.");
            } else {
                for row in rows {
                    let srv = sanitize_terminal_text(row["server"].as_str().unwrap_or(""));
                    let tool = sanitize_terminal_text(row["tool"].as_str().unwrap_or(""));
                    let status = sanitize_terminal_text(row["status"].as_str().unwrap_or(""));
                    let pinned = sanitize_terminal_text(
                        row["pinned_digest"]
                            .as_str()
                            .map(mw_core::mcp_pins::digest_prefix)
                            .unwrap_or("(none)"),
                    );
                    if let Some(pending) = row.get("pending_drift").filter(|v| v.is_object()) {
                        let obs = sanitize_terminal_text(
                            pending["observed_digest"]
                                .as_str()
                                .map(mw_core::mcp_pins::digest_prefix)
                                .unwrap_or(""),
                        );
                        let summary =
                            sanitize_terminal_text(pending["diff_summary"].as_str().unwrap_or(""));
                        println!(
                            "{srv}:{tool}\t{status}\tpinned={pinned}\tobserved={obs}\t{summary}"
                        );
                    } else {
                        println!("{srv}:{tool}\t{status}\tpinned={pinned}");
                    }
                }
            }
            Ok(())
        }
        McpPinsAction::Approve {
            server,
            tool,
            all,
            digest,
        } => {
            let config = if config_path.exists() {
                ConfigManager::load(&config_path)
                    .await
                    .map_err(|err| {
                        format!("failed to load config {}: {err}", config_path.display())
                    })?
                    .get()
                    .await
            } else {
                mw_core::config::ModelWardenConfig::default_valid()
            };
            mw_proxy::approvals_cli::require_operator_cli_auth(
                &config_path,
                &config,
                args.operator_token_stdin,
            )
            .await?;
            let max_pinned = config.mcp_gateway.schema_pinning.max_pinned_tools;
            let approved = if all {
                mw_core::mcp_pins::McpPinStore::approve_all_locked(&store_path, &server)
                    .map_err(|err| format!("{err}"))?
            } else {
                let tool_name = tool.ok_or_else(|| "missing tool name".to_string())?;
                vec![
                    mw_core::mcp_pins::McpPinStore::approve_tool_locked(
                        &store_path,
                        &server,
                        &tool_name,
                        digest.as_deref(),
                        max_pinned,
                    )
                    .map_err(|err| format!("{err}"))?,
                ]
            };
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "approved": approved,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                for rec in approved {
                    println!(
                        "Approved MCP tool pin {}:{} -> {}",
                        sanitize_terminal_text(&rec.server),
                        sanitize_terminal_text(&rec.tool),
                        sanitize_terminal_text(mw_core::mcp_pins::digest_prefix(
                            &rec.approved_digest
                        ))
                    );
                }
            }
            Ok(())
        }
        McpPinsAction::Reset { server, tool, all } => {
            let config = if config_path.exists() {
                ConfigManager::load(&config_path)
                    .await
                    .map_err(|err| {
                        format!("failed to load config {}: {err}", config_path.display())
                    })?
                    .get()
                    .await
            } else {
                mw_core::config::ModelWardenConfig::default_valid()
            };
            mw_proxy::approvals_cli::require_operator_cli_auth(
                &config_path,
                &config,
                args.operator_token_stdin,
            )
            .await?;
            if all {
                let removed =
                    mw_core::mcp_pins::McpPinStore::reset_server_locked(&store_path, &server)
                        .map_err(|err| format!("{err}"))?;
                if args.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "server": server,
                            "removed_count": removed,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "Reset {removed} MCP tool pin(s) for server '{}'.",
                        sanitize_terminal_text(&server)
                    );
                }
            } else {
                let tool_name = tool.ok_or_else(|| "missing tool name".to_string())?;
                let removed = mw_core::mcp_pins::McpPinStore::reset_tool_locked(
                    &store_path,
                    &server,
                    &tool_name,
                )
                .map_err(|err| format!("{err}"))?;
                if args.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "server": server,
                            "tool": tool_name,
                            "removed": removed,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else if removed {
                    println!(
                        "Reset MCP tool pin {}:{}.",
                        sanitize_terminal_text(&server),
                        sanitize_terminal_text(&tool_name)
                    );
                } else {
                    println!(
                        "No MCP tool pin found for {}:{}.",
                        sanitize_terminal_text(&server),
                        sanitize_terminal_text(&tool_name)
                    );
                }
            }
            Ok(())
        }
    }
}

/// Tracing init for the gateway: stderr only — stdout is the JSON-RPC wire.
fn init_stderr_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
}

fn parse_auth_command<I>(args: I) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let provider = iter
        .next()
        .ok_or_else(|| "missing auth provider; expected: auth openai login".to_string())?;
    if provider != "openai" {
        return Err(format!("unsupported auth provider: {provider}"));
    }
    let action = iter
        .next()
        .ok_or_else(|| "missing auth action; expected: auth openai login".to_string())?;
    if action != "login" {
        return Err(format!("unsupported auth action for openai: {action}"));
    }

    let mut credential_ref = None;
    let mut client_id = None;
    let mut client_secret = None;
    let mut authorize_url = None;
    let mut token_url = None;
    let mut scopes = Vec::new();
    let mut callback_port = None;
    let mut timeout_secs = 300;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--credential-ref" => credential_ref = Some(next_value(&mut iter, &arg)?),
            "--client-id" => client_id = Some(next_value(&mut iter, &arg)?),
            "--client-secret" => client_secret = Some(next_value(&mut iter, &arg)?),
            "--authorize-url" => authorize_url = Some(next_value(&mut iter, &arg)?),
            "--token-url" => token_url = Some(next_value(&mut iter, &arg)?),
            "--scope" => {
                scopes.extend(
                    next_value(&mut iter, &arg)?
                        .split_whitespace()
                        .map(ToOwned::to_owned),
                );
            }
            "--callback-port" => {
                let raw = next_value(&mut iter, &arg)?;
                callback_port =
                    Some(raw.parse().map_err(|error| {
                        format!("invalid --callback-port value {raw}: {error}")
                    })?);
            }
            "--timeout-secs" => {
                let raw = next_value(&mut iter, &arg)?;
                timeout_secs = raw
                    .parse()
                    .map_err(|error| format!("invalid --timeout-secs value {raw}: {error}"))?;
            }
            other => return Err(format!("unknown auth openai login argument: {other}")),
        }
    }

    Ok(Args {
        command: Command::AuthOpenAiLogin(AuthOpenAiLoginArgs {
            credential_ref: credential_ref
                .ok_or_else(|| "missing --credential-ref for auth openai login".to_string())?,
            client_id: client_id
                .ok_or_else(|| "missing --client-id for auth openai login".to_string())?,
            client_secret,
            authorize_url: authorize_url
                .ok_or_else(|| "missing --authorize-url for auth openai login".to_string())?,
            token_url: token_url
                .ok_or_else(|| "missing --token-url for auth openai login".to_string())?,
            scopes,
            callback_port,
            timeout_secs,
        }),
        config: None,
        host: None,
        port: None,
        help: false,
        version: false,
        init: false,
        tui: false,
    })
}

fn parse_doctor_command<I>(args: I) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let mut config = None;
    let mut action = None;
    let mut password_stdin = false;
    let mut strict = false;
    let mut json = false;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                return Ok(Args {
                    command: Command::Serve,
                    config: None,
                    host: None,
                    port: None,
                    help: true,
                    version: false,
                    init: false,
                    tui: false,
                });
            }
            "--check" if action.is_none() => action = Some(mw_proxy::doctor::DoctorAction::Check),
            "--security" if action.is_none() => {
                action = Some(mw_proxy::doctor::DoctorAction::Security)
            }
            "--restore-latest-backup" if action.is_none() => {
                action = Some(mw_proxy::doctor::DoctorAction::RestoreLatestBackup)
            }
            "--auth-recover" if action.is_none() => {
                action = Some(mw_proxy::doctor::DoctorAction::AuthRecover)
            }
            "--check" | "--security" | "--restore-latest-backup" | "--auth-recover" => {
                return Err(
                    "doctor accepts exactly one of --check, --security, --restore-latest-backup, or --auth-recover"
                        .to_string(),
                );
            }
            "--strict" => strict = true,
            "--json" => json = true,
            "--password-stdin" => password_stdin = true,
            "--config" | "-c" => config = Some(PathBuf::from(next_value(&mut iter, &arg)?)),
            other => return Err(format!("unknown doctor argument: {other}")),
        }
    }
    let action = action.unwrap_or(mw_proxy::doctor::DoctorAction::Check);
    if password_stdin && action != mw_proxy::doctor::DoctorAction::AuthRecover {
        return Err("--password-stdin is valid only with `doctor --auth-recover`".to_string());
    }
    if strict && action != mw_proxy::doctor::DoctorAction::Security {
        return Err("--strict is valid only with `doctor --security`".to_string());
    }
    if json
        && !matches!(
            action,
            mw_proxy::doctor::DoctorAction::Check | mw_proxy::doctor::DoctorAction::Security
        )
    {
        return Err(
            "--json is valid only with `doctor --check` or `doctor --security`".to_string(),
        );
    }
    Ok(Args {
        command: Command::Doctor {
            action,
            password_stdin,
            strict,
            json,
        },
        config,
        host: None,
        port: None,
        help: false,
        version: false,
        init: false,
        tui: false,
    })
}

/// `ha ...`: refused in Community Edition (requires a paid Pro or Enterprise
/// license per proxy node); `--help` / `-h` still prints usage.
fn parse_ha_command<I>(args: I) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let help = args
        .into_iter()
        .any(|arg| matches!(arg.as_str(), "--help" | "-h"));
    if help {
        return Ok(Args {
            command: Command::Serve,
            config: None,
            host: None,
            port: None,
            help: true,
            version: false,
            init: false,
            tui: false,
        });
    }
    Ok(Args {
        command: Command::Ha,
        config: None,
        host: None,
        port: None,
        help: false,
        version: false,
        init: false,
        tui: false,
    })
}

fn parse_equals_flag(arg: &str, prefixes: &[&str]) -> Result<Option<String>, String> {
    for prefix in prefixes {
        if let Some(value) = arg.strip_prefix(prefix) {
            let flag = prefix.trim_end_matches('=');
            if value.is_empty() {
                return Err(format!("missing value for {flag}"));
            }
            return Ok(Some(value.to_string()));
        }
    }
    Ok(None)
}

fn next_value<I>(iter: &mut I, flag: &str) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    iter.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn print_help() {
    println!(
        r#"ModelWarden Community Edition (mw-proxy)
USAGE:
    mw-proxy [--config <PATH>] [--host <HOST>] [--port <PORT>] [--init] [--tui]
    mw-proxy init [--config <PATH>] [--preset <recommended|relaxed|paranoid>] [--non-interactive] [--force]
    mw-proxy --validate-config <PATH>
    mw-proxy [--config <PATH>] approvals [list] [--json] [--operator-token-stdin]
    mw-proxy [--config <PATH>] approve <ID_OR_TOKEN> [--reason <TEXT>] [--once] [--json] [--operator-token-stdin]
    mw-proxy [--config <PATH>] deny <ID_OR_TOKEN> [--reason <TEXT>] [--json] [--operator-token-stdin]
    mw-proxy [--config <PATH>] storage migrate --plan|--apply
    mw-proxy doctor [--check|--security [--strict] [--json]|--restore-latest-backup|--auth-recover] [--config <PATH>] [--password-stdin]
    mw-proxy auth openai login --credential-ref <REF> --client-id <ID> --authorize-url <URL> --token-url <URL> [--scope <SCOPE>] [--callback-port <PORT>] [--timeout-secs <SECONDS>]
    mw-proxy background <install|start|stop|status|uninstall> --config <ABSOLUTE_PATH>
    mw-proxy models-dev import [--config <PATH>]
    mw-proxy mcp [--config <PATH>] [--server <NAME>] [-- <command...>]
    mw-proxy check [--config <PATH>] [--tool <NAME>] <COMMAND>
    mw-proxy --check-allocation <COMMAND> [--config <PATH>] [--route <CANONICAL>] [--tool <NAME>]
OPTIONS:
    -c, --config <PATH>       JSON configuration path [default: platform config dir]
        --validate-config <P> Validate a configuration JSON file and exit
        --host <HOST>         Listen host override [default: config.proxy.host]
        --port <PORT>         Listen port override [default: config.proxy.port]
        --init                Create a default config if one does not exist
        --tui                 Launch interactive configuration wizard
    -h, --help                Print help
        --version             Print version and exit
        --check-allocation    Inspect saved exact, per-part and template matches without writes or execution
                              (saved Smart Judge decisions only; `check` shows the safety decision)
        --route <KEY>         Include allocations scoped to this canonical route
        --tool <NAME>         Tool identity for allocation inspection [default: bash]

APPROVALS:
    approvals [list]       List pending held or queued local tool approvals on the running proxy.
    approve <id-or-token>  Approve a pending held or queued approval on the running proxy.
    deny <id-or-token>     Deny a pending held or queued approval on the running proxy.

STORAGE:
    storage migrate --plan   Read-only report for recognized legacy log storage.
    storage migrate --apply  With the proxy stopped, hold the configured proxy
                             endpoint and remove group/other permissions from
                             recognized ModelWarden log-storage paths.

AUTH:
    auth openai login      Run an experimental OpenAI OAuth authorization-code + PKCE login.
                           The authorize/token URLs are explicit on purpose; real ChatGPT
                           endpoint compatibility must be verified before use.

DOCTOR:
    doctor --check                Inspect config, protected auth store, and backups.
    doctor --security             Run 6 secret-safe security posture checks (--strict, --json).
    doctor --restore-latest-backup Quarantine damaged config and restore newest verified snapshot.
    doctor --auth-recover         Reset/repair protected operator password and bearer store.

MODELS-DEV:
    models-dev import      Fetch, validate, and persist the models.dev advertisement
                           catalog next to the config file. The running proxy picks it
                           up on restart; use POST /admin/api/v1/models-dev/import for
                           a runtime import.

BACKGROUND:
    background install    Register opt-in per-user startup for this executable and config.
    background start      Start the registered per-user proxy.
    background stop       Request bounded graceful shutdown of the registered proxy.
    background status     Print registration, running, version, and path drift as JSON.
    background uninstall  Stop and remove only the per-user registration; preserve user data.
                           macOS uses a per-user LaunchAgent.
                           Every action requires an explicit absolute --config path.

MCP:
    mcp [--server <NAME>] [-- <command...>]
                           Run the MCP stdio safety gateway: spawn <command...> as an
                           MCP server child and gate its tool calls through the
                           ModelWarden pipeline (heuristics, judge, tool authorization, audit).
                           Connect MCP clients to this process's stdio. Tools_deny
                           and env for the child come from a config server named
                           "default" when present; mcp_gateway.enabled=false runs
                           inert passthrough.

HA (Commercial Pro & Enterprise):
    ha <serve|check> --config <PATH>
                           Multi-proxy HA failover, load balancing, and peer sync require a
                           unique paid Professional or Enterprise license on each proxy
                           (https://modelwarden.ai/pricing)."#,
    );
}

async fn run_storage_migration(
    config_override: Option<PathBuf>,
    action: StorageAction,
) -> Result<(), String> {
    let config_path = match storage_migration_config_path(config_override) {
        Ok(path) => path,
        Err(error) => {
            println!("{}", storage_command_refusal_report(action, error));
            return Err("storage migration reported a refusal; see the JSON report above".into());
        }
    };
    let config = match load_storage_migration_config(&config_path).await {
        Ok(config) => config,
        Err(error) => {
            println!("{}", storage_command_refusal_report(action, &error));
            return Err("storage migration reported a refusal; see the JSON report above".into());
        }
    };
    let action = match action {
        StorageAction::Plan => mw_proxy::storage_migration::StorageMigrationAction::Plan,
        StorageAction::Apply => mw_proxy::storage_migration::StorageMigrationAction::Apply,
    };
    let report = mw_proxy::storage_migration::migrate(&config, action);
    println!("{report}");
    if serde_json::from_str::<serde_json::Value>(&report)
        .ok()
        .and_then(|value| value.get("refused").and_then(serde_json::Value::as_bool))
        != Some(false)
    {
        return Err("storage migration reported a refusal; see the JSON report above".into());
    }
    Ok(())
}

fn storage_migration_config_path(
    config_override: Option<PathBuf>,
) -> Result<PathBuf, &'static str> {
    if let Some(path) = config_override {
        return Ok(path);
    }
    default_config_path().map_err(|_| "default configuration path could not be resolved")
}

async fn load_storage_migration_config(
    config_path: &Path,
) -> Result<mw_core::config::ModelWardenConfig, String> {
    let bytes = mw_core::sensitive_file::read_sensitive_file_async(
        config_path,
        mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
    )
    .await
    .map_err(|_| {
        "protected configuration could not be read; verify owner-only access and safe ancestors"
            .to_string()
    })?;
    let config = serde_json::from_slice(bytes.as_slice())
        .map_err(|_| "configuration JSON could not be parsed".to_string())?;
    mw_core::config::validate_config(&config)
        .map_err(|_| "configuration validation failed".to_string())?;
    Ok(config)
}

fn storage_command_refusal_report(action: StorageAction, error: &str) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "schema_version": 1,
        "action": match action {
            StorageAction::Plan => "plan",
            StorageAction::Apply => "apply",
        },
        "endpoint": serde_json::Value::Null,
        "listener_acquired": serde_json::Value::Null,
        "applied": false,
        "refused": true,
        "roots": [],
        "entries": [],
        "unexpected_entries": [],
        "errors": [error],
    }))
    .unwrap_or_else(|_| {
        r#"{"schema_version":1,"refused":true,"errors":["report serialization failed"]}"#
            .to_string()
    })
}

#[cfg(test)]
mod tests {

    #[tokio::test]
    async fn operator_session_cookie_security_tracks_the_actual_serving_transport() {
        use axum::{Router, http::header, routing::post};

        const COOKIE: &str = "mw_session=transport-fixture; HttpOnly; SameSite=Strict; Path=/admin";
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let cert_path = directory.path().join("cert.pem");
        let key_path = directory.path().join("key.pem");
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let der_to_pem = |label: &str, der: &[u8]| {
            use base64::Engine as _;
            let encoded = base64::engine::general_purpose::STANDARD.encode(der);
            let mut pem = format!("-----BEGIN {label}-----\n");
            for chunk in encoded.as_bytes().chunks(64) {
                pem.push_str(std::str::from_utf8(chunk).unwrap());
                pem.push('\n');
            }
            pem.push_str(&format!("-----END {label}-----\n"));
            pem
        };
        std::fs::write(&cert_path, der_to_pem("CERTIFICATE", certificate.der())).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(
            &key_path,
            der_to_pem("PRIVATE KEY", &key.serialize_der()).as_bytes(),
        )
        .unwrap();
        let tls = super::ProxyTlsConfig {
            enabled: true,
            cert_path: cert_path.to_string_lossy().into_owned(),
            key_path: key_path.to_string_lossy().into_owned(),
            post_quantum_key_exchange: true,
        };

        for encrypted in [false, true] {
            let acceptor = if encrypted {
                Some(super::tls_acceptor(&tls).await.unwrap())
            } else {
                None
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let app = super::serving_session_cookie_policy(
                Router::new().route(
                    "/admin/login",
                    post(|| async { ([(header::SET_COOKIE, COOKIE)], "fixture") }),
                ),
                acceptor.as_ref(),
            );
            let serving = tokio::spawn(async move {
                if let Some(acceptor) = acceptor {
                    let tls_listener = mw_proxy::tls_listener::TlsListener::new(
                        listener,
                        mw_proxy::tls_listener::DynamicTlsAcceptor::new(acceptor),
                        mw_proxy::tls_listener::TLS_HANDSHAKE_TIMEOUT,
                        mw_proxy::tls_listener::MAX_CONCURRENT_TLS_HANDSHAKES,
                    )
                    .unwrap();
                    axum::serve(tls_listener, app).await
                } else {
                    axum::serve(listener, app).await
                }
            });
            let client = reqwest::Client::builder()
                .no_proxy()
                .timeout(std::time::Duration::from_secs(5))
                .add_root_certificate(reqwest::Certificate::from_der(certificate.der()).unwrap())
                .build()
                .unwrap();
            let scheme = if encrypted { "https" } else { "http" };
            let response = client
                .post(format!("{scheme}://{addr}/admin/login"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
            let expected = if encrypted {
                format!("{COOKIE}; Secure")
            } else {
                COOKIE.to_owned()
            };
            assert_eq!(cookie, expected);
            serving.abort();
            assert!(serving.await.unwrap_err().is_cancelled());
        }
    }

    #[test]
    fn port_zero_is_rejected_before_the_listener_is_published() {
        let error = super::reject_unassigned_listen_port(0).unwrap_err();
        assert!(error.contains("not supported") && error.contains("--port"));
        for port in [1, 3758, u16::MAX] {
            assert!(super::reject_unassigned_listen_port(port).is_ok());
        }
    }

    #[test]
    fn package_checker_cli_is_closed_before_configuration_dispatch() {
        for label in ["preinstall", "postinstall", "preremove", "postremove"] {
            let args =
                super::Args::parse(["package-path-check".to_string(), label.to_string()]).unwrap();
            assert_eq!(
                args.command,
                super::Command::PackagePathCheck(label.parse().unwrap())
            );
            assert!(args.config.is_none() && args.host.is_none() && args.port.is_none());
            assert!(!args.init && !args.tui && !args.help && !args.version);
        }
        for tail in [
            vec![],
            vec!["unknown"],
            vec!["preinstall", "--config", "/tmp/config.json"],
            vec!["preinstall", "--init"],
            vec!["postremove", "/tmp"],
            vec!["preinstall", "--help"],
        ] {
            let args = std::iter::once("package-path-check".to_string())
                .chain(tail.into_iter().map(str::to_string));
            assert!(super::Args::parse(args).is_err());
        }
        assert!(
            super::Args::parse(
                [
                    "--config",
                    "/tmp/config.json",
                    "package-path-check",
                    "preinstall"
                ]
                .map(str::to_string)
            )
            .is_err()
        );
    }
    #[cfg(unix)]
    use super::run_storage_migration;
    use super::{
        Args, AuthOpenAiLoginArgs, BackgroundAction, Command, McpArgs, ShutdownStart,
        StorageAction, await_bounded_server_drain, load_storage_migration_config,
        run_blocking_with_deadline, storage_command_refusal_report, tls_acceptor,
    };
    use mw_core::config::ProxyTlsConfig;

    #[cfg(unix)]
    #[test]
    fn strict_allocator_policy_rejects_any_required_control_failure() {
        assert!(super::finish_jemalloc_tuning(true, &[]).is_ok());
        let error = super::finish_jemalloc_tuning(true, &["background_thread.read", "opt.narenas"])
            .unwrap_err();
        assert!(error.contains("background_thread.read"));
        assert!(error.contains("opt.narenas"));
    }

    #[cfg(unix)]
    #[test]
    fn compatibility_allocator_policy_preserves_linux_startup_behavior() {
        assert!(
            super::finish_jemalloc_tuning(false, &["arenas.dirty_decay_ms.read", "opt.narenas"],)
                .is_ok()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn background_config_directory_creation_is_private_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let parent = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let private = parent.path().join("modelwarden");
        super::create_background_config_directory(&private).unwrap();
        super::create_background_config_directory(&private).unwrap();
        assert_eq!(
            std::fs::metadata(&private).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let target = parent.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        let linked = parent.path().join("linked");
        symlink(&target, &linked).unwrap();
        assert!(super::create_background_config_directory(&linked).is_err());
    }

    #[tokio::test]
    async fn bounded_server_drain_forces_a_stalled_server_to_finish() {
        let (started, observer) = tokio::sync::oneshot::channel();
        started
            .send(ShutdownStart::Requested(
                mw_proxy::platform_shutdown::ShutdownReason::Interrupt,
            ))
            .unwrap();
        let stalled = async {
            std::future::pending::<()>().await;
            Ok::<(), &'static str>(())
        };

        let error =
            await_bounded_server_drain(stalled, observer, std::time::Duration::from_millis(10))
                .await
                .unwrap_err();

        assert!(error.contains("active connections were terminated"));
    }

    #[tokio::test]
    async fn bounded_server_drain_preserves_normal_completion() {
        let (_started, observer) = tokio::sync::oneshot::channel();
        let completed = async { Ok::<(), &'static str>(()) };

        await_bounded_server_drain(completed, observer, std::time::Duration::from_millis(10))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn blocking_shutdown_checkpoint_reports_its_deadline() {
        let completed =
            run_blocking_with_deadline("test-complete", std::time::Duration::from_secs(1), || {})
                .await;
        assert!(completed);

        let timed_out =
            run_blocking_with_deadline("test-timeout", std::time::Duration::from_millis(1), || {
                std::thread::sleep(std::time::Duration::from_millis(50))
            })
            .await;
        assert!(!timed_out);
    }

    #[test]
    fn console_filter_preserves_rust_log_levels_and_target_overrides() {
        use tracing::Level;
        let default = super::console_log_filter(None);
        assert!(default.would_enable("mw_proxy", &Level::INFO));
        assert!(!default.would_enable("mw_proxy", &Level::DEBUG));
        let debug = super::console_log_filter(Some("debug"));
        assert!(debug.would_enable("mw_proxy", &Level::DEBUG));
        let specific = super::console_log_filter(Some("error,mw_proxy::forward=trace"));
        assert!(!specific.would_enable("mw_proxy::pipeline", &Level::INFO));
        assert!(specific.would_enable("mw_proxy::forward", &Level::TRACE));
        assert!(!super::console_log_filter(Some("off")).would_enable("mw_proxy", &Level::ERROR));
    }

    #[test]
    fn args_parse_config_host_port_and_help() {
        let args = Args::parse([
            "--config".into(),
            "config.json".into(),
            "--host".into(),
            "127.0.0.1".into(),
            "--port".into(),
            "9000".into(),
            "--help".into(),
        ])
        .unwrap();

        assert_eq!(
            args.config.as_deref().map(|p| p.to_str().unwrap()),
            Some("config.json")
        );
        assert_eq!(args.host.as_deref(), Some("127.0.0.1"));
        assert_eq!(args.port, Some(9000));
        assert!(args.help);
        assert_eq!(args.command, Command::Serve);
    }

    #[test]
    fn storage_migration_parser_accepts_global_config_before_or_after_command() {
        let before = Args::parse([
            "--config".into(),
            "legacy.json".into(),
            "storage".into(),
            "migrate".into(),
            "--plan".into(),
        ])
        .unwrap();
        assert_eq!(before.command, Command::Storage(StorageAction::Plan));
        assert_eq!(
            before.config.as_deref(),
            Some(std::path::Path::new("legacy.json"))
        );

        let after = Args::parse([
            "storage".into(),
            "migrate".into(),
            "--apply".into(),
            "--config".into(),
            "legacy.json".into(),
        ])
        .unwrap();
        assert_eq!(after.command, Command::Storage(StorageAction::Apply));
        assert_eq!(
            after.config.as_deref(),
            Some(std::path::Path::new("legacy.json"))
        );

        let config_named_storage = Args::parse([
            "--config".into(),
            "storage".into(),
            "storage".into(),
            "migrate".into(),
            "--plan".into(),
        ])
        .unwrap();
        assert_eq!(
            config_named_storage.config.as_deref(),
            Some(std::path::Path::new("storage"))
        );
        assert_eq!(
            config_named_storage.command,
            Command::Storage(StorageAction::Plan)
        );
    }

    #[test]
    fn storage_migration_parser_rejects_missing_or_conflicting_action() {
        for args in [
            vec!["storage".into(), "migrate".into()],
            vec![
                "storage".into(),
                "migrate".into(),
                "--plan".into(),
                "--apply".into(),
            ],
            vec![
                "storage".into(),
                "migrate".into(),
                "--plan".into(),
                "--config".into(),
                "one.json".into(),
                "--config".into(),
                "two.json".into(),
            ],
            vec!["storage".into(), "inspect".into(), "--plan".into()],
        ] {
            assert!(Args::parse(args).is_err());
        }
    }

    #[test]
    fn storage_migration_help_routes_to_command_help() {
        let args = Args::parse(["storage".into(), "migrate".into(), "--help".into()]).unwrap();
        assert!(args.help);
        assert_eq!(args.command, Command::Storage(StorageAction::Plan));
    }

    #[test]
    fn storage_migration_pre_config_failure_is_deterministic_json_refusal() {
        let first = storage_command_refusal_report(StorageAction::Apply, "protected read failed");
        let second = storage_command_refusal_report(StorageAction::Apply, "protected read failed");
        assert_eq!(first, second);
        let report: serde_json::Value = serde_json::from_str(&first).unwrap();
        assert_eq!(report["action"], "apply");
        assert_eq!(report["endpoint"], serde_json::Value::Null);
        assert_eq!(report["applied"], false);
        assert_eq!(report["refused"], true);
        assert_eq!(report["errors"][0], "protected read failed");
    }

    #[tokio::test]
    async fn storage_migration_config_errors_do_not_echo_paths_or_values() {
        const PATH_MARKER: &str = "MW_MIGRATION_PATH_SECRET";
        const VALUE_MARKER: &str = "MW_MIGRATION_VALUE_SECRET";

        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config_path = temp.path().join(format!("{PATH_MARKER}.json"));
        let mut config = mw_core::config::ModelWardenConfig::default_valid();
        config
            .uptime_monitoring
            .endpoints
            .push(mw_core::config::UptimeEndpoint {
                name: "redaction-probe".into(),
                url: VALUE_MARKER.into(),
                method: "GET".into(),
                expected_status_min: 200,
                expected_status_max: 299,
                timeout_secs: 10,
                interval_seconds: 30,
            });
        mw_core::sensitive_file::write_protected_file_sync(
            &config_path,
            &serde_json::to_vec_pretty(&config).unwrap(),
        )
        .unwrap();

        let validation_error = load_storage_migration_config(&config_path)
            .await
            .unwrap_err();
        assert_eq!(validation_error, "configuration validation failed");
        assert!(!validation_error.contains(PATH_MARKER));
        assert!(!validation_error.contains(VALUE_MARKER));

        mw_core::sensitive_file::write_protected_file_sync(
            &config_path,
            format!(r#"{{"secret":"{VALUE_MARKER}""#).as_bytes(),
        )
        .unwrap();
        let parse_error = load_storage_migration_config(&config_path)
            .await
            .unwrap_err();
        assert_eq!(parse_error, "configuration JSON could not be parsed");
        assert!(!parse_error.contains(PATH_MARKER));
        assert!(!parse_error.contains(VALUE_MARKER));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn storage_migration_command_loads_protected_config_and_repairs_without_license_runtime()
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let modelwarden = temp.path().join(".modelwarden");
        let logs = modelwarden.join("logs");
        std::fs::create_dir(&modelwarden).unwrap();
        std::fs::create_dir(&logs).unwrap();
        std::fs::set_permissions(&modelwarden, std::fs::Permissions::from_mode(0o775)).unwrap();
        std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o775)).unwrap();
        let audit = logs.join("audit_chain_evidence.jsonl");
        std::fs::write(&audit, b"opaque command fixture\n").unwrap();
        std::fs::set_permissions(&audit, std::fs::Permissions::from_mode(0o664)).unwrap();

        let mut config = mw_core::config::ModelWardenConfig::default_valid();
        config.audit.log_dir = logs.to_string_lossy().into_owned();
        config.logging.folder = config.audit.log_dir.clone();
        config.proxy.host = "127.0.0.1".into();
        let unused_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        config.proxy.port = unused_listener.local_addr().unwrap().port();
        drop(unused_listener);
        let config_path = temp.path().join("config.json");
        mw_core::sensitive_file::write_protected_file_sync(
            &config_path,
            &serde_json::to_vec_pretty(&config).unwrap(),
        )
        .unwrap();

        run_storage_migration(Some(config_path.clone()), StorageAction::Plan)
            .await
            .unwrap();
        assert_eq!(
            std::fs::metadata(&modelwarden).unwrap().mode() & 0o777,
            0o775
        );
        assert_eq!(std::fs::metadata(&logs).unwrap().mode() & 0o777, 0o775);
        assert_eq!(std::fs::read(&audit).unwrap(), b"opaque command fixture\n");

        run_storage_migration(Some(config_path), StorageAction::Apply)
            .await
            .unwrap();
        assert_eq!(
            std::fs::metadata(&modelwarden).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(std::fs::metadata(&logs).unwrap().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&audit).unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&audit).unwrap(), b"opaque command fixture\n");
    }

    #[test]
    fn args_parse_init_and_tui_flags() {
        let args = Args::parse(["--init".into(), "--tui".into()]).unwrap();
        assert!(args.init);
        assert!(args.tui);
        assert!(args.config.is_none());
        assert!(!args.help);
        assert_eq!(args.command, Command::Serve);
    }

    #[test]
    fn args_parse_background_actions_and_require_an_absolute_config() {
        let config = "/Users/Alice/Library/Application Support/modelwarden/config.json";

        for (name, expected) in [
            ("install", BackgroundAction::Install),
            ("run", BackgroundAction::Run),
            ("start", BackgroundAction::Start),
            ("stop", BackgroundAction::Stop),
            ("status", BackgroundAction::Status),
            ("uninstall", BackgroundAction::Uninstall),
        ] {
            let args = Args::parse([
                "background".into(),
                name.into(),
                "--config".into(),
                config.into(),
            ])
            .unwrap();
            assert_eq!(
                args.command,
                Command::Background(super::BackgroundArgs { action: expected })
            );
            assert_eq!(args.config.as_deref(), Some(std::path::Path::new(config)));
            assert!(!args.init);
        }

        let launch_agent = Args::parse([
            "background".into(),
            "run".into(),
            "--init".into(),
            "--config".into(),
            config.into(),
        ])
        .unwrap();
        assert_eq!(
            launch_agent.command,
            Command::Background(super::BackgroundArgs {
                action: BackgroundAction::Run,
            })
        );
        assert_eq!(
            launch_agent.config.as_deref(),
            Some(std::path::Path::new(config))
        );
        assert!(launch_agent.init);

        for invalid in [
            vec!["background".into(), "status".into()],
            vec![
                "background".into(),
                "status".into(),
                "--config".into(),
                "relative.json".into(),
            ],
            vec![
                "background".into(),
                "status".into(),
                "--config".into(),
                config.into(),
                "--port".into(),
                "9000".into(),
            ],
            vec![
                "background".into(),
                "status".into(),
                "--init".into(),
                "--config".into(),
                config.into(),
            ],
            vec![
                "background".into(),
                "run".into(),
                "--init".into(),
                "--init".into(),
                "--config".into(),
                config.into(),
            ],
        ] {
            assert!(Args::parse(invalid).is_err());
        }
    }

    #[test]
    fn args_parse_models_dev_import_command() {
        let args = Args::parse([
            "models-dev".into(),
            "import".into(),
            "--config".into(),
            "config.json".into(),
        ])
        .unwrap();

        assert_eq!(args.command, Command::ModelsDevImport);
        assert_eq!(
            args.config.as_deref().map(|p| p.to_str().unwrap()),
            Some("config.json")
        );

        let args = Args::parse(["models-dev".into(), "import".into()]).unwrap();
        assert_eq!(args.command, Command::ModelsDevImport);
        assert!(args.config.is_none());

        let error = Args::parse(["models-dev".into(), "export".into()]).unwrap_err();
        assert!(error.contains("unsupported models-dev action"), "{error}");
    }

    #[test]
    fn args_parse_openai_auth_login_command() {
        let args = Args::parse([
            "auth".into(),
            "openai".into(),
            "login".into(),
            "--credential-ref".into(),
            "chatgpt-work".into(),
            "--client-id".into(),
            "client-id".into(),
            "--authorize-url".into(),
            "http://127.0.0.1:3000/authorize".into(),
            "--token-url".into(),
            "http://127.0.0.1:3000/token".into(),
            "--scope".into(),
            "openid profile".into(),
            "--callback-port".into(),
            "8765".into(),
            "--timeout-secs".into(),
            "10".into(),
        ])
        .unwrap();

        assert_eq!(
            args.command,
            Command::AuthOpenAiLogin(AuthOpenAiLoginArgs {
                credential_ref: "chatgpt-work".into(),
                client_id: "client-id".into(),
                client_secret: None,
                authorize_url: "http://127.0.0.1:3000/authorize".into(),
                token_url: "http://127.0.0.1:3000/token".into(),
                scopes: vec!["openid".into(), "profile".into()],
                callback_port: Some(8765),
                timeout_secs: 10,
            })
        );
    }

    #[test]
    fn args_parse_mcp_subcommand() {
        let args = Args::parse([
            "mcp".into(),
            "--config".into(),
            "config.json".into(),
            "--".into(),
            "npx".into(),
            "-y".into(),
            "server-fs".into(),
        ])
        .unwrap();
        assert_eq!(
            args.command,
            Command::Mcp(McpArgs {
                server: None,
                child: vec!["npx".into(), "-y".into(), "server-fs".into()],
            })
        );
        assert_eq!(
            args.config.as_deref().map(|p| p.to_str().unwrap()),
            Some("config.json")
        );

        // Child flags after `--` that look like our own flags are child argv.
        let args = Args::parse([
            "mcp".into(),
            "--".into(),
            "python".into(),
            "--config".into(),
            "child.json".into(),
        ])
        .unwrap();
        assert_eq!(
            args.command,
            Command::Mcp(McpArgs {
                server: None,
                child: vec!["python".into(), "--config".into(), "child.json".into()],
            })
        );

        // Omitting `--` entirely is valid: falls back to the configured
        // server (single-server configs).
        let args = Args::parse(["mcp".into(), "--config".into(), "c.json".into()]).unwrap();
        assert_eq!(
            args.command,
            Command::Mcp(McpArgs {
                server: None,
                child: Vec::new(),
            })
        );

        let args = Args::parse([
            "mcp".into(),
            "--server".into(),
            "fs".into(),
            "--".into(),
            "npx".into(),
        ])
        .unwrap();
        assert_eq!(
            args.command,
            Command::Mcp(McpArgs {
                server: Some("fs".into()),
                child: vec!["npx".into()],
            })
        );

        let error = Args::parse(["mcp".into(), "--".into()]).unwrap_err();
        assert!(error.contains("requires a child command"), "{error}");

        // Unknown flags before `--` are errors.
        let error = Args::parse([
            "mcp".into(),
            "--port".into(),
            "1".into(),
            "--".into(),
            "x".into(),
        ])
        .unwrap_err();
        assert!(error.contains("unknown mcp argument"), "{error}");
    }

    #[test]
    fn approvals_approve_and_deny_commands_parse_cleanly() {
        let list = Args::parse(["approvals".into(), "--json".into()]).unwrap();
        assert_eq!(
            list.command,
            Command::Approvals(super::ApprovalsCliArgs {
                action: mw_proxy::approvals_cli::CliAction::List,
                json: true,
                operator_token_stdin: false,
            })
        );

        let approve = Args::parse([
            "--config".into(),
            "/tmp/alt.json".into(),
            "approve".into(),
            "tok123".into(),
            "--once".into(),
            "--reason".into(),
            "verified".into(),
            "--operator-token-stdin".into(),
        ])
        .unwrap();
        assert_eq!(
            approve.config.as_deref(),
            Some(std::path::Path::new("/tmp/alt.json"))
        );
        assert_eq!(
            approve.command,
            Command::Approvals(super::ApprovalsCliArgs {
                action: mw_proxy::approvals_cli::CliAction::Approve {
                    target: "tok123".into(),
                    reason: Some("verified".into()),
                    once: true,
                },
                json: false,
                operator_token_stdin: true,
            })
        );

        let deny = Args::parse([
            "deny".into(),
            "tok999".into(),
            "--config=/tmp/deny.json".into(),
            "--reason=nope".into(),
        ])
        .unwrap();
        assert_eq!(
            deny.config.as_deref(),
            Some(std::path::Path::new("/tmp/deny.json"))
        );
        assert_eq!(
            deny.command,
            Command::Approvals(super::ApprovalsCliArgs {
                action: mw_proxy::approvals_cli::CliAction::Deny {
                    target: "tok999".into(),
                    reason: Some("nope".into()),
                },
                json: false,
                operator_token_stdin: false,
            })
        );

        for invalid in [
            vec!["approve"],
            vec!["deny"],
            vec!["approve", "a", "b"],
            vec!["deny", "a", "--once"],
            vec!["approvals", "approve"],
        ] {
            assert!(
                Args::parse(invalid.iter().map(|s| (*s).to_string())).is_err(),
                "expected invalid approvals CLI args to fail: {invalid:?}"
            );
        }
    }

    /// Labeled smoke — this validates the raw API path and key names, not decay
    /// behavior). Allocator context: integration-test binaries have no
    /// `#[global_allocator]` (inert jemalloc, arenas created lazily), while
    /// this `--bin` test harness compiles the jemalloc global allocator but
    /// runs it untuned — either way the assertions here are about key validity
    /// and read-back, not allocator behavior.
    #[cfg(unix)]
    #[test]
    fn jemalloc_arenas_decay_keys_read_back() {
        // SAFETY: documented ssize_t mallctl keys.
        unsafe {
            tikv_jemalloc_ctl::raw::write(b"arena.0.dirty_decay_ms\0", 10_000 as libc::ssize_t)
                .expect("arena.0.dirty_decay_ms write");
            tikv_jemalloc_ctl::raw::write(b"arena.0.muzzy_decay_ms\0", 0 as libc::ssize_t)
                .expect("arena.0.muzzy_decay_ms write");
            let dirty: libc::ssize_t =
                tikv_jemalloc_ctl::raw::read(b"arena.0.dirty_decay_ms\0").expect("read");
            let muzzy: libc::ssize_t =
                tikv_jemalloc_ctl::raw::read(b"arena.0.muzzy_decay_ms\0").expect("read");
            assert_eq!(dirty, 10_000);
            assert_eq!(muzzy, 0);
        }
    }

    #[tokio::test]
    async fn tls_acceptor_reports_missing_certificate_file() {
        let tls = ProxyTlsConfig {
            enabled: true,
            cert_path: "/tmp/modelwarden-missing-cert.pem".into(),
            key_path: "/tmp/modelwarden-missing-key.pem".into(),
            post_quantum_key_exchange: true,
        };

        let Err(error) = tls_acceptor(&tls).await else {
            panic!("missing certificate should fail");
        };

        assert!(error.contains("proxy.tls.cert_path"));
    }

    #[test]
    fn args_parse_doctor_commands() {
        let check = Args::parse([
            "doctor".into(),
            "--check".into(),
            "--config".into(),
            "/tmp/cfg.json".into(),
        ])
        .unwrap();
        assert_eq!(
            check.command,
            Command::Doctor {
                action: mw_proxy::doctor::DoctorAction::Check,
                password_stdin: false,
                strict: false,
                json: false,
            }
        );
        assert_eq!(
            check.config.as_deref(),
            Some(std::path::Path::new("/tmp/cfg.json"))
        );

        let security = Args::parse([
            "doctor".into(),
            "--security".into(),
            "--strict".into(),
            "--json".into(),
            "--config".into(),
            "/tmp/cfg.json".into(),
        ])
        .unwrap();
        assert_eq!(
            security.command,
            Command::Doctor {
                action: mw_proxy::doctor::DoctorAction::Security,
                password_stdin: false,
                strict: true,
                json: true,
            }
        );
        assert!(Args::parse(["doctor".into(), "--strict".into()]).is_err());

        let recover = Args::parse([
            "doctor".into(),
            "--auth-recover".into(),
            "--password-stdin".into(),
        ])
        .unwrap();
        assert_eq!(
            recover.command,
            Command::Doctor {
                action: mw_proxy::doctor::DoctorAction::AuthRecover,
                password_stdin: true,
                strict: false,
                json: false,
            }
        );

        assert!(
            Args::parse(["doctor".into(), "--check".into(), "--password-stdin".into()]).is_err()
        );
        assert!(Args::parse(["doctor".into(), "--check".into(), "--auth-recover".into()]).is_err());
    }
}

#[cfg(all(test, target_os = "macos"))]
mod installer_restart_cli_tests {
    use super::*;
    #[test]
    fn hidden_restart_command_accepts_no_paths_options_or_uid() {
        assert_eq!(
            Args::parse(["installer-restart", "commit"].map(String::from))
                .unwrap()
                .command,
            Command::InstallerRestart(mw_proxy::macos_installer_restart::Action::Commit)
        );
        for args in [
            vec!["installer-restart"],
            vec!["installer-restart", "rollback"],
            vec!["installer-restart", "commit", "--config", "/tmp/injected"],
            vec!["installer-restart", "commit", "--uid", "0"],
        ] {
            assert!(Args::parse(args.into_iter().map(String::from)).is_err());
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_installer_restart_boundary_tests {
    use super::*;
    #[test]
    fn macos_installer_helper_is_not_a_linux_command() {
        assert!(Args::parse(["installer-restart", "commit"].map(String::from)).is_err());
    }
}

#[cfg(test)]
mod ha_cli_parser_tests {
    use super::*;

    #[test]
    fn ha_cli_routes_all_non_help_invocations_to_ce_pro_refusal() {
        for invocation in [
            vec!["ha"],
            vec!["ha", "serve"],
            vec!["ha", "serve", "--config", "/etc/mw/ha.json"],
            vec!["ha", "check"],
            vec!["ha", "check", "-c=/etc/mw/ha.json"],
            vec!["ha", "status", "--config", "/etc/mw/ha.json"],
        ] {
            let parsed = Args::parse(invocation.iter().map(|arg| arg.to_string())).unwrap();
            assert!(!parsed.help, "{invocation:?}");
            assert_eq!(parsed.command, Command::Ha, "{invocation:?}");
        }

        for help_invocation in [
            vec!["ha", "--help"],
            vec!["ha", "-h"],
            vec!["ha", "serve", "--help"],
        ] {
            let help = Args::parse(help_invocation.iter().map(|arg| arg.to_string())).unwrap();
            assert!(help.help, "{help_invocation:?}");
        }
    }

    #[test]
    fn mcp_pins_cli_parses_list_approve_and_reset() {
        use super::{Args, Command, McpPinsAction, McpPinsArgs};

        let list_args = Args::parse([
            "mcp".into(),
            "pins".into(),
            "list".into(),
            "--config".into(),
            "c.json".into(),
            "--server".into(),
            "github".into(),
            "--json".into(),
        ])
        .unwrap();
        assert_eq!(
            list_args.command,
            Command::McpPins(McpPinsArgs {
                action: McpPinsAction::List {
                    server: Some("github".into()),
                },
                json: true,
                operator_token_stdin: false,
            })
        );
        assert_eq!(
            list_args.config.as_deref().and_then(|p| p.to_str()),
            Some("c.json")
        );

        let digest_hex = "a".repeat(64);
        let approve_args = Args::parse([
            "mcp".into(),
            "pins".into(),
            "approve".into(),
            "fs".into(),
            "read_file".into(),
            "--digest".into(),
            digest_hex.to_uppercase(),
            "--config".into(),
            "c.json".into(),
            "--operator-token-stdin".into(),
        ])
        .unwrap();
        assert_eq!(
            approve_args.command,
            Command::McpPins(McpPinsArgs {
                action: McpPinsAction::Approve {
                    server: "fs".into(),
                    tool: Some("read_file".into()),
                    all: false,
                    digest: Some(digest_hex),
                },
                json: false,
                operator_token_stdin: true,
            })
        );

        let approve_all_args = Args::parse([
            "mcp".into(),
            "pins".into(),
            "approve".into(),
            "fs".into(),
            "--all".into(),
        ])
        .unwrap();
        assert_eq!(
            approve_all_args.command,
            Command::McpPins(McpPinsArgs {
                action: McpPinsAction::Approve {
                    server: "fs".into(),
                    tool: None,
                    all: true,
                    digest: None,
                },
                json: false,
                operator_token_stdin: false,
            })
        );

        let reset_args = Args::parse([
            "mcp".into(),
            "pins".into(),
            "reset".into(),
            "fs".into(),
            "read_file".into(),
            "--operator-token-stdin".into(),
        ])
        .unwrap();
        assert_eq!(
            reset_args.command,
            Command::McpPins(McpPinsArgs {
                action: McpPinsAction::Reset {
                    server: "fs".into(),
                    tool: Some("read_file".into()),
                    all: false,
                },
                json: false,
                operator_token_stdin: true,
            })
        );

        // H41-18/H87-09: ANSI CSI/OSC and control characters are stripped before terminal display.
        let dirty = "\x1b[31mred\x1b[0m\x1b]0;pwn\x07line1\nline2\x00ok";
        let clean = super::sanitize_terminal_text(dirty);
        assert_eq!(clean, "redline1 line2ok");

        assert!(
            Args::parse([
                "mcp".into(),
                "pins".into(),
                "approve".into(),
                "fs".into(),
                "--all".into(),
                "--digest".into(),
                "b".repeat(64),
            ])
            .is_err()
        );
        assert!(
            Args::parse([
                "mcp".into(),
                "pins".into(),
                "approve".into(),
                "fs".into(),
                "read_file".into(),
                "--digest".into(),
                "not-a-hex-digest".into(),
            ])
            .is_err()
        );
    }

    #[tokio::test]
    async fn h41_14_and_h41_18_run_mcp_pins_cli_rejects_symlink_and_unauthenticated_mutations() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let mut cfg = mw_core::config::ModelWardenConfig::default_valid();
        cfg.api_key.clear();
        cfg.dashboard.password.clear();
        mw_core::sensitive_file::write_protected_file_sync(
            &config_path,
            &serde_json::to_vec(&cfg).unwrap(),
        )
        .unwrap();

        #[cfg(unix)]
        {
            let link_path = dir.path().join("config-link.json");
            std::os::unix::fs::symlink(&config_path, &link_path).unwrap();
            let list_err = super::run_mcp_pins_cli(
                McpPinsArgs {
                    action: McpPinsAction::List { server: None },
                    json: false,
                    operator_token_stdin: false,
                },
                Some(link_path.clone()),
            )
            .await
            .unwrap_err();
            assert!(list_err.contains("symlink"), "{list_err}");

            let approve_err = super::run_mcp_pins_cli(
                McpPinsArgs {
                    action: McpPinsAction::Approve {
                        server: "fs".into(),
                        tool: Some("read_file".into()),
                        all: false,
                        digest: None,
                    },
                    json: false,
                    operator_token_stdin: false,
                },
                Some(link_path),
            )
            .await
            .unwrap_err();
            assert!(approve_err.contains("symlink"), "{approve_err}");
        }

        if std::env::var(mw_proxy::approvals_cli::OPERATOR_AUTOMATION_TOKEN_ENV).is_err() {
            let approve_err = super::run_mcp_pins_cli(
                McpPinsArgs {
                    action: McpPinsAction::Approve {
                        server: "fs".into(),
                        tool: Some("read_file".into()),
                        all: false,
                        digest: None,
                    },
                    json: false,
                    operator_token_stdin: false,
                },
                Some(config_path.clone()),
            )
            .await
            .unwrap_err();
            assert!(
                approve_err.contains("operator authentication"),
                "{approve_err}"
            );

            let reset_err = super::run_mcp_pins_cli(
                McpPinsArgs {
                    action: McpPinsAction::Reset {
                        server: "fs".into(),
                        tool: Some("read_file".into()),
                        all: false,
                    },
                    json: false,
                    operator_token_stdin: false,
                },
                Some(config_path),
            )
            .await
            .unwrap_err();
            assert!(reset_err.contains("operator authentication"), "{reset_err}");
        }
    }
}
