//! The console log (standard output) follows `logging.console_output` and `logging.level`, at start
//! and whenever a saved configuration is applied (owner, Worker/Settings-All #2352: settings that are
//! saved must work). A non-empty `RUST_LOG` stays the expert override: while it is set, it decides.

use std::path::Path;
use std::sync::OnceLock;

use mw_core::config::LoggingConfig;
use tracing_subscriber::Registry;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::reload;

/// The console layer's filter, reloadable after the configuration is read.
pub type ConsoleFilter = reload::Layer<Targets, Registry>;

static HANDLE: OnceLock<reload::Handle<Targets, Registry>> = OnceLock::new();

/// The console layer's filter, starting from `initial` (the proxy passes its `RUST_LOG` filter, or
/// INFO) until a configuration is read. The proxy installs it once; [`apply`] then follows the
/// configuration.
pub fn layer(initial: Targets) -> ConsoleFilter {
    let (filter, handle) = reload::Layer::new(initial);
    let _ = HANDLE.set(handle);
    filter
}

/// Makes the console log follow `logging`, unless `RUST_LOG` decides it. Does nothing before
/// [`layer`] is installed (tests, the MCP gateway's stderr-only subscriber).
pub fn apply(logging: &LoggingConfig) {
    if rust_log_overrides(std::env::var("RUST_LOG").ok().as_deref()) {
        return;
    }
    if let Some(handle) = HANDLE.get()
        && let Err(error) = handle.reload(targets_for(logging))
    {
        eprintln!("mw-proxy: could not apply the console log settings: {error}");
    }
}

/// Applies the `logging` section of the configuration file at `path` before the full load, so
/// console output that is off stays off from the first line. A missing or unreadable file changes
/// nothing; the full load reports it.
pub fn apply_from_file(path: &Path) {
    if let Some(logging) = logging_in_file(path) {
        apply(&logging);
    }
}

fn logging_in_file(path: &Path) -> Option<LoggingConfig> {
    let bytes = mw_core::sensitive_file::read_sensitive_file_sync(
        path,
        mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
    )
    .ok()?;
    let mut document: serde_json::Value = serde_json::from_slice(bytes.as_slice()).ok()?;
    let logging = document.get_mut("logging")?.take();
    serde_json::from_value(logging).ok()
}

/// Whether `RUST_LOG` decides the console log instead of the configuration.
pub fn rust_log_overrides(rust_log: Option<&str>) -> bool {
    rust_log.is_some_and(|value| !value.trim().is_empty())
}

/// The console filter a configuration asks for: nothing when console output is off, otherwise its
/// level for every target. An unknown level falls back to INFO, as when it is unset.
pub fn targets_for(logging: &LoggingConfig) -> Targets {
    if !logging.console_output {
        return Targets::new().with_default(LevelFilter::OFF);
    }
    let level = logging
        .level
        .trim()
        .parse::<LevelFilter>()
        .unwrap_or(LevelFilter::INFO);
    Targets::new().with_default(level)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::{Layer, fmt};

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Captured {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    fn logging(console_output: bool, level: &str) -> LoggingConfig {
        LoggingConfig {
            console_output,
            level: level.into(),
            ..LoggingConfig::default()
        }
    }

    #[test]
    fn a_reloaded_console_filter_follows_the_settings() {
        let out = Captured::default();
        let (filter, handle) = reload::Layer::new(Targets::new().with_default(LevelFilter::INFO));
        let writer = out.clone();
        let subscriber = tracing_subscriber::registry().with(
            fmt::layer()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .with_filter(filter),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("before any settings");
            handle.reload(targets_for(&logging(false, "info"))).unwrap();
            tracing::error!("console output off");
            handle.reload(targets_for(&logging(true, "warn"))).unwrap();
            tracing::info!("info below warn");
            tracing::warn!("warn at warn");
            handle.reload(targets_for(&logging(true, "debug"))).unwrap();
            tracing::debug!("debug at debug");
        });
        let text = out.text();
        assert!(text.contains("before any settings"), "{text}");
        assert!(!text.contains("console output off"), "{text}");
        assert!(!text.contains("info below warn"), "{text}");
        assert!(text.contains("warn at warn"), "{text}");
        assert!(text.contains("debug at debug"), "{text}");
    }

    #[test]
    fn the_logging_section_is_read_from_the_file_and_anything_else_changes_nothing() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("config.json");
        mw_core::sensitive_file::write_sensitive_file_sync(
            &path,
            br#"{"version":"x","logging":{"console_output":false,"level":"warn"},"other":1}"#,
        )
        .unwrap();
        let logging = logging_in_file(&path).unwrap();
        assert!(!logging.console_output);
        assert_eq!(logging.level, "warn");
        mw_core::sensitive_file::write_sensitive_file_sync(&path, b"{ not json").unwrap();
        assert!(logging_in_file(&path).is_none());
        mw_core::sensitive_file::write_sensitive_file_sync(&path, br#"{"version":"x"}"#).unwrap();
        assert!(logging_in_file(&path).is_none());
        assert!(logging_in_file(&dir.path().join("missing.json")).is_none());
    }

    #[test]
    fn rust_log_overrides_only_when_set() {
        assert!(!rust_log_overrides(None));
        assert!(!rust_log_overrides(Some("")));
        assert!(!rust_log_overrides(Some("  ")));
        assert!(rust_log_overrides(Some("debug")));
    }

    #[test]
    fn an_unknown_level_falls_back_to_info() {
        let targets = targets_for(&logging(true, "loud"));
        assert!(targets.would_enable("mw_proxy", &tracing::Level::INFO));
        assert!(!targets.would_enable("mw_proxy", &tracing::Level::DEBUG));
        let off = targets_for(&logging(false, "trace"));
        assert!(!off.would_enable("mw_proxy", &tracing::Level::ERROR));
    }
}
