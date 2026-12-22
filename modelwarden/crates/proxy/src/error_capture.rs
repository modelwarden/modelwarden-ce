//! Bridge process error events and panics into the same bounded store as
//! structured request failures. Producers never take the store lock or write
//! disk.
//!
//! Structured reports raised on request, stream and runtime paths get their
//! stack trace through [`push_with_request_stack`]. It keeps std's capture
//! semantics (`RUST_LIB_BACKTRACE` / `RUST_BACKTRACE`) but never symbolizes on
//! the caller's thread; see that function.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, RwLock, TryLockError, Weak};
use std::time::{Duration, Instant};

use mw_core::observability::error_monitoring::{StackCapture, StackResolver};
use mw_core::observability::{ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore};
use tracing::{
    Event, Subscriber,
    field::{Field, Visit},
};
use tracing_subscriber::{Layer, layer::Context};
use uuid::Uuid;

enum Captured {
    Event {
        target: &'static str,
        file: &'static str,
        report: ErrorReport,
    },
    Panic(PanicCapture),
    Flush(SyncSender<()>),
}

struct PanicCapture {
    message: String,
    location: String,
    backtrace: String,
    fingerprint: String,
}

const MAX_PANIC_MESSAGE_BYTES: usize = 2 * 1024;
const MAX_PANIC_LOCATION_BYTES: usize = 1024;
const MAX_PANIC_BACKTRACE_BYTES: usize = 8 * 1024;

/// Stored until the resolver thread replaces it with the formatted stack.
pub const STACK_PENDING: &str = "stack trace pending: symbolizing off the request path";
pub const STACK_QUEUE_FULL: &str = "stack trace unavailable: the symbolization queue was full";
pub const STACK_RESOLVER_BUSY: &str =
    "stack trace unavailable: captured while another stack trace was being symbolized";
pub const STACK_NO_RESOLVER: &str =
    "stack trace unavailable: this error store has no background symbolizer";
pub const STACK_SYMBOLIZATION_FAILED: &str = "stack trace unavailable: symbolization failed";

/// Formatting bound for a resolved request-path stack. It is above the
/// store's 16 KiB stack bound, so redaction and truncation marking still
/// happen in the store exactly as for an inline stack.
const MAX_REQUEST_STACK_FORMAT_BYTES: usize = 17 * 1024;
const STACK_QUEUE_CAPACITY: usize = 64;

/// Record a structured report raised on a request, stream or runtime path,
/// with the caller's stack trace. The caller holds the store's mutex and may
/// run on an async runtime thread.
///
/// Capture follows std's rules: `RUST_LIB_BACKTRACE`, else `RUST_BACKTRACE`.
/// When capture is disabled, the stack is `disabled backtrace`, as before.
/// When it is enabled, only the frame walk happens here. Symbolization
/// (`Backtrace` formatting) can block for seconds on Windows, where dbghelp
/// loads the PDB. It therefore runs on one background resolver thread, which
/// replaces the stored placeholder afterwards through a short store lock.
///
/// The store must be bound with [`bind_request_stacks`]. An unbound store, a
/// full resolver queue, or a capture attempted while the resolver is
/// symbolizing (std then holds its global backtrace lock, so the frame walk
/// would wait) records a fixed explanatory text and is counted in
/// [`request_stack_stats`].
pub(crate) fn push_with_request_stack(store: &mut ErrorStore, mut report: ErrorReport) {
    match store.stack_resolver() {
        Some(resolver) => match resolver.capture(report.id) {
            StackCapture::Ready(stack) => {
                report.stack = stack;
                store.push(report);
            }
            StackCapture::Pending(placeholder) => {
                report.stack = placeholder;
                store.push_pending_stack(report);
            }
        },
        None => {
            report.stack = RequestStackResolver::global().unbound_stack();
            store.push(report);
        }
    }
}

/// Bind a shared store to the process stack resolver. Repeated calls keep the
/// first binding. Projections and stores that are never bound do not resolve
/// request-path stacks.
pub fn bind_request_stacks(store: &Arc<Mutex<ErrorStore>>) {
    RequestStackResolver::global().bind(store);
}

/// Process-wide counters of request-path stack captures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RequestStackStats {
    /// Stacks symbolized and applied to a stored report.
    pub resolved: u64,
    /// Captures dropped because the resolver queue was full.
    pub queue_full: u64,
    /// Captures skipped while the resolver was symbolizing.
    pub resolver_busy: u64,
    /// Captures recorded in a store without a resolver binding.
    pub no_resolver: u64,
}

pub fn request_stack_stats() -> RequestStackStats {
    RequestStackResolver::global().stats()
}

type Symbolizer = Arc<dyn Fn(&Backtrace) -> String + Send + Sync>;

struct StackJob {
    store: Weak<Mutex<ErrorStore>>,
    id: Uuid,
    backtrace: Backtrace,
}

#[derive(Default)]
struct StackCounters {
    resolved: AtomicU64,
    queue_full: AtomicU64,
    resolver_busy: AtomicU64,
    no_resolver: AtomicU64,
}

struct RequestStackResolver {
    capture: fn() -> Backtrace,
    symbolize: Symbolizer,
    capacity: usize,
    /// Held for writing while the resolver symbolizes. Capture only proceeds
    /// with a read guard from `try_read`, so a request thread never waits for
    /// std's global backtrace lock while the resolver holds it.
    gate: Arc<RwLock<()>>,
    counters: Arc<StackCounters>,
    /// Spawned on the first captured stack, so disabled capture adds no thread.
    sender: OnceLock<Option<SyncSender<StackJob>>>,
}

impl RequestStackResolver {
    fn new(capture: fn() -> Backtrace, symbolize: Symbolizer, capacity: usize) -> Self {
        Self {
            capture,
            symbolize,
            capacity,
            gate: Arc::new(RwLock::new(())),
            counters: Arc::new(StackCounters::default()),
            sender: OnceLock::new(),
        }
    }

    fn global() -> &'static Arc<Self> {
        static GLOBAL: OnceLock<Arc<RequestStackResolver>> = OnceLock::new();
        GLOBAL.get_or_init(|| {
            Arc::new(Self::new(
                Backtrace::capture,
                Arc::new(|backtrace| bounded_display(backtrace, MAX_REQUEST_STACK_FORMAT_BYTES)),
                STACK_QUEUE_CAPACITY,
            ))
        })
    }

    fn bind(self: &Arc<Self>, store: &Arc<Mutex<ErrorStore>>) {
        let mut guard = store.lock().unwrap_or_else(|error| error.into_inner());
        if guard.stack_resolver().is_none() {
            guard.set_stack_resolver(Arc::new(StoreStackBinding {
                resolver: self.clone(),
                store: Arc::downgrade(store),
            }));
        }
    }

    fn stats(&self) -> RequestStackStats {
        RequestStackStats {
            resolved: self.counters.resolved.load(Ordering::Relaxed),
            queue_full: self.counters.queue_full.load(Ordering::Relaxed),
            resolver_busy: self.counters.resolver_busy.load(Ordering::Relaxed),
            no_resolver: self.counters.no_resolver.load(Ordering::Relaxed),
        }
    }

    /// Walk the caller's frames without symbolizing, or `None` while the
    /// resolver is symbolizing.
    fn capture_frames(&self) -> Option<Backtrace> {
        let _read = match self.gate.try_read() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                self.counters.resolver_busy.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        Some((self.capture)())
    }

    /// Stack text for a store without a binding. It never symbolizes.
    fn unbound_stack(&self) -> String {
        match self.capture_frames() {
            None => STACK_RESOLVER_BUSY.to_owned(),
            Some(backtrace) if backtrace.status() == BacktraceStatus::Captured => {
                self.counters.no_resolver.fetch_add(1, Ordering::Relaxed);
                STACK_NO_RESOLVER.to_owned()
            }
            // `disabled backtrace` / `unsupported backtrace`: fixed text.
            Some(backtrace) => backtrace.to_string(),
        }
    }

    fn sender(&self) -> Option<&SyncSender<StackJob>> {
        self.sender.get_or_init(|| self.spawn()).as_ref()
    }

    fn spawn(&self) -> Option<SyncSender<StackJob>> {
        let (sender, receiver) = mpsc::sync_channel::<StackJob>(self.capacity);
        let worker = self.worker();
        std::thread::Builder::new()
            .name("error-stack-resolver".into())
            .spawn(move || {
                while let Ok(job) = receiver.recv() {
                    worker.resolve(job);
                }
            })
            .ok()
            .map(|_| sender)
    }

    fn worker(&self) -> StackWorker {
        StackWorker {
            gate: self.gate.clone(),
            counters: self.counters.clone(),
            symbolize: self.symbolize.clone(),
        }
    }
}

/// The resolver thread's state. It holds no sender, so the thread exits once
/// the process resolver is gone.
struct StackWorker {
    gate: Arc<RwLock<()>>,
    counters: Arc<StackCounters>,
    symbolize: Symbolizer,
}

impl StackWorker {
    fn resolve(&self, job: StackJob) {
        let StackJob {
            store,
            id,
            backtrace,
        } = job;
        let stack = {
            let _write = self.gate.write().unwrap_or_else(|error| error.into_inner());
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                (self.symbolize)(&backtrace)
            }))
            .unwrap_or_else(|_| STACK_SYMBOLIZATION_FAILED.to_owned())
        };
        drop(backtrace);
        // The store lock is taken only after symbolization. An evicted report
        // or a dropped store discards the stack silently.
        let Some(store) = store.upgrade() else {
            return;
        };
        let mut guard = store.lock().unwrap_or_else(|error| error.into_inner());
        if guard.resolve_pending_stack(id, &stack) {
            // Count while the store lock is still held: whoever sees the
            // resolved stack (which takes this lock) also sees it counted, so
            // `stats()` never lags the store.
            self.counters.resolved.fetch_add(1, Ordering::Relaxed);
        }
    }
}

struct StoreStackBinding {
    resolver: Arc<RequestStackResolver>,
    store: Weak<Mutex<ErrorStore>>,
}

impl StackResolver for StoreStackBinding {
    fn capture(&self, report_id: Uuid) -> StackCapture {
        let counters = &self.resolver.counters;
        let Some(backtrace) = self.resolver.capture_frames() else {
            return StackCapture::Ready(STACK_RESOLVER_BUSY.to_owned());
        };
        if backtrace.status() != BacktraceStatus::Captured {
            return StackCapture::Ready(backtrace.to_string());
        }
        let Some(sender) = self.resolver.sender() else {
            counters.no_resolver.fetch_add(1, Ordering::Relaxed);
            return StackCapture::Ready(STACK_NO_RESOLVER.to_owned());
        };
        let job = StackJob {
            store: self.store.clone(),
            id: report_id,
            backtrace,
        };
        match sender.try_send(job) {
            // The caller holds the store lock until the report is stored, so
            // the resolver cannot apply the stack before the report exists.
            Ok(()) => StackCapture::Pending(STACK_PENDING.to_owned()),
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                counters.queue_full.fetch_add(1, Ordering::Relaxed);
                StackCapture::Ready(STACK_QUEUE_FULL.to_owned())
            }
        }
    }
}

pub struct ErrorCaptureLayer {
    sender: SyncSender<Captured>,
    dropped: Arc<AtomicU64>,
}

pub struct ErrorCaptureHandle {
    sender: SyncSender<Captured>,
    receiver: Option<Receiver<Captured>>,
    dropped: Arc<AtomicU64>,
}

pub fn layer() -> (ErrorCaptureLayer, ErrorCaptureHandle) {
    let (sender, receiver) = mpsc::sync_channel(64);
    let dropped = Arc::new(AtomicU64::new(0));
    (
        ErrorCaptureLayer {
            sender: sender.clone(),
            dropped: dropped.clone(),
        },
        ErrorCaptureHandle {
            sender,
            receiver: Some(receiver),
            dropped,
        },
    )
}

impl<S: Subscriber> Layer<S> for ErrorCaptureLayer {
    fn on_event(&self, event: &Event<'_>, _context: Context<'_, S>) {
        if *event.metadata().level() != tracing::Level::ERROR {
            return;
        }
        let mut fields = Fields::default();
        event.record(&mut fields);
        let metadata = event.metadata();
        let message = fields
            .0
            .remove("message")
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_else(|| metadata.name().to_owned());
        if fields.1 > 0 {
            fields
                .0
                .insert("dropped_fields_count".into(), fields.1.into());
        }
        fields.0.insert("module".into(), metadata.target().into());
        fields
            .0
            .insert("source".into(), "process_error_event".into());
        let report = ErrorReport::new(
            ErrorCategory::InternalError,
            ErrorSeverity::Error,
            message,
            String::new(),
        )
        .with_metadata(fields.0.into());
        if self
            .sender
            .try_send(Captured::Event {
                target: metadata.target(),
                file: metadata.file().unwrap_or_default(),
                report,
            })
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Default)]
struct Fields(serde_json::Map<String, serde_json::Value>, usize);

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        if self.0.len() >= 16 {
            self.1 = self.1.saturating_add(1);
            return;
        }
        let mut end = value.len().min(2048);
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        let value = if end < value.len() {
            format!("{} [truncated]", &value[..end])
        } else {
            value.to_owned()
        };
        self.0.insert(field.name().to_owned(), value.into());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        // Format into a bounded writer so a large Debug implementation cannot
        // create an unbounded diagnostic allocation.
        struct Bounded(String);
        impl std::fmt::Write for Bounded {
            fn write_str(&mut self, text: &str) -> std::fmt::Result {
                let mut end = text.len().min(2048usize.saturating_sub(self.0.len()));
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                self.0.push_str(&text[..end]);
                if end < text.len() {
                    Err(std::fmt::Error)
                } else {
                    Ok(())
                }
            }
        }
        let mut buffer = Bounded(String::new());
        if std::fmt::write(&mut buffer, format_args!("{value:?}")).is_err() {
            buffer.0.push_str(" [truncated]");
        }
        self.record_str(field, &buffer.0);
    }
}

impl ErrorCaptureHandle {
    /// Install the process panic hook after the consumer is attached. The panic
    /// thread only captures bounded raw fields and performs a nonblocking queue
    /// send; redaction and ErrorStore writes remain on the consumer thread.
    pub fn install_panic_hook(&self, total_panics: Arc<AtomicU64>) {
        let sender = self.sender.clone();
        let dropped = self.dropped.clone();
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            total_panics.fetch_add(1, Ordering::Relaxed);
            let location = info
                .location()
                .map(|location| {
                    bounded_display(
                        &format_args!(
                            "{}:{}:{}",
                            location.file(),
                            location.line(),
                            location.column()
                        ),
                        MAX_PANIC_LOCATION_BYTES,
                    )
                })
                .unwrap_or_else(|| "unknown".to_string());
            let fingerprint = info
                .location()
                .map(|location| {
                    bounded_display(
                        &format_args!("process_panic:{}:{}", location.file(), location.line()),
                        MAX_PANIC_LOCATION_BYTES,
                    )
                })
                .unwrap_or_else(|| "process_panic:unknown".to_string());
            let message = info
                .payload()
                .downcast_ref::<String>()
                .map(|message| bounded_string(message, MAX_PANIC_MESSAGE_BYTES))
                .or_else(|| {
                    info.payload()
                        .downcast_ref::<&str>()
                        .map(|message| bounded_string(message, MAX_PANIC_MESSAGE_BYTES))
                })
                .unwrap_or_else(|| "non-string panic payload".to_string());
            let backtrace = bounded_display(
                &std::backtrace::Backtrace::capture(),
                MAX_PANIC_BACKTRACE_BYTES,
            );
            if sender
                .try_send(Captured::Panic(PanicCapture {
                    message,
                    location,
                    backtrace,
                    fingerprint,
                }))
                .is_err()
            {
                dropped.fetch_add(1, Ordering::Relaxed);
            }
            previous(info);
        }));
    }

    pub fn attach(&mut self, store: &Arc<Mutex<ErrorStore>>) -> std::io::Result<()> {
        let Some(receiver) = self.receiver.take() else {
            return Ok(());
        };
        let store = Arc::downgrade(store);
        let dropped = self.dropped.clone();
        std::thread::Builder::new().name("error-capture".into()).spawn(move || {
            while let Ok(captured) = receiver.recv() {
                let Some(store) = store.upgrade() else { break; };
                let mut store = store.lock().unwrap_or_else(|error| error.into_inner());
                let lost = dropped.swap(0, Ordering::Relaxed);
                if lost > 0 {
                    store.push(ErrorReport::new(ErrorCategory::InternalError, ErrorSeverity::Error,
                        format!("Error capture queue overflow: {lost} diagnostic events were dropped"), String::new())
                        .with_fingerprint("diagnostics:error_capture_overflow"));
                }
                match captured {
                    Captured::Event {
                        target,
                        file,
                        report,
                    } => {
                        let fingerprint = tracing_error_fingerprint(
                            target,
                            file,
                            &report.message,
                            store.redact_keys(),
                        );
                        store.push(report.with_fingerprint(fingerprint));
                    }
                    Captured::Panic(panic) => store.push(
                        ErrorReport::new(
                            ErrorCategory::Panic,
                            ErrorSeverity::Fatal,
                            panic.message,
                            panic.backtrace,
                        )
                        .with_fingerprint(panic.fingerprint)
                        .with_metadata(serde_json::json!({
                            "source": "process_panic",
                            "location": panic.location,
                        })),
                    ),
                    Captured::Flush(reply) => { let _ = reply.send(()); }
                }
            }
        })?;
        Ok(())
    }

    pub fn flush(&self) -> std::io::Result<()> {
        self.flush_with_timeout(Duration::from_secs(5))
    }

    fn flush_with_timeout(&self, timeout: Duration) -> std::io::Result<()> {
        // The enqueue and acknowledgment share one deadline. A busy capture
        // queue must drain before the checkpoint, without allowing shutdown to
        // wait indefinitely for a stalled consumer or store lock.
        let deadline = Instant::now() + timeout;
        let (reply, done) = mpsc::sync_channel(1);
        let mut checkpoint = Captured::Flush(reply);
        loop {
            match self.sender.try_send(checkpoint) {
                Ok(()) => break,
                Err(mpsc::TrySendError::Full(pending)) => {
                    checkpoint = pending;
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "error capture checkpoint timed out",
                        ));
                    }
                    std::thread::sleep(remaining.min(Duration::from_millis(5)));
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "error capture stopped",
                    ));
                }
            }
        }
        done.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "error capture checkpoint timed out",
                ),
                mpsc::RecvTimeoutError::Disconnected => {
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "error capture stopped")
                }
            })
    }
}

fn normalized_error_message_key(message: &str, redact_keys: &[String]) -> String {
    // Redact the full, original-case message before normalization so
    // case-sensitive token rules (`eyJ...` JWTs, `AIza...` Google keys) and
    // length-threshold rules (tokens straddling an arbitrary byte cutoff) mask
    // secrets cleanly prior to hashing.
    let redacted = mw_core::redaction::redact_text_with_keys(message, redact_keys);
    let mut normalized = String::with_capacity(redacted.len().min(256));
    for token in redacted.split_whitespace() {
        if !normalized.is_empty() {
            normalized.push(' ');
        }
        let cleaned = token.trim_matches(|ch: char| {
            matches!(ch, ',' | '.' | ';' | '(' | ')' | '[' | ']' | '\'' | '"')
        });
        let replacement = if is_uuid_like(cleaned) || is_long_hex(cleaned) {
            "<id>"
        } else if !cleaned.is_empty() && cleaned.bytes().all(|b| b.is_ascii_digit()) {
            "<n>"
        } else {
            ""
        };
        if !replacement.is_empty() {
            normalized.push_str(replacement);
        } else {
            for ch in token.chars() {
                for lower in ch.to_lowercase() {
                    normalized.push(lower);
                }
            }
        }
    }
    if normalized.is_empty() {
        "empty".to_string()
    } else {
        normalized
    }
}

fn tracing_error_fingerprint(
    target: &str,
    file: &str,
    message: &str,
    redact_keys: &[String],
) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;

    let normalized = normalized_error_message_key(message, redact_keys);
    let mut hasher = Sha256::new();
    hasher.update(b"mw-tracing-error-fp-v1\0");
    hasher.update(normalized.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!("tracing:{target}:{file}:msg-{hex}-sha")
}

fn is_uuid_like(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() == 36
        && bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
}

fn is_long_hex(token: &str) -> bool {
    let hex = token.strip_prefix("0x").unwrap_or(token);
    hex.len() >= 8
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && hex.bytes().any(|b| b.is_ascii_digit())
}

fn bounded_string(value: &str, limit: usize) -> String {
    let mut end = value.len().min(limit);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

fn bounded_display(value: &impl std::fmt::Display, limit: usize) -> String {
    struct BoundedWriter {
        value: String,
        limit: usize,
    }

    impl std::fmt::Write for BoundedWriter {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            let remaining = self.limit.saturating_sub(self.value.len());
            let mut end = text.len().min(remaining);
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            self.value.push_str(&text[..end]);
            if end < text.len() {
                Err(std::fmt::Error)
            } else {
                Ok(())
            }
        }
    }

    let mut output = BoundedWriter {
        value: String::with_capacity(limit),
        limit,
    };
    let _ = std::fmt::write(&mut output, format_args!("{value}"));
    output.value
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use tracing_subscriber::prelude::*;

    const PANIC_CHILD_ENV: &str = "MODELWARDEN_ERROR_CAPTURE_PANIC_CHILD";

    fn fill_queue(handle: &ErrorCaptureHandle) -> usize {
        let mut accepted = 0;
        loop {
            let report = ErrorReport::new(
                ErrorCategory::InternalError,
                ErrorSeverity::Error,
                format!("queued fixture failure {accepted}"),
                String::new(),
            );
            match handle.sender.try_send(Captured::Event {
                target: "mw_proxy::error_capture::tests",
                file: "error_capture.rs",
                report,
            }) {
                Ok(()) => accepted += 1,
                Err(mpsc::TrySendError::Full(_)) => return accepted,
                Err(mpsc::TrySendError::Disconnected(_)) => panic!("fixture consumer stopped"),
            }
        }
    }

    #[test]
    fn full_queue_checkpoint_waits_for_all_accepted_events() {
        let (_capture, mut handle) = layer();
        let store = Arc::new(Mutex::new(ErrorStore::with_capacity(100)));
        let guard = store.lock().unwrap();
        handle.attach(&store).unwrap();
        let accepted = fill_queue(&handle);
        assert!((64..=65).contains(&accepted));
        let (completed, completion) = mpsc::sync_channel(1);

        std::thread::scope(|scope| {
            scope.spawn(move || {
                completed
                    .send(handle.flush_with_timeout(Duration::from_secs(2)))
                    .unwrap();
            });
            assert!(matches!(
                completion.recv_timeout(Duration::from_millis(30)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ));
            drop(guard);
            completion
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .unwrap();
        });
        assert_eq!(store.lock().unwrap().len(), accepted);
    }

    #[test]
    fn full_queue_checkpoint_has_a_bounded_deadline() {
        let (_capture, handle) = layer();
        assert_eq!(fill_queue(&handle), 64);
        // The receiver intentionally has no worker: neither queue space nor an
        // acknowledgment can arrive. Shutdown must still return on its budget.
        let started = Instant::now();
        let error = handle
            .flush_with_timeout(Duration::from_millis(30))
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn real_error_event_is_captured_and_warning_is_not() {
        let (capture, mut handle) = layer();
        let store = Arc::new(Mutex::new(ErrorStore::new()));
        store.lock().unwrap().set_redact_keys(vec!["tenant".into()]);
        let subscriber = tracing_subscriber::registry().with(capture);
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!("recovered attempt");
            tracing::error!(tenant = "synthetic-private", "fixture terminal failure");
        });
        handle.attach(&store).unwrap();
        handle.flush().unwrap();
        let guard = store.lock().unwrap();
        assert_eq!(guard.len(), 1);
        let report = guard.all(0, 1)[0];
        assert!(report.message.contains("fixture terminal failure"));
        assert!(
            !serde_json::to_string(report)
                .unwrap()
                .contains("synthetic-private")
        );
    }

    fn run_panic_hook_child() {
        let (_capture, mut handle) = layer();
        let store = Arc::new(Mutex::new(ErrorStore::with_capacity(256)));
        store
            .lock()
            .unwrap()
            .set_redact_keys(vec!["panic-secret".into()]);
        handle.attach(&store).unwrap();
        let total_panics = Arc::new(AtomicU64::new(0));
        handle.install_panic_hook(total_panics.clone());

        let guard = store.lock().unwrap();
        let caught = std::panic::catch_unwind(|| {
            panic!("accepted panic-secret=first while store is locked");
        });
        assert!(caught.is_err());
        assert_eq!(total_panics.load(Ordering::Relaxed), 1);
        drop(guard);
        handle.flush_with_timeout(Duration::from_secs(2)).unwrap();
        {
            let store = store.lock().unwrap();
            let fatal = store
                .all(0, usize::MAX)
                .into_iter()
                .find(|report| report.severity == ErrorSeverity::Fatal)
                .expect("accepted panic must reach the consumer");
            assert_eq!(fatal.category, ErrorCategory::Panic);
            assert!(!fatal.stack.is_empty());
            assert!(fatal.fingerprint.as_deref().is_some_and(|fingerprint| {
                fingerprint.starts_with(concat!("process_panic:", file!(), ":"))
            }));
            assert!(
                fatal
                    .metadata
                    .as_ref()
                    .and_then(|metadata| metadata["location"].as_str())
                    .is_some_and(|location| location.contains(file!()))
            );
            assert!(fatal.message.contains("<redacted>"));
            assert!(!serde_json::to_string(fatal).unwrap().contains("first"));
        }

        let (_second_capture, second_handle) = layer();
        assert_eq!(fill_queue(&second_handle), 64);
        let second_total_panics = Arc::new(AtomicU64::new(0));
        second_handle.install_panic_hook(second_total_panics.clone());
        let started = Instant::now();
        let caught = std::panic::catch_unwind(|| {
            panic!("saturated queue panic must return");
        });
        assert!(caught.is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(total_panics.load(Ordering::Relaxed), 2);
        assert_eq!(second_total_panics.load(Ordering::Relaxed), 1);
        assert_eq!(second_handle.dropped.load(Ordering::Relaxed), 1);
        handle.flush_with_timeout(Duration::from_secs(2)).unwrap();
        let store = store.lock().unwrap();
        assert_eq!(
            store
                .all(0, usize::MAX)
                .iter()
                .filter(|report| report.severity == ErrorSeverity::Fatal)
                .count(),
            2,
            "the earlier hook still receives the saturated hook's panic"
        );
    }

    #[test]
    fn panic_hook_never_waits_for_store_or_full_queue() {
        if std::env::var_os(PANIC_CHILD_ENV).is_some() {
            run_panic_hook_child();
            return;
        }

        let executable = std::env::current_exe().unwrap();
        let mut child = Command::new(executable)
            .args([
                "--exact",
                "error_capture::tests::panic_hook_never_waits_for_store_or_full_queue",
                "--nocapture",
            ])
            .env(PANIC_CHILD_ENV, "1")
            .env("RUST_BACKTRACE", "0")
            .env("RUST_LIB_BACKTRACE", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                let output = child.wait_with_output().unwrap();
                assert!(
                    status.success(),
                    "panic-hook child failed\nstdout:\n{}\nstderr:\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr),
                );
                break;
            }
            if Instant::now() >= deadline {
                let kill_error = child.kill().err();
                let output = child.wait_with_output().unwrap();
                panic!(
                    "panic-hook child exceeded bounded deadline (kill error: {kill_error:?})\nstdout:\n{}\nstderr:\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr),
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn request_report(message: &str) -> ErrorReport {
        ErrorReport::new(
            ErrorCategory::UpstreamError,
            ErrorSeverity::Error,
            message.into(),
            String::new(),
        )
        .with_fingerprint(format!("request_stack_fixture:{message}"))
    }

    fn record(store: &Arc<Mutex<ErrorStore>>, report: ErrorReport) -> (Uuid, Duration) {
        let id = report.id;
        let started = Instant::now();
        push_with_request_stack(&mut store.lock().unwrap(), report);
        (id, started.elapsed())
    }

    fn stack_of(store: &Arc<Mutex<ErrorStore>>, id: Uuid) -> Option<String> {
        store
            .lock()
            .unwrap()
            .get(id)
            .map(|report| report.stack.clone())
    }

    fn wait_for_stack(store: &Arc<Mutex<ErrorStore>>, id: Uuid, expected: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while stack_of(store, id).as_deref() != Some(expected) {
            assert!(
                Instant::now() < deadline,
                "stack was not resolved: {:?}",
                stack_of(store, id)
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A resolver whose queue has no consumer thread yet. The test drains the
    /// receiver itself, so queueing and overflow are deterministic.
    fn unstarted_resolver(
        symbolize: Symbolizer,
        capacity: usize,
    ) -> (Arc<RequestStackResolver>, Receiver<StackJob>) {
        let resolver = Arc::new(RequestStackResolver::new(
            Backtrace::force_capture,
            symbolize,
            capacity,
        ));
        let (sender, receiver) = mpsc::sync_channel(capacity);
        assert!(resolver.sender.set(Some(sender)).is_ok());
        (resolver, receiver)
    }

    #[test]
    fn slow_request_stack_symbolization_runs_off_the_caller_and_outside_the_store_lock() {
        let store = Arc::new(Mutex::new(ErrorStore::with_capacity(16)));
        let probe = Arc::downgrade(&store);
        let store_free_while_symbolizing = Arc::new(AtomicU64::new(0));
        let observed = store_free_while_symbolizing.clone();
        let (started, symbolizing) = mpsc::sync_channel::<()>(1);
        let (release, released) = mpsc::sync_channel::<()>(1);
        let released = Mutex::new(released);
        // A deliberately slow symbolizer: it blocks until the test releases it
        // (or 10 s pass), as dbghelp does while loading a large PDB.
        let symbolize: Symbolizer = Arc::new(move |backtrace: &Backtrace| {
            assert_eq!(backtrace.status(), BacktraceStatus::Captured);
            // The job is queued before the recording caller releases the
            // store, so that caller may still hold it briefly. A resolver that
            // held the lock itself would fail every attempt.
            let deadline = Instant::now() + Duration::from_secs(5);
            while let Some(store) = probe.upgrade() {
                if store.try_lock().is_ok() {
                    observed.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            let _ = started.send(());
            let _ = released
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10));
            "slow-resolved-stack-canary".to_owned()
        });
        let resolver = Arc::new(RequestStackResolver::new(
            Backtrace::force_capture,
            symbolize,
            STACK_QUEUE_CAPACITY,
        ));
        resolver.bind(&store);

        let (first, elapsed) = record(&store, request_report("first"));
        assert!(
            elapsed < Duration::from_secs(1),
            "recording took {elapsed:?}"
        );
        // Do not touch the store until the symbolizer has probed its mutex.
        symbolizing
            .recv_timeout(Duration::from_secs(10))
            .expect("the resolver thread symbolizes the queued stack");
        assert_eq!(stack_of(&store, first).unwrap(), STACK_PENDING);
        assert_eq!(
            store_free_while_symbolizing.load(Ordering::SeqCst),
            1,
            "the store mutex is free while the resolver symbolizes"
        );

        // While symbolization is stalled, readers and new reports proceed. A
        // capture now would wait on std's global backtrace lock, so it is
        // skipped and counted instead.
        let (second, elapsed) = record(&store, request_report("second"));
        assert!(
            elapsed < Duration::from_secs(1),
            "recording took {elapsed:?}"
        );
        assert_eq!(stack_of(&store, second).unwrap(), STACK_RESOLVER_BUSY);
        assert_eq!(store.lock().unwrap().pending_stack_count(), 1);
        assert_eq!(stack_of(&store, first).unwrap(), STACK_PENDING);
        assert_eq!(
            resolver.stats(),
            RequestStackStats {
                resolver_busy: 1,
                ..Default::default()
            }
        );

        release.send(()).unwrap();
        wait_for_stack(&store, first, "slow-resolved-stack-canary");
        let guard = store.lock().unwrap();
        assert_eq!(guard.pending_stack_count(), 0);
        assert_eq!(guard.get(second).unwrap().stack, STACK_RESOLVER_BUSY);
        assert_eq!(guard.group_count(), 2);
        drop(guard);
        assert_eq!(resolver.stats().resolved, 1);

        // After the stall, captures queue again and resolve.
        let (third, _) = record(&store, request_report("third"));
        assert_eq!(stack_of(&store, third).unwrap(), STACK_PENDING);
        release.send(()).unwrap();
        wait_for_stack(&store, third, "slow-resolved-stack-canary");
        assert_eq!(resolver.stats().resolved, 2);
    }

    #[test]
    fn resolved_request_stack_is_the_formatted_backtrace_bounded_in_the_store() {
        let store = Arc::new(Mutex::new(ErrorStore::with_capacity(4)));
        let resolver = Arc::new(RequestStackResolver::new(
            Backtrace::force_capture,
            Arc::new(|backtrace| bounded_display(backtrace, MAX_REQUEST_STACK_FORMAT_BYTES)),
            STACK_QUEUE_CAPACITY,
        ));
        resolver.bind(&store);
        let (id, _) = record(&store, request_report("formatted"));
        let deadline = Instant::now() + Duration::from_secs(30);
        while store.lock().unwrap().pending_stack_count() > 0 {
            assert!(Instant::now() < deadline, "stack was not resolved");
            std::thread::sleep(Duration::from_millis(5));
        }
        let stack = stack_of(&store, id).unwrap();
        assert_ne!(stack, STACK_PENDING);
        assert_ne!(stack, STACK_SYMBOLIZATION_FAILED);
        assert!(!stack.trim().is_empty());
        assert!(stack.len() <= 16_384 + " [truncated]".len());
        assert_eq!(resolver.stats().resolved, 1);
    }

    #[test]
    fn full_request_stack_queue_keeps_bounded_placeholders_and_counts_drops() {
        let calls = Arc::new(AtomicU64::new(0));
        let counted = calls.clone();
        let (resolver, receiver) = unstarted_resolver(
            Arc::new(move |_: &Backtrace| {
                counted.fetch_add(1, Ordering::SeqCst);
                "queued-stack-canary".to_owned()
            }),
            2,
        );
        let store = Arc::new(Mutex::new(ErrorStore::with_capacity(16)));
        resolver.bind(&store);
        let ids = (0..5)
            .map(|index| record(&store, request_report(&format!("burst {index}"))).0)
            .collect::<Vec<_>>();
        assert_eq!(
            resolver.stats(),
            RequestStackStats {
                queue_full: 3,
                ..Default::default()
            }
        );
        assert_eq!(store.lock().unwrap().pending_stack_count(), 2);
        for (index, id) in ids.iter().enumerate() {
            let expected = if index < 2 {
                STACK_PENDING
            } else {
                STACK_QUEUE_FULL
            };
            assert_eq!(stack_of(&store, *id).unwrap(), expected);
        }

        let worker = resolver.worker();
        while let Ok(job) = receiver.try_recv() {
            worker.resolve(job);
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "dropped captures never symbolize"
        );
        assert_eq!(store.lock().unwrap().pending_stack_count(), 0);
        for (index, id) in ids.iter().enumerate() {
            let expected = if index < 2 {
                "queued-stack-canary"
            } else {
                STACK_QUEUE_FULL
            };
            assert_eq!(stack_of(&store, *id).unwrap(), expected);
        }
        assert_eq!(resolver.stats().resolved, 2);
        assert_eq!(resolver.stats().queue_full, 3);
    }

    #[test]
    fn evicted_or_dropped_store_discards_a_late_request_stack() {
        let (resolver, receiver) =
            unstarted_resolver(Arc::new(|_: &Backtrace| "late-stack-canary".to_owned()), 4);
        let store = Arc::new(Mutex::new(ErrorStore::with_capacity(1)));
        resolver.bind(&store);
        let (evicted, _) = record(&store, request_report("evicted"));
        store.lock().unwrap().push(request_report("newer"));
        assert!(store.lock().unwrap().get(evicted).is_none());
        assert_eq!(store.lock().unwrap().pending_stack_count(), 0);

        let dropped = Arc::new(Mutex::new(ErrorStore::with_capacity(4)));
        resolver.bind(&dropped);
        record(&dropped, request_report("store dropped"));
        drop(dropped);

        let worker = resolver.worker();
        let mut jobs = 0;
        while let Ok(job) = receiver.try_recv() {
            worker.resolve(job);
            jobs += 1;
        }
        assert_eq!(jobs, 2);
        assert_eq!(resolver.stats().resolved, 0);
        let guard = store.lock().unwrap();
        assert_eq!(guard.len(), 1);
        assert_eq!(guard.all(0, 1)[0].message, "newer");
        assert!(!guard.all(0, 1)[0].stack.contains("late-stack-canary"));
    }

    #[test]
    fn disabled_request_stack_capture_is_unchanged_and_starts_no_resolver() {
        let resolver = Arc::new(RequestStackResolver::new(
            Backtrace::disabled,
            Arc::new(|_: &Backtrace| -> String {
                panic!("a disabled capture is never symbolized")
            }),
            STACK_QUEUE_CAPACITY,
        ));
        let store = Arc::new(Mutex::new(ErrorStore::with_capacity(4)));
        resolver.bind(&store);
        let (id, _) = record(&store, request_report("disabled"));
        assert_eq!(stack_of(&store, id).unwrap(), "disabled backtrace");
        assert_eq!(
            stack_of(&store, id).unwrap(),
            Backtrace::disabled().to_string()
        );
        assert_eq!(store.lock().unwrap().pending_stack_count(), 0);
        assert!(resolver.sender.get().is_none(), "no resolver thread");
        assert_eq!(resolver.stats(), RequestStackStats::default());
    }

    #[test]
    fn process_request_stack_follows_std_capture_policy() {
        // The process resolver uses std's environment policy, which the test
        // runner may enable. Either way the recorded text matches std's.
        let store = Arc::new(Mutex::new(ErrorStore::with_capacity(4)));
        bind_request_stacks(&store);
        let (id, elapsed) = record(&store, request_report("process policy"));
        assert!(
            elapsed < Duration::from_secs(1),
            "recording took {elapsed:?}"
        );
        let expected = Backtrace::capture();
        let stack = stack_of(&store, id).unwrap();
        if expected.status() == BacktraceStatus::Captured {
            // Pending, resolved, or one of the fixed unavailable texts.
            assert!(
                !stack.trim().is_empty() && stack != Backtrace::disabled().to_string(),
                "unexpected stack text {stack:?}"
            );
        } else {
            assert_eq!(stack, expected.to_string());
            assert_eq!(store.lock().unwrap().pending_stack_count(), 0);
        }

        // An unbound store never symbolizes; disabled capture keeps std's
        // text there too.
        let mut unbound = ErrorStore::with_capacity(4);
        let report = request_report("unbound");
        let id = report.id;
        push_with_request_stack(&mut unbound, report);
        let stack = &unbound.get(id).unwrap().stack;
        if expected.status() == BacktraceStatus::Captured {
            assert!([STACK_NO_RESOLVER, STACK_RESOLVER_BUSY].contains(&stack.as_str()));
        } else {
            assert_eq!(stack, &expected.to_string());
        }
    }

    /// Item 11 through the live capture paths: a repeated `tracing::error!`
    /// and a repeated request-path report count on one entry. A request-path
    /// report whose stack is still being symbolized (std capture enabled by
    /// `RUST_BACKTRACE`/`RUST_LIB_BACKTRACE`, which the shipped service
    /// files do not set) is not folded: its stack is not known yet.
    #[test]
    fn live_capture_paths_count_exact_repeats_on_one_entry() {
        let (capture, mut handle) = layer();
        let events = Arc::new(Mutex::new(ErrorStore::new()));
        let subscriber = tracing_subscriber::registry().with(capture);
        tracing::subscriber::with_default(subscriber, || {
            for _ in 0..5 {
                tracing::error!(provider = "fixture", "fixture repeated failure");
            }
            tracing::error!(provider = "other", "fixture repeated failure");
        });
        handle.attach(&events).unwrap();
        handle.flush().unwrap();
        {
            let guard = events.lock().unwrap();
            let counts = guard
                .all(0, 10)
                .iter()
                .map(|report| report.occurrence_count())
                .collect::<Vec<_>>();
            // Newest first: the different field is a separate entry.
            assert_eq!(counts, [1, 5]);
        }

        let disabled = Arc::new(RequestStackResolver::new(
            Backtrace::disabled,
            Arc::new(|_: &Backtrace| -> String {
                panic!("a disabled capture is never symbolized")
            }),
            STACK_QUEUE_CAPACITY,
        ));
        let requests = Arc::new(Mutex::new(ErrorStore::with_capacity(8)));
        disabled.bind(&requests);
        let first = record(&requests, request_report("repeated")).0;
        for _ in 0..3 {
            record(&requests, request_report("repeated"));
        }
        {
            let guard = requests.lock().unwrap();
            assert_eq!(guard.len(), 1);
            assert_eq!(guard.get(first).unwrap().occurrence_count(), 4);
        }

        let (pending, _receiver) = unstarted_resolver(Arc::new(|_: &Backtrace| String::new()), 8);
        let symbolizing = Arc::new(Mutex::new(ErrorStore::with_capacity(8)));
        pending.bind(&symbolizing);
        for _ in 0..3 {
            record(&symbolizing, request_report("repeated"));
        }
        let guard = symbolizing.lock().unwrap();
        assert_eq!(guard.len(), 3);
        assert_eq!(guard.pending_stack_count(), 3);
    }

    #[test]
    fn tracing_error_fingerprints_omit_line_numbers_and_merge_identical_messages() {
        let (capture, mut handle) = layer();
        let store = Arc::new(Mutex::new(ErrorStore::new()));
        let subscriber = tracing_subscriber::registry().with(capture);
        tracing::subscriber::with_default(subscriber, || {
            // Two distinct call sites on different lines with the same message
            // (mirrors provider_auth.rs's two re-auth error call sites).
            tracing::error!(
                credential_ref = "chatgpt_free",
                status = "401",
                "OpenAI OAuth refresh requires re-authentication"
            );
            tracing::error!(
                credential_ref = "chatgpt_free",
                error_code = "invalid_grant",
                "OpenAI OAuth refresh requires re-authentication"
            );
            // A genuinely different message in the same file stays a separate group.
            tracing::error!(
                credential_ref = "chatgpt_free",
                "OpenAI OAuth refresh failed: missing refresh_token"
            );
        });
        handle.attach(&store).unwrap();
        handle.flush().unwrap();
        let guard = store.lock().unwrap();
        let reports = guard.all(0, 10);
        assert_eq!(reports.len(), 3);
        let reauth_fps: Vec<&str> = reports
            .iter()
            .filter(|r| r.message == "OpenAI OAuth refresh requires re-authentication")
            .map(|r| r.fingerprint.as_deref().unwrap())
            .collect();
        assert_eq!(reauth_fps.len(), 2);
        assert_eq!(
            reauth_fps[0], reauth_fps[1],
            "identical messages on different lines must share one fingerprint"
        );
        assert!(
            reauth_fps[0].starts_with("tracing:mw_proxy::error_capture:"),
            "fingerprint keeps tracing:<target>:<file> prefix: {}",
            reauth_fps[0]
        );
        assert!(
            !reauth_fps[0].ends_with(|c: char| c.is_ascii_digit()),
            "fingerprint must not include volatile source line numbers: {}",
            reauth_fps[0]
        );
        let groups = guard.grouped_list(0, 10);
        assert_eq!(
            groups.len(),
            2,
            "two identical messages on different lines must collapse into one group, leaving 2 total groups"
        );
    }

    #[test]
    fn seeded_error_message_key_normalizes_dynamic_ids_and_whitespace() {
        let mut state: u64 = 0x5EED_0003_E220_F1A9u64;
        let mut next = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        let baseline = normalized_error_message_key(
            "worker 1 failed for id 550e8400-e29b-41d4-a716-446655440000 digest deadbeef01",
            &[],
        );
        let baseline_fp = tracing_error_fingerprint(
            "mw_proxy::error_capture",
            "error_capture.rs",
            "worker 1 failed for id 550e8400-e29b-41d4-a716-446655440000 digest deadbeef01",
            &[],
        );
        for case in 0..64 {
            let n = next() % 100_000;
            let a = next() as u32;
            let b = (next() >> 16) as u16;
            let c = (next() >> 32) as u16;
            let d = (next() >> 48) as u16;
            let e = next() & 0xFFFF_FFFF_FFFF;
            let hex = format!("{:010x}", next() & 0xFF_FFFF_FFFF | 0x10_0000_0000);
            let msg = format!(
                "  Worker   {n}   failed for id {a:08x}-{b:04x}-{c:04x}-{d:04x}-{e:012x} digest {hex}  "
            );
            assert_eq!(
                normalized_error_message_key(&msg, &[]),
                baseline,
                "seed=0x5EED_0003_E220_F1A9 case={case} msg={msg:?}"
            );
            assert_eq!(
                tracing_error_fingerprint("mw_proxy::error_capture", "error_capture.rs", &msg, &[]),
                baseline_fp,
                "seed=0x5EED_0003_E220_F1A9 case={case} msg={msg:?}"
            );
        }
    }

    #[test]
    fn tracing_error_fingerprints_redact_case_sensitive_and_long_secrets_before_hashing() {
        let (capture, mut handle) = layer();
        let store = Arc::new(Mutex::new(ErrorStore::with_capacity(32)));
        store
            .lock()
            .unwrap()
            .set_redact_keys(vec!["tenant_secret".into()]);

        let jwt_a = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzNDUifQ.UniqueJwtSigAlpha9876543210";
        let jwt_b = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyOTk5OTkifQ.UniqueJwtSigBeta1234567890";
        let google_a = concat!("AIza", "SyD4k9LmN2pQ7rS5tU8vW1xY3zA6bC0dE9f");
        let google_b = concat!("AIza", "SyZ9y8XwV7uT6sR5qP4oN3mL2kJ1iH0gF2e");
        let prefix_155 = "upstream request rejected while validating provider auth context with extended diagnostic details for repeated remote provider authentication failure key: ";
        assert_eq!(prefix_155.len(), 155);
        assert!(
            prefix_155.len() < 160 && prefix_155.len() + "sk-proj-".len() > 160,
            "prefix must force sk-proj token across byte 160, len={}",
            prefix_155.len()
        );
        let sk_a = concat!("sk-p", "roj-StraddleByte160SecretAlpha99887766");
        let sk_b = concat!("sk-p", "roj-StraddleByte160SecretBeta11223344");
        let tenant_a = "CustomTenantValueAlpha99";
        let tenant_b = "CustomTenantValueBeta88";

        let subscriber = tracing_subscriber::registry().with(capture);
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!("jwt auth failed for {jwt_a}");
            tracing::error!("jwt auth failed for {jwt_b}");
            tracing::error!("google api rejected key {google_a}");
            tracing::error!("google api rejected key {google_b}");
            tracing::error!("{prefix_155}{sk_a} trailing diagnostic note");
            tracing::error!("{prefix_155}{sk_b} trailing diagnostic note");
            tracing::error!("custom sync failed tenant_secret={tenant_a}");
            tracing::error!("custom sync failed tenant_secret={tenant_b}");
        });
        handle.attach(&store).unwrap();
        handle.flush().unwrap();

        let guard = store.lock().unwrap();
        let reports = guard.all(0, 20);
        assert_eq!(
            reports.len(),
            4,
            "each pair with identical redacted message and fingerprint folds into one entry"
        );
        assert!(
            reports.iter().all(|r| r.occurrence_count() == 2),
            "each folded entry must record both secret-bearing occurrences"
        );

        let forbidden_fragments = [
            "eyj",
            "uniquejwtsig",
            "aiza",
            "d4k9lmn2",
            "z9y8xwv7",
            "sk-proj",
            "straddlebyte160",
            "customtenantvalue",
            "jwt auth failed",
            "google api rejected",
            "trailing diagnostic note",
        ];
        for report in &reports {
            let fp = report
                .fingerprint
                .as_deref()
                .expect("tracing error has fingerprint");
            assert!(
                fp.starts_with("tracing:mw_proxy::error_capture:"),
                "unexpected fingerprint prefix: {fp}"
            );
            assert!(
                fp.ends_with("-sha"),
                "fingerprint must store hashed semantic suffix, got: {fp}"
            );
            let fp_lower = fp.to_ascii_lowercase();
            for forbidden in forbidden_fragments {
                assert!(
                    !fp_lower.contains(forbidden),
                    "fingerprint leaked secret or raw message fragment {forbidden:?}: {fp}"
                );
            }
            let msg_lower = report.message.to_ascii_lowercase();
            for secret_only in [
                "uniquejwtsig",
                "d4k9lmn2",
                "z9y8xwv7",
                "straddlebyte160",
                "customtenantvalue",
            ] {
                assert!(
                    !msg_lower.contains(secret_only),
                    "stored message leaked secret fragment {secret_only:?}: {}",
                    report.message
                );
            }
        }

        // Each pair differing only in its redacted secret collapses into one group.
        let groups = guard.grouped_list(0, 20);
        assert_eq!(
            groups.len(),
            4,
            "four secret-bearing error templates (2 events each) must collapse into 4 groups, got: {groups:?}"
        );
        assert!(
            groups.iter().all(|group| group.count == 2),
            "every secret pair must collapse to count=2, got: {groups:?}"
        );
    }

    #[test]
    fn r36_a2_fields_record_str_tracks_dropped_field_count_past_16() {
        use tracing::field::Visit;
        use tracing_subscriber::prelude::*;

        #[derive(Clone)]
        struct Probe(std::sync::Arc<std::sync::Mutex<Option<Fields>>>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Probe {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _ctx: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let mut f = Fields::default();
                struct Repeat<'a>(&'a mut Fields);
                impl Visit for Repeat<'_> {
                    fn record_debug(
                        &mut self,
                        field: &tracing::field::Field,
                        _value: &dyn std::fmt::Debug,
                    ) {
                        for k in 0..16 {
                            self.0.0.insert(format!("k{k}"), "v".into());
                        }
                        self.0.record_str(field, "overflow-1");
                        self.0.record_str(field, "overflow-2");
                    }
                }
                event.record(&mut Repeat(&mut f));
                *self.0.lock().unwrap() = Some(f);
            }
        }
        let probe = Probe(std::sync::Arc::new(std::sync::Mutex::new(None)));
        let subscriber = tracing_subscriber::registry().with(probe.clone());
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!("cap-test");
        });
        let seen = probe.0.lock().unwrap().take().unwrap();
        assert_eq!(seen.0.len(), 16);
        assert_eq!(
            seen.1, 2,
            "expected dropped_fields_count == 2 when 2 fields exceed the 16-field cap"
        );
    }
}
