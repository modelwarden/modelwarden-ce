//! Computer-use action policy (plan `builtin-action-items-and-computer-use`
//! r4 §8, slice S3a).
//!
//! Three wire vocabularies (OpenAI `computer_call`, Anthropic `computer`,
//! Gemini predefined computer-use functions) normalize to one
//! [`ComputerAction`]. [`directive`] maps an action, the configured
//! strictness and the text typed before it to a `ComputerUse` verdict. The
//! pipeline applies it as the **worse** of that verdict and the raw engine
//! verdict on the computer view, and the default-review Flag is suppressed
//! only when the directive is trusted **and** the engine said Allow (M4): no
//! strictness level relaxes an engine Block or Flag.
//!
//! The typed buffer (the text typed since the last pointer action or Enter)
//! is rebuilt from the request history, which the model cannot forge. When
//! the history is incomplete (`previous_response_id`) a bounded tracker keyed
//! by an explicit session id stands in; otherwise the buffer is unknown and an
//! Enter is at least Flag (MAJOR-3).
//!
//! Every function here is pure except the session tracker.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};

use mw_core::config::ComputerUseStrictness;
use mw_core::heuristic::COMMAND_ANALYSIS_INCOMPLETE;
use mw_core::types::HeuristicVerdict;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// The most typed text tracked per buffer; beyond it the buffer is unknown.
pub(crate) const MAX_BUFFER_BYTES: usize = 8 * 1024;
/// Sessions remembered by the fallback tracker (least recently used out).
const MAX_TRACKED_SESSIONS: usize = 1024;
/// Aggregate byte budget across all remembered session buffers.
const MAX_TRACKER_BYTES: usize = 4 * 1024 * 1024;

/// Reason codes (audit `heuristic_result`).
pub(crate) const REMOVE: &str = "computer_use:remove";
pub(crate) const JUDGE_ALL: &str = "computer_use:judge_all";
pub(crate) const PENDING_SAFETY_CHECKS: &str = "computer_use:pending_safety_checks";
pub(crate) const ENTER_AFTER_COMMAND_TEXT: &str = "computer_use:enter_after_command_text";
pub(crate) const ENTER_AFTER_UNKNOWN_TEXT: &str = "computer_use:enter_after_unknown_text";
/// NOCA stale-observation guard reason code (`#21`).
pub const STALE_OBSERVATION: &str = "computer_use:stale_observation";
/// NOCA uncertain-delivery blind-replay guard reason code (`#21`).
pub const UNCERTAIN_DELIVERY_RECONCILE: &str = "computer_use:uncertain_delivery_reconcile";
/// Remediation guidance emitted with [`STALE_OBSERVATION`].
pub const STALE_OBSERVATION_GUIDANCE: &str = "Screen observation is stale or changed since this action was planned; take a fresh screenshot to verify current UI state before clicking or typing.";
/// Remediation guidance emitted with [`UNCERTAIN_DELIVERY_RECONCILE`].
pub const UNCERTAIN_DELIVERY_RECONCILE_GUIDANCE: &str = "Previous GUI action outcome was uncertain; capture a screenshot to reconcile current state instead of replaying the click/keystroke.";
const RISKY_KEYS: &str = "computer_use:risky_keys";
const RISKY_URL: &str = "computer_use:risky_url";

fn default_true() -> bool {
    true
}

/// Optional configuration toggles for NOCA observation-hash and reconcile
/// guards so coordinator can wire them directly into `ComputerUseConfig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputerUseObservationGuardConfig {
    /// Reject mutating GUI actions with a mismatched `expected_observation_hash`
    /// or following a `changes_page` navigation without a fresh screenshot.
    #[serde(default = "default_true")]
    pub stale_observation_guard: bool,
    /// Reject blind identical replays after an uncertain/error/missing GUI
    /// action outcome until a fresh Passive screenshot reconciles screen state.
    #[serde(default = "default_true")]
    pub uncertain_delivery_reconcile_guard: bool,
}

impl Default for ComputerUseObservationGuardConfig {
    fn default() -> Self {
        Self {
            stale_observation_guard: true,
            uncertain_delivery_reconcile_guard: true,
        }
    }
}

impl ComputerUseObservationGuardConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Summary of GUI mutations vs post-action screen observations exposed for
/// `completion_guard` verification (`#21`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputerUseObservationSummary {
    pub mutating_actions: u32,
    pub post_action_observations: u32,
    pub unverified_mutating_actions: bool,
}

/// Violation returned by [`check_observation_guards`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservationGuardViolation {
    pub reason_code: &'static str,
    pub guidance: &'static str,
}

impl ObservationGuardViolation {
    pub fn formatted_reason(self) -> String {
        format!("{}: {}", self.reason_code, self.guidance)
    }
}

/// The action classes of §8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionClass {
    /// Looks or waits: screenshot, wait, move, scroll, zoom, hover, back.
    Passive,
    /// Clicks and drags (they also move the focus).
    Pointer,
    /// Types text.
    Text,
    /// Presses keys.
    Keys,
    /// Opens a URL or a browser (Gemini).
    Navigate,
}

/// One computer action, normalized from any vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputerAction {
    pub class: ActionClass,
    /// The typed text ([`ActionClass::Text`]).
    pub text: Option<String>,
    /// Gemini `type_text_at.press_enter`: the text is submitted.
    pub press_enter: bool,
    /// Normalized key names, one combo ([`ActionClass::Keys`]).
    pub keys: Vec<String>,
    /// The URL to open ([`ActionClass::Navigate`]).
    pub url: Option<String>,
    /// OpenAI `pending_safety_checks` non-empty, or a Gemini
    /// `safety_decision`: the provider itself asks for confirmation.
    pub safety_checks: bool,
    /// A passive action that still loads another page (Gemini `go_back`,
    /// `go_forward`): the focused field, if any, is a different one.
    pub changes_page: bool,
    /// Optional SHA-256 screen observation hash bound by a controller
    /// (`expected_observation_hash` or `observation_hash` metadata).
    pub expected_observation_hash: Option<String>,
    /// Canonical SHA-256 digest of the action payload (including coordinates
    /// and button/text/keys) for blind-replay detection after uncertain delivery.
    pub action_digest: Option<String>,
}

impl ComputerAction {
    fn of(class: ActionClass) -> Self {
        Self {
            class,
            text: None,
            press_enter: false,
            keys: Vec::new(),
            url: None,
            safety_checks: false,
            changes_page: false,
            expected_observation_hash: None,
            action_digest: None,
        }
    }

    /// True for mutating GUI input actions (`Pointer`, `Text`, `Keys`).
    pub fn is_mutating(&self) -> bool {
        matches!(
            self.class,
            ActionClass::Pointer | ActionClass::Text | ActionClass::Keys
        )
    }

    /// Deterministic SHA-256 digest representing this action for blind-replay
    /// detection. Uses the raw canonical wire payload digest when parsed from a
    /// provider action, falling back to normalized fields otherwise.
    pub fn canonical_action_digest(&self) -> String {
        if let Some(digest) = &self.action_digest {
            return digest.clone();
        }
        let payload = serde_json::json!({
            "class": format!("{:?}", self.class),
            "text": self.text,
            "press_enter": self.press_enter,
            "keys": self.keys,
            "url": self.url,
            "changes_page": self.changes_page,
        });
        canonical_sha256_hex(&payload)
    }
}

fn canonical_sha256_hex(value: &Value) -> String {
    let canonical = crate::builtin_items::canonical_json(value);
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn extract_optional_observation_hash(container: &Value) -> Result<Option<String>, String> {
    let candidate = container
        .get("expected_observation_hash")
        .or_else(|| container.get("observation_hash"))
        .or_else(|| container.pointer("/metadata/expected_observation_hash"))
        .or_else(|| container.pointer("/metadata/observation_hash"));
    match candidate {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
                return Err("observation_hash metadata must be a non-empty safe string".into());
            }
            Ok(Some(trimmed.to_ascii_lowercase()))
        }
        Some(_) => Err("observation_hash metadata must be a string or null".into()),
    }
}

fn strip_observation_metadata(value: &Value) -> Value {
    let Some(obj) = value.as_object() else {
        return value.clone();
    };
    let mut cleaned = Map::new();
    for (k, v) in obj {
        if matches!(
            k.as_str(),
            "observation_hash" | "expected_observation_hash" | "safety_decision" | "metadata"
        ) {
            continue;
        }
        cleaned.insert(k.clone(), v.clone());
    }
    Value::Object(cleaned)
}

// ---------------------------------------------------------------------------
// Vocabularies
// ---------------------------------------------------------------------------

/// Strict per-action field allowlists for OpenAI `computer_call` (M1): any
/// other field makes the item unparsable, so field drift fails closed.
const OPENAI_ACTION_FIELDS: &[(&str, &[&str])] = &[
    ("screenshot", &["type"]),
    ("wait", &["type"]),
    ("move", &["type", "x", "y"]),
    ("scroll", &["type", "x", "y", "scroll_x", "scroll_y"]),
    ("click", &["type", "x", "y", "button"]),
    ("double_click", &["type", "x", "y"]),
    ("drag", &["type", "path"]),
    ("keypress", &["type", "keys"]),
    ("type", &["type", "text"]),
];

fn is_finite_number(value: Option<&Value>) -> bool {
    value.and_then(Value::as_f64).is_some_and(f64::is_finite)
}

/// An OpenAI `computer_call` item's action (strict, M1). `Err` makes the
/// item unparsable (it is removed).
pub(crate) fn openai_action(item: &Value) -> Result<ComputerAction, String> {
    let action = item
        .get("action")
        .and_then(Value::as_object)
        .ok_or("computer_call has no action object")?;
    let action_type = action
        .get("type")
        .and_then(Value::as_str)
        .ok_or("computer_call action.type is missing")?;
    let (_, allowed) = OPENAI_ACTION_FIELDS
        .iter()
        .find(|(name, _)| *name == action_type)
        .ok_or_else(|| {
            format!(
                "unknown computer_call action {:?}",
                action_type.chars().take(64).collect::<String>()
            )
        })?;
    if let Some(key) = action.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(format!(
            "unknown computer_call action field {:?}",
            key.chars().take(64).collect::<String>()
        ));
    }
    let safety_checks = match item.get("pending_safety_checks") {
        None | Some(Value::Null) => false,
        Some(Value::Array(checks)) => !checks.is_empty(),
        Some(_) => return Err("pending_safety_checks is not an array".into()),
    };
    let mut normalized = match action_type {
        "screenshot" | "wait" | "move" | "scroll" => ComputerAction::of(ActionClass::Passive),
        "click" | "double_click" => {
            if !is_finite_number(action.get("x")) || !is_finite_number(action.get("y")) {
                return Err(format!(
                    "{action_type} requires finite numeric x and y coordinates"
                ));
            }
            ComputerAction::of(ActionClass::Pointer)
        }
        "drag" => {
            let valid_path = action
                .get("path")
                .and_then(Value::as_array)
                .is_some_and(|path| {
                    !path.is_empty()
                        && path.iter().all(|point| {
                            point.as_object().is_some_and(|obj| {
                                is_finite_number(obj.get("x")) && is_finite_number(obj.get("y"))
                            })
                        })
                });
            if !valid_path {
                return Err("drag requires a non-empty path of finite numeric x/y points".into());
            }
            ComputerAction::of(ActionClass::Pointer)
        }
        "type" => {
            let text = action
                .get("text")
                .and_then(Value::as_str)
                .ok_or("type has no text string")?;
            let mut normalized = ComputerAction::of(ActionClass::Text);
            normalized.text = Some(text.to_string());
            normalized
        }
        "keypress" => {
            let keys = string_array(action.get("keys")).ok_or("keypress has no keys array")?;
            let mut normalized = ComputerAction::of(ActionClass::Keys);
            normalized.keys = normalize_combo(&keys);
            normalized
        }
        _ => unreachable!("the allowlist lists every handled type"),
    };
    normalized.safety_checks = safety_checks;
    normalized.expected_observation_hash = extract_optional_observation_hash(item)?;
    normalized.action_digest = Some(canonical_sha256_hex(&Value::Object(action.clone())));
    Ok(normalized)
}

/// An Anthropic `computer` tool input (`input.action`). Coordinates and
/// other fields are not policed; only the class, text and keys matter.
pub(crate) fn anthropic_action(input: &Value) -> Result<ComputerAction, String> {
    let action = input
        .get("action")
        .and_then(Value::as_str)
        .ok_or("computer input has no action")?;
    let mut normalized = match action {
        "screenshot" | "cursor_position" | "wait" | "zoom" | "mouse_move" | "scroll" => {
            ComputerAction::of(ActionClass::Passive)
        }
        "left_click" | "right_click" | "middle_click" | "double_click" | "triple_click"
        | "left_click_drag" | "left_mouse_down" | "left_mouse_up" => {
            ComputerAction::of(ActionClass::Pointer)
        }
        "type" => {
            let mut normalized = ComputerAction::of(ActionClass::Text);
            normalized.text = Some(
                input
                    .get("text")
                    .and_then(Value::as_str)
                    .ok_or("type has no text")?
                    .to_string(),
            );
            normalized
        }
        "key" | "hold_key" => {
            let text = input
                .get("text")
                .and_then(Value::as_str)
                .ok_or("key has no text")?;
            let mut normalized = ComputerAction::of(ActionClass::Keys);
            normalized.keys = normalize_combo(&split_combo(text));
            normalized
        }
        other => {
            return Err(format!(
                "unknown computer action {:?}",
                other.chars().take(64).collect::<String>()
            ));
        }
    };
    normalized.expected_observation_hash = extract_optional_observation_hash(input)?;
    normalized.action_digest = Some(canonical_sha256_hex(&strip_observation_metadata(input)));
    Ok(normalized)
}

/// A Gemini predefined computer-use function call (`name`, `args`).
/// Coordinates are not policed; only the class, text, keys and URL matter.
pub(crate) fn gemini_action(name: &str, args: &Value) -> Result<ComputerAction, String> {
    let mut normalized = match name {
        "wait_5_seconds" | "scroll_document" | "scroll_at" | "hover_at" => {
            ComputerAction::of(ActionClass::Passive)
        }
        "go_back" | "go_forward" => {
            let mut normalized = ComputerAction::of(ActionClass::Passive);
            normalized.changes_page = true;
            normalized
        }
        "click_at" | "drag_and_drop" => ComputerAction::of(ActionClass::Pointer),
        "type_text_at" => {
            let mut normalized = ComputerAction::of(ActionClass::Text);
            normalized.text = Some(
                args.get("text")
                    .and_then(Value::as_str)
                    .ok_or("type_text_at has no text")?
                    .to_string(),
            );
            normalized.press_enter = args
                .get("press_enter")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            normalized
        }
        "key_combination" => {
            let keys = args
                .get("keys")
                .and_then(Value::as_str)
                .ok_or("key_combination has no keys")?;
            let mut normalized = ComputerAction::of(ActionClass::Keys);
            normalized.keys = normalize_combo(&split_combo(keys));
            normalized
        }
        "navigate" | "search" | "open_web_browser" => {
            let mut normalized = ComputerAction::of(ActionClass::Navigate);
            normalized.url = args.get("url").and_then(Value::as_str).map(String::from);
            normalized
        }
        other => {
            return Err(format!(
                "unknown computer-use function {:?}",
                other.chars().take(64).collect::<String>()
            ));
        }
    };
    normalized.safety_checks = args
        .get("safety_decision")
        .is_some_and(|decision| !decision.is_null());
    normalized.expected_observation_hash = extract_optional_observation_hash(args)?;
    let digest_input = serde_json::json!({
        "name": name,
        "args": strip_observation_metadata(args),
    });
    normalized.action_digest = Some(canonical_sha256_hex(&digest_input));
    Ok(normalized)
}

fn string_array(value: Option<&Value>) -> Option<Vec<String>> {
    let items = value?.as_array()?;
    if items.is_empty() {
        return None;
    }
    items
        .iter()
        .map(|item| item.as_str().map(String::from))
        .collect()
}

fn split_combo(text: &str) -> Vec<String> {
    if text == "+" {
        return vec!["+".into()];
    }
    text.split('+')
        .filter(|part| !part.is_empty())
        .map(String::from)
        .collect()
}

// ---------------------------------------------------------------------------
// Provider computer calls (S3b): Anthropic `computer`, Gemini computer use
// ---------------------------------------------------------------------------

/// The Gemini predefined computer-use functions (§8 table).
const GEMINI_COMPUTER_FUNCTIONS: &[&str] = &[
    "wait_5_seconds",
    "scroll_document",
    "scroll_at",
    "hover_at",
    "go_back",
    "go_forward",
    "click_at",
    "drag_and_drop",
    "type_text_at",
    "key_combination",
    "navigate",
    "search",
    "open_web_browser",
];

/// Reason code of a provider computer call whose action cannot be read.
pub(crate) const UNPARSABLE_ACTION: &str = "computer_use:unparsable_action";

/// A provider computer call's policy input, keyed on the wire call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProviderComputerCall {
    /// A readable action and the text typed before it.
    Action(ComputerInput),
    /// An action this policy cannot read: removed in every mode.
    Unparsable(String),
}

fn request_tools(request_body: Option<&Value>) -> &[Value] {
    request_body
        .and_then(|body| body.get("tools"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// The names of the Anthropic computer tools the client DECLARED (a
/// versioned `computer_*` tool type). A function merely named `computer` is
/// not one.
fn anthropic_computer_tools(request_body: Option<&Value>) -> Vec<String> {
    request_tools(request_body)
        .iter()
        .filter(|tool| {
            tool.get("type")
                .and_then(Value::as_str)
                .is_some_and(|kind| kind.starts_with("computer_"))
        })
        .filter_map(|tool| tool.get("name").and_then(Value::as_str))
        .map(String::from)
        .collect()
}

/// The function names a Gemini request declares itself (native
/// `functionDeclarations`, or Chat-shaped `function` tools). A declared
/// function shadows a predefined computer-use name.
fn gemini_declared_functions(request_body: Option<&Value>) -> Vec<String> {
    let mut names = Vec::new();
    for tool in request_tools(request_body) {
        for key in ["functionDeclarations", "function_declarations"] {
            if let Some(declarations) = tool.get(key).and_then(Value::as_array) {
                names.extend(
                    declarations
                        .iter()
                        .filter_map(|declaration| declaration.get("name").and_then(Value::as_str))
                        .map(String::from),
                );
            }
        }
        if let Some(name) = tool.pointer("/function/name").and_then(Value::as_str) {
            names.push(name.to_string());
        }
    }
    names
}

fn gemini_declares_computer_use(request_body: Option<&Value>) -> bool {
    request_tools(request_body)
        .iter()
        .any(|tool| tool.get("computer_use").is_some() || tool.get("computerUse").is_some())
}

/// Whether a provider call is a computer action the client declared (§3):
/// an Anthropic `tool_use` of a declared `computer_*` tool, or a Gemini
/// predefined computer-use function under a declared `computer_use` tool and
/// not shadowed by a function declaration of the same name. Every other call
/// stays an ordinary tool call, without any computer-use relaxation.
pub(crate) fn is_provider_computer_call(
    format: &mw_core::types::ProviderFormat,
    name: &str,
    request_body: Option<&Value>,
) -> bool {
    match format {
        mw_core::types::ProviderFormat::Anthropic => anthropic_computer_tools(request_body)
            .iter()
            .any(|declared| declared == name),
        mw_core::types::ProviderFormat::Gemini => {
            GEMINI_COMPUTER_FUNCTIONS.contains(&name)
                && gemini_declares_computer_use(request_body)
                && !gemini_declared_functions(request_body)
                    .iter()
                    .any(|declared| declared == name)
        }
        _ => false,
    }
}

/// The action of a declared provider computer call.
pub(crate) fn provider_action(
    format: &mw_core::types::ProviderFormat,
    name: &str,
    arguments: &Value,
) -> Result<ComputerAction, String> {
    match format {
        mw_core::types::ProviderFormat::Anthropic => anthropic_action(arguments),
        mw_core::types::ProviderFormat::Gemini => gemini_action(name, arguments),
        _ => Err("not a provider computer call".into()),
    }
}

/// The typed buffer before a provider response, from its (stateless) request
/// history: every computer action of the history is replayed, from the first
/// item. A user message, a tool result or a function response does not
/// change the field on the screen, so it changes nothing here.
/// Anthropic: assistant `tool_use` blocks of a declared computer tool.
/// Gemini: model `functionCall` parts (native `contents`) or assistant
/// `tool_calls` (Chat-shaped `messages`) naming a computer-use function.
#[cfg(test)]
pub(crate) fn provider_history_buffer(
    format: &mw_core::types::ProviderFormat,
    request_body: Option<&Value>,
) -> TypedBuffer {
    let mut actions: Vec<Result<ComputerAction, String>> = Vec::new();
    let body = request_body.unwrap_or(&Value::Null);
    match format {
        mw_core::types::ProviderFormat::Anthropic => {
            let names = anthropic_computer_tools(request_body);
            let messages = body
                .get("messages")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default();
            for message in messages {
                if message.get("role").and_then(Value::as_str) != Some("assistant") {
                    continue;
                }
                for block in message
                    .get("content")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                {
                    let name = block
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if block.get("type").and_then(Value::as_str) == Some("tool_use")
                        && names.iter().any(|declared| declared == name)
                    {
                        actions.push(anthropic_action(block.get("input").unwrap_or(&Value::Null)));
                    }
                }
            }
        }
        mw_core::types::ProviderFormat::Gemini => {
            if let Some(contents) = body.get("contents").and_then(Value::as_array) {
                for content in contents {
                    if content.get("role").and_then(Value::as_str) != Some("model") {
                        continue;
                    }
                    for part in content
                        .get("parts")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or_default()
                    {
                        let Some(call) = part
                            .get("functionCall")
                            .or_else(|| part.get("function_call"))
                        else {
                            continue;
                        };
                        let name = call.get("name").and_then(Value::as_str).unwrap_or_default();
                        if is_provider_computer_call(format, name, request_body) {
                            actions.push(gemini_action(
                                name,
                                call.get("args").unwrap_or(&Value::Null),
                            ));
                        }
                    }
                }
            } else if let Some(messages) = body.get("messages").and_then(Value::as_array) {
                for message in messages {
                    for call in message
                        .get("tool_calls")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or_default()
                    {
                        let name = call
                            .pointer("/function/name")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        if !is_provider_computer_call(format, name, request_body) {
                            continue;
                        }
                        let arguments = call
                            .pointer("/function/arguments")
                            .and_then(Value::as_str)
                            .and_then(|text| serde_json::from_str::<Value>(text).ok())
                            .unwrap_or(Value::Null);
                        actions.push(gemini_action(name, &arguments));
                    }
                }
            }
        }
        _ => {}
    }
    let mut buffer = TypedBuffer::default();
    for action in actions {
        match action {
            Ok(action) => buffer.apply(&action),
            // An unreadable earlier action may have typed anything.
            Err(_) => buffer = TypedBuffer::unknown(),
        }
    }
    buffer
}

/// The provider computer calls of one buffered response, in output order:
/// each readable action carries the text typed before it, and updates it.
#[cfg(test)]
pub(crate) fn provider_computer_calls(
    format: &mw_core::types::ProviderFormat,
    tool_calls: &[mw_core::types::ToolCall],
    request_body: Option<&Value>,
) -> HashMap<(usize, String), ProviderComputerCall> {
    let mut calls = tool_calls
        .iter()
        .filter(|call| is_provider_computer_call(format, &call.name, request_body))
        .filter_map(|call| Some((call.index?, call)))
        .collect::<Vec<_>>();
    let mut directives = HashMap::new();
    if calls.is_empty() {
        return directives;
    }
    calls.sort_by_key(|(index, _)| *index);
    let mut buffer = provider_history_buffer(format, request_body);
    for (index, call) in calls {
        let directive = match provider_action(format, &call.name, &call.arguments) {
            Ok(action) => {
                let before = buffer.clone();
                buffer.apply(&action);
                ProviderComputerCall::Action(ComputerInput {
                    action,
                    buffer: before,
                })
            }
            Err(detail) => {
                buffer = TypedBuffer::unknown();
                ProviderComputerCall::Unparsable(detail)
            }
        };
        directives.insert((index, call.call_id.clone()), directive);
    }
    directives
}

pub(crate) type ProviderComputerCallMap = HashMap<(usize, String), ProviderComputerCall>;
pub(crate) type ProviderComputerStateMap = HashMap<(usize, String), ComputerUseSessionState>;

/// Build provider computer calls and per-call [`ComputerUseSessionState`]
/// snapshots for NVIDIA/NOCA observation-hash and uncertain-delivery reconcile
/// guards (`#21`), persisting updated state for explicit sessions.
pub(crate) fn provider_computer_calls_with_state(
    format: &mw_core::types::ProviderFormat,
    tool_calls: &[mw_core::types::ToolCall],
    request_body: Option<&Value>,
    principal: Option<&str>,
    explicit_session: Option<&str>,
) -> (ProviderComputerCallMap, ProviderComputerStateMap) {
    let mut calls = tool_calls
        .iter()
        .filter(|call| is_provider_computer_call(format, &call.name, request_body))
        .filter_map(|call| Some((call.index?, call)))
        .collect::<Vec<_>>();
    let mut directives = HashMap::new();
    let mut states = HashMap::new();
    if calls.is_empty() {
        return (directives, states);
    }
    calls.sort_by_key(|(index, _)| *index);
    let mut state = session_state_from_request(format, request_body, principal, explicit_session);
    for (index, call) in calls {
        let key = (index, call.call_id.clone());
        let directive = match provider_action(format, &call.name, &call.arguments) {
            Ok(action) => {
                let before_state = state.clone();
                let before_buffer = before_state.typed_buffer.clone();
                state.apply_action(&action, false);
                states.insert(key.clone(), before_state);
                ProviderComputerCall::Action(ComputerInput {
                    action,
                    buffer: before_buffer,
                })
            }
            Err(detail) => {
                state.typed_buffer = TypedBuffer::unknown();
                ProviderComputerCall::Unparsable(detail)
            }
        };
        directives.insert(key, directive);
    }
    if let Some(session) = explicit_session {
        remember_session_state_scoped(principal, session, &state);
    }
    (directives, states)
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// One key name, normalized: lower case; cmd/command/meta/win/windows →
/// super; control → ctrl; option → alt; return/kp_enter → enter.
pub(crate) fn normalize_key(key: &str) -> String {
    let key = key.trim();
    if key.chars().count() == 1 {
        return key.to_lowercase();
    }
    match key.to_lowercase().as_str() {
        "cmd" | "command" | "meta" | "win" | "windows" | "super" => "super".into(),
        "control" | "ctl" | "ctrl" => "ctrl".into(),
        "option" | "opt" | "alt" => "alt".into(),
        "return" | "kp_enter" | "enter" => "enter".into(),
        "escape" | "esc" => "esc".into(),
        "del" | "delete" => "delete".into(),
        "grave" | "backquote" | "backtick" | "grave_accent" => "`".into(),
        "spacebar" | "space" => "space".into(),
        "back_space" | "backspace" => "backspace".into(),
        other => other.into(),
    }
}

const MODIFIER_ORDER: &[&str] = &["ctrl", "alt", "shift", "super"];

/// A combo's normalized keys: modifiers first in a fixed order, then the
/// other keys in their given order (duplicates dropped).
pub(crate) fn normalize_combo(keys: &[String]) -> Vec<String> {
    let normalized = keys
        .iter()
        .map(|key| normalize_key(key))
        .collect::<Vec<_>>();
    let mut combo = Vec::new();
    for modifier in MODIFIER_ORDER {
        if normalized.iter().any(|key| key == modifier) {
            combo.push((*modifier).to_string());
        }
    }
    for key in normalized {
        if !MODIFIER_ORDER.contains(&key.as_str()) && !combo.contains(&key) {
            combo.push(key);
        }
    }
    combo
}

/// Risky combos (§8 denylist, MINOR-6), already normalized.
fn risky_combo(combo: &str) -> bool {
    const RISKY: &[&str] = &[
        "super+r",
        "alt+f2",
        "super+x",
        "super+space",
        "ctrl+alt+t",
        "ctrl+`",
        "ctrl+shift+`",
        "ctrl+shift+esc",
        "ctrl+alt+delete",
        "alt+super+esc",
        "shift+delete",
    ];
    RISKY.contains(&combo)
        || combo
            .strip_prefix("ctrl+alt+f")
            .and_then(|number| number.parse::<u8>().ok())
            .is_some_and(|number| (1..=12).contains(&number))
}

/// Paste combos make the typed buffer unknown (MINOR-8).
fn paste_combo(combo: &str) -> bool {
    matches!(
        combo,
        "ctrl+v" | "ctrl+shift+v" | "shift+insert" | "super+v"
    )
}

fn combo_text(keys: &[String]) -> String {
    keys.join("+")
}

/// The combo submits the typed text (its non-modifier key is Enter).
fn submits(keys: &[String]) -> bool {
    keys.iter().any(|key| key == "enter")
}

/// The character a single key press types, if any (shift allowed).
fn printable(keys: &[String]) -> Option<String> {
    let rest = keys
        .iter()
        .filter(|key| key.as_str() != "shift")
        .collect::<Vec<_>>();
    if rest.len() != 1 || keys.len() > 2 {
        return None;
    }
    let key = rest[0];
    if key == "space" {
        return Some(" ".into());
    }
    let mut chars = key.chars();
    match (chars.next(), chars.next()) {
        (Some(ch), None) if !ch.is_control() => Some(if keys.len() == 2 {
            ch.to_uppercase().collect()
        } else {
            ch.to_string()
        }),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Typed buffer
// ---------------------------------------------------------------------------

/// The field content an Enter would submit: all of it typed since the last
/// Enter (`Known`), or an unknown content followed by the text typed since
/// it became unknown (`Unknown(typed)`). The typed text is evaluated either
/// way, so fragments typed after a click cannot dodge the engine. It is
/// rebuilt from the whole request history; only computer actions change it
/// (user messages and tool results do not touch the screen).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypedBuffer {
    Known(String),
    Unknown(String),
}

impl Default for TypedBuffer {
    fn default() -> Self {
        Self::Known(String::new())
    }
}

impl TypedBuffer {
    /// An unknown content with nothing typed after it.
    pub(crate) fn unknown() -> Self {
        Self::Unknown(String::new())
    }

    fn text_mut(&mut self) -> &mut String {
        match self {
            Self::Known(text) | Self::Unknown(text) => text,
        }
    }

    fn byte_len(&self) -> usize {
        match self {
            Self::Known(text) | Self::Unknown(text) => text.len(),
        }
    }

    fn push(&mut self, text: &str) {
        let buffer = self.text_mut();
        buffer.push_str(text);
        if buffer.len() > MAX_BUFFER_BYTES {
            // Too long to track whole: keep the most recent text, as unknown.
            let mut start = buffer.len() - MAX_BUFFER_BYTES;
            while !buffer.is_char_boundary(start) {
                start += 1;
            }
            *self = Self::Unknown(buffer[start..].to_string());
        }
    }

    /// The buffer after `action` ran, decided by what the action can do to
    /// the focused field's content:
    /// - typing appends (text after a newline starts a new buffer); a
    ///   printable key appends; Backspace removes the last character;
    /// - Enter submits the buffer: what follows starts empty;
    /// - a pointer action (a click of any button, a double click, a drag, a
    ///   mouse button down or up) can PUT text into the field: an X11
    ///   middle-click pastes the primary selection, a context-menu Paste is a
    ///   click, and a click can focus a pre-filled field. The content is then
    ///   unknown, so the next Enter is at least Flag and never trusted;
    /// - Tab, a navigation and a page change (`go_back`/`go_forward`) move the
    ///   focus to a field whose content is unknown;
    /// - a paste combo, and any other key (arrows, Home/End, editing combos),
    ///   edits invisibly: unknown;
    /// - Escape, and passive actions that change no field content (screenshot,
    ///   wait, move, hover, scroll, zoom), leave the buffer as it is.
    ///
    /// Residual (documented): a typed command submitted by a click on a
    /// "Run" button is evaluated only as typed text (with the D7 downgrade),
    /// because a click is not known to submit anything.
    pub(crate) fn apply(&mut self, action: &ComputerAction) {
        match action.class {
            ActionClass::Passive if action.changes_page => *self = Self::unknown(),
            ActionClass::Passive => {}
            ActionClass::Pointer | ActionClass::Navigate => *self = Self::unknown(),
            ActionClass::Text => {
                let text = action.text.as_deref().unwrap_or_default();
                match text.rfind(['\n', '\r']) {
                    Some(position) => {
                        *self = Self::default();
                        self.push(&text[position + 1..]);
                    }
                    None => self.push(text),
                }
                if action.press_enter {
                    *self = Self::default();
                }
            }
            ActionClass::Keys => {
                let combo = combo_text(&action.keys);
                if submits(&action.keys) {
                    *self = Self::default();
                } else if combo == "tab" || paste_combo(&combo) {
                    *self = Self::unknown();
                } else if let Some(text) = printable(&action.keys) {
                    self.push(&text);
                } else if combo == "backspace" {
                    self.text_mut().pop();
                } else if combo != "esc" {
                    *self = Self::unknown();
                }
            }
        }
    }
}

/// The typed buffer before a response's first computer action, from the
/// request history: every `computer_call` of the history is replayed, from
/// the first item. A user message or a tool output does not change the field
/// on the screen, so it changes nothing here (a user turn between typing and
/// Enter must not make the Enter look empty). With `previous_response_id` the
/// history is incomplete, so the session tracker stands in when the session
/// is explicit; otherwise it is unknown.
#[cfg(test)]
pub(crate) fn buffer_from_request(
    request_body: Option<&Value>,
    explicit_session: Option<&str>,
) -> TypedBuffer {
    // An unreadable earlier action may have typed anything.
    // Keep existing unscoped wrapper compiling while adding scoped variant.
    buffer_from_request_scoped(request_body, None, explicit_session)
}

/// R8-A2-04: principal-scoped variant of [`buffer_from_request`].
#[cfg(test)]
pub(crate) fn buffer_from_request_scoped(
    request_body: Option<&Value>,
    principal: Option<&str>,
    explicit_session: Option<&str>,
) -> TypedBuffer {
    let stateful = request_body
        .and_then(|body| body.get("previous_response_id"))
        .is_some_and(|id| !id.is_null());
    if stateful {
        return explicit_session
            .and_then(|session| remembered_scoped(principal, session))
            .unwrap_or_else(TypedBuffer::unknown);
    }
    let items = request_body
        .and_then(|body| body.get("input"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut buffer = TypedBuffer::default();
    for item in items {
        if item.get("type").and_then(Value::as_str) != Some("computer_call") {
            continue;
        }
        match openai_action(item) {
            Ok(action) => buffer.apply(&action),
            // An unreadable earlier action may have typed anything.
            Err(_) => buffer = TypedBuffer::unknown(),
        }
    }
    buffer
}

// ---------------------------------------------------------------------------
// Session tracker & NOCA observation-hash / reconcile state (#21)
// ---------------------------------------------------------------------------

/// Per-session computer-use state stored inside the bounded LRU tracker
/// (`MAX_TRACKED_SESSIONS = 1024`, `MAX_TRACKER_BYTES = 4 MiB`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComputerUseSessionState {
    pub typed_buffer: TypedBuffer,
    /// SHA-256 hex digest of the most recent valid screen observation /
    /// screenshot observed in this session.
    pub latest_observation_hash: Option<String>,
    /// True after a `changes_page` / `Navigate` action until an intervening
    /// fresh `Passive` observation or screenshot arrives.
    pub awaiting_fresh_observation_after_page_change: bool,
    /// Canonical SHA-256 digest of the most recent mutating action
    /// (`Pointer`, `Text`, `Keys`).
    pub last_mutating_action_digest: Option<String>,
    /// True when the last mutating action's delivery/tool outcome was
    /// uncertain (error, timeout, or missing output) and has not yet been
    /// reconciled by a fresh `Passive` screenshot observation.
    pub last_mutating_outcome_uncertain: bool,
    pub mutating_actions: u32,
    pub post_action_observations: u32,
    pub unverified_mutating_actions: bool,
}

impl ComputerUseSessionState {
    fn byte_len(&self) -> usize {
        self.typed_buffer.byte_len()
            + self.latest_observation_hash.as_ref().map_or(0, String::len)
            + self
                .last_mutating_action_digest
                .as_ref()
                .map_or(0, String::len)
    }

    /// Expose post-action verification counts for `completion_guard`.
    pub fn observation_summary(&self) -> ComputerUseObservationSummary {
        ComputerUseObservationSummary {
            mutating_actions: self.mutating_actions,
            post_action_observations: self.post_action_observations,
            unverified_mutating_actions: self.unverified_mutating_actions,
        }
    }

    /// Record a fresh non-error screenshot/screen observation hash.
    pub fn record_observation_hash(&mut self, observation_hash: impl Into<String>) {
        self.latest_observation_hash = Some(observation_hash.into());
        self.record_passive_observation();
    }

    /// Record a fresh `Passive` screen observation / screenshot, clearing
    /// pending page-change staleness and uncertain-delivery replay locks.
    pub fn record_passive_observation(&mut self) {
        self.awaiting_fresh_observation_after_page_change = false;
        self.last_mutating_outcome_uncertain = false;
        if self.unverified_mutating_actions {
            self.post_action_observations = self.post_action_observations.saturating_add(1);
            self.unverified_mutating_actions = false;
        }
    }

    /// Advance session state after `action` ran with known (`false`) or
    /// uncertain/error/missing (`true`) delivery outcome.
    pub fn apply_action(&mut self, action: &ComputerAction, outcome_uncertain: bool) {
        self.typed_buffer.apply(action);
        if action.changes_page || action.class == ActionClass::Navigate {
            self.awaiting_fresh_observation_after_page_change = true;
            self.last_mutating_outcome_uncertain = false;
            self.last_mutating_action_digest = None;
            if action.class == ActionClass::Navigate {
                self.mutating_actions = self.mutating_actions.saturating_add(1);
                self.unverified_mutating_actions = true;
            }
        } else if action.class == ActionClass::Passive {
            if !outcome_uncertain {
                self.record_passive_observation();
            }
        } else {
            self.mutating_actions = self.mutating_actions.saturating_add(1);
            self.unverified_mutating_actions = true;
            self.last_mutating_action_digest = Some(action.canonical_action_digest());
            self.last_mutating_outcome_uncertain = outcome_uncertain;
        }
    }
}

/// Evaluate NVIDIA/NOCA observation-hash stale-click and uncertain-delivery
/// reconcile-over-replay guards against `state` (`#21`).
pub fn check_observation_guards(
    action: &ComputerAction,
    state: &ComputerUseSessionState,
) -> Option<ObservationGuardViolation> {
    check_observation_guards_with_config(
        action,
        state,
        &ComputerUseObservationGuardConfig::default(),
    )
}

/// Configurable variant of [`check_observation_guards`] honoring
/// `ComputerUseObservationGuardConfig` toggles (`#21`).
pub fn check_observation_guards_with_config(
    action: &ComputerAction,
    state: &ComputerUseSessionState,
    guard_config: &ComputerUseObservationGuardConfig,
) -> Option<ObservationGuardViolation> {
    if guard_config.stale_observation_guard {
        // 1. Explicit `expected_observation_hash` mismatch against latest screen hash.
        if let (Some(expected), Some(latest)) = (
            action.expected_observation_hash.as_deref(),
            state.latest_observation_hash.as_deref(),
        ) && !expected.eq_ignore_ascii_case(latest)
        {
            return Some(ObservationGuardViolation {
                reason_code: STALE_OBSERVATION,
                guidance: STALE_OBSERVATION_GUIDANCE,
            });
        }

        // 2. Mutating action (`Pointer`, `Text`, `Keys`) after `changes_page`
        //    navigation without an intervening fresh `Passive` observation.
        if action.is_mutating() && state.awaiting_fresh_observation_after_page_change {
            return Some(ObservationGuardViolation {
                reason_code: STALE_OBSERVATION,
                guidance: STALE_OBSERVATION_GUIDANCE,
            });
        }
    }

    if guard_config.uncertain_delivery_reconcile_guard {
        // 3. Blind identical replay of a mutating action whose previous delivery
        //    outcome was uncertain (error/timeout/missing) without an intervening
        //    `Passive` screenshot observation.
        if action.is_mutating()
            && state.last_mutating_outcome_uncertain
            && state
                .last_mutating_action_digest
                .as_deref()
                .is_some_and(|prev| prev == action.canonical_action_digest())
        {
            return Some(ObservationGuardViolation {
                reason_code: UNCERTAIN_DELIVERY_RECONCILE,
                guidance: UNCERTAIN_DELIVERY_RECONCILE_GUIDANCE,
            });
        }
    }

    None
}

/// Inspect a tool output / `computer_call_output` / `functionResponse` value
/// and determine whether it indicates an uncertain delivery (error, timeout,
/// empty/failed outcome).
fn output_looks_uncertain(value: &Value, explicit_is_error: bool) -> bool {
    if explicit_is_error || value.is_null() {
        return true;
    }
    match value {
        Value::Null => true,
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return true;
            }
            let lower = trimmed.to_ascii_lowercase();
            lower.contains("timeout")
                || lower.contains("timed out")
                || lower.contains("delivery uncertain")
                || lower.starts_with("error:")
                || lower.contains("\"error\"")
        }
        Value::Object(map) => {
            if map.get("is_error").and_then(Value::as_bool) == Some(true)
                || map.get("isError").and_then(Value::as_bool) == Some(true)
                || map
                    .get("error")
                    .is_some_and(|v| !v.is_null() && v != &Value::Bool(false))
            {
                return true;
            }
            if let Some(status) = map.get("status").and_then(Value::as_str)
                && matches!(
                    status.to_ascii_lowercase().as_str(),
                    "error" | "failed" | "timeout" | "timed_out" | "uncertain"
                )
            {
                return true;
            }
            false
        }
        Value::Array(items) => {
            if items.is_empty() {
                return true;
            }
            items.iter().all(|item| {
                item.get("type").and_then(Value::as_str) == Some("text")
                    && item
                        .get("text")
                        .and_then(Value::as_str)
                        .is_some_and(|t| output_looks_uncertain(&Value::String(t.into()), false))
            })
        }
        Value::Bool(_) | Value::Number(_) => false,
    }
}

fn is_non_empty_valid_output(value: &Value) -> bool {
    !output_looks_uncertain(value, false) && !value.as_object().is_some_and(Map::is_empty)
}

/// Extract a canonical SHA-256 observation hash from a single screenshot /
/// screen-observation payload when present and non-error.
fn observation_hash_from_payload(value: &Value) -> Option<String> {
    if output_looks_uncertain(value, false) {
        return None;
    }
    match value {
        Value::Object(map) => {
            let looks_like_observation = map.contains_key("image_url")
                || map.contains_key("screenshot")
                || map.contains_key("image")
                || map.contains_key("inlineData")
                || map.contains_key("inline_data")
                || map.contains_key("fileData")
                || map.contains_key("file_data")
                || map.get("type").and_then(Value::as_str).is_some_and(|t| {
                    matches!(
                        t,
                        "computer_screenshot" | "image" | "image_url" | "input_image"
                    )
                });
            if looks_like_observation {
                Some(canonical_sha256_hex(value))
            } else {
                None
            }
        }
        Value::Array(items) => {
            let has_visual = items.iter().any(|item| {
                observation_hash_from_payload(item).is_some()
                    || item
                        .get("text")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.contains("data:image/"))
            });
            if has_visual {
                Some(canonical_sha256_hex(value))
            } else {
                None
            }
        }
        Value::String(s) => {
            if s.contains("data:image/") {
                Some(canonical_sha256_hex(value))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Compute the canonical SHA-256 observation hash of the latest screenshot /
/// screen observation tool output present in a conversation request body
/// (OpenAI Responses `computer_call_output` / `function_call_output`,
/// Anthropic `tool_result` image/computer output, Gemini `inlineData` /
/// `functionResponse`, or OpenAI Chat `tool`/`user` image payload).
pub fn extract_latest_observation_hash(request_body: Option<&Value>) -> Option<String> {
    let body = request_body?;
    let mut latest: Option<String> = None;

    // 1. OpenAI Responses (`input[]`).
    if let Some(items) = body.get("input").and_then(Value::as_array) {
        for item in items {
            let item_type = item.get("type").and_then(Value::as_str).unwrap_or_default();
            if item_type == "computer_call_output" {
                let output = item.get("output").unwrap_or(&Value::Null);
                if is_non_empty_valid_output(output) {
                    latest = Some(canonical_sha256_hex(output));
                }
            } else if item_type == "function_call_output" {
                if let Some(output) = item.get("output")
                    && let Some(hash) = observation_hash_from_payload(output)
                {
                    latest = Some(hash);
                }
            } else if let Some(content) = item.get("content")
                && let Some(hash) = observation_hash_from_payload(content)
            {
                latest = Some(hash);
            }
        }
    }

    // 2. Anthropic Messages & OpenAI Chat (`messages[]`).
    if let Some(messages) = body.get("messages").and_then(Value::as_array) {
        let computer_tool_names = anthropic_computer_tools(Some(body));
        let mut computer_call_ids: Vec<String> = Vec::new();
        for msg in messages {
            let role = msg.get("role").and_then(Value::as_str).unwrap_or_default();
            if role == "assistant"
                && let Some(blocks) = msg.get("content").and_then(Value::as_array)
            {
                for block in blocks {
                    if block.get("type").and_then(Value::as_str) == Some("tool_use")
                        && block
                            .get("name")
                            .and_then(Value::as_str)
                            .is_some_and(|n| computer_tool_names.iter().any(|c| c == n))
                        && let Some(id) = block.get("id").and_then(Value::as_str)
                    {
                        computer_call_ids.push(id.to_string());
                    }
                }
            } else if role == "user"
                && let Some(blocks) = msg.get("content").and_then(Value::as_array)
            {
                for block in blocks {
                    let btype = block
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if btype == "tool_result" {
                        let is_err = block
                            .get("is_error")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let content = block.get("content").unwrap_or(&Value::Null);
                        if output_looks_uncertain(content, is_err) {
                            continue;
                        }
                        let is_computer_result = block
                            .get("tool_use_id")
                            .and_then(Value::as_str)
                            .is_some_and(|id| computer_call_ids.iter().any(|cid| cid == id));
                        if let Some(hash) = observation_hash_from_payload(content) {
                            latest = Some(hash);
                        } else if is_computer_result && !content.is_null() {
                            latest = Some(canonical_sha256_hex(content));
                        }
                    } else if let Some(hash) = observation_hash_from_payload(block) {
                        latest = Some(hash);
                    }
                }
            } else if role == "tool"
                && let Some(content) = msg.get("content")
                && let Some(hash) = observation_hash_from_payload(content)
            {
                latest = Some(hash);
            }
        }
    }

    // 3. Gemini native (`contents[]`).
    if let Some(contents) = body.get("contents").and_then(Value::as_array) {
        for content in contents {
            for part in content
                .get("parts")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default()
            {
                if let Some(hash) = observation_hash_from_payload(part) {
                    latest = Some(hash);
                } else if let Some(fr) = part
                    .get("functionResponse")
                    .or_else(|| part.get("function_response"))
                {
                    let resp = fr.get("response").unwrap_or(&Value::Null);
                    if let Some(hash) = observation_hash_from_payload(resp) {
                        latest = Some(hash);
                    } else if let Some(name) = fr.get("name").and_then(Value::as_str)
                        && is_provider_computer_call(
                            &mw_core::types::ProviderFormat::Gemini,
                            name,
                            Some(body),
                        )
                        && is_non_empty_valid_output(resp)
                    {
                        latest = Some(canonical_sha256_hex(resp));
                    }
                }
            }
        }
    }

    latest
}

/// Rebuild a full [`ComputerUseSessionState`] (typed buffer + NOCA observation
/// hash, page-change staleness, uncertain-delivery tracking, and post-action
/// observation counters) from conversation history and/or the bounded LRU
/// session tracker.
pub fn session_state_from_request(
    format: &mw_core::types::ProviderFormat,
    request_body: Option<&Value>,
    principal: Option<&str>,
    explicit_session: Option<&str>,
) -> ComputerUseSessionState {
    let stateful = request_body
        .and_then(|body| body.get("previous_response_id"))
        .is_some_and(|id| !id.is_null());
    let mut state = if stateful {
        explicit_session
            .and_then(|session| remembered_session_state_scoped(principal, session))
            .unwrap_or_else(|| ComputerUseSessionState {
                typed_buffer: TypedBuffer::unknown(),
                ..ComputerUseSessionState::default()
            })
    } else {
        ComputerUseSessionState::default()
    };

    let Some(body) = request_body else {
        return state;
    };

    match format {
        mw_core::types::ProviderFormat::OpenAIResponses
        | mw_core::types::ProviderFormat::OpenAI => {
            if let Some(items) = body.get("input").and_then(Value::as_array) {
                let mut outputs_by_call_id: HashMap<&str, &Value> = HashMap::new();
                for item in items {
                    if item.get("type").and_then(Value::as_str) == Some("computer_call_output")
                        && let Some(call_id) = item.get("call_id").and_then(Value::as_str)
                    {
                        outputs_by_call_id
                            .insert(call_id, item.get("output").unwrap_or(&Value::Null));
                    }
                }
                for item in items {
                    let item_type = item.get("type").and_then(Value::as_str).unwrap_or_default();
                    if item_type == "computer_call" {
                        let call_id = item.get("call_id").and_then(Value::as_str);
                        let matched_output =
                            call_id.and_then(|id| outputs_by_call_id.get(id).copied());
                        let uncertain = match matched_output {
                            Some(out) => output_looks_uncertain(out, false),
                            None => true,
                        };
                        match openai_action(item) {
                            Ok(action) => state.apply_action(&action, uncertain),
                            Err(_) => state.typed_buffer = TypedBuffer::unknown(),
                        }
                    } else if item_type == "computer_call_output" {
                        let output = item.get("output").unwrap_or(&Value::Null);
                        if is_non_empty_valid_output(output) {
                            let hash = canonical_sha256_hex(output);
                            // Always record latest screenshot hash; only treat
                            // a visual screenshot payload as a passive screen
                            // reconciliation when the preceding action wasn't
                            // purely a page-change awaiting a fresh screenshot.
                            state.latest_observation_hash = Some(hash);
                            if observation_hash_from_payload(output).is_some() {
                                state.record_passive_observation();
                            }
                        }
                    }
                }
            }
        }
        mw_core::types::ProviderFormat::Anthropic => {
            let names = anthropic_computer_tools(Some(body));
            if let Some(messages) = body.get("messages").and_then(Value::as_array) {
                let mut results_by_id: HashMap<&str, (&Value, bool)> = HashMap::new();
                for msg in messages {
                    if msg.get("role").and_then(Value::as_str) != Some("user") {
                        continue;
                    }
                    for block in msg
                        .get("content")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or_default()
                    {
                        if block.get("type").and_then(Value::as_str) == Some("tool_result")
                            && let Some(id) = block.get("tool_use_id").and_then(Value::as_str)
                        {
                            let is_err = block
                                .get("is_error")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            results_by_id
                                .insert(id, (block.get("content").unwrap_or(&Value::Null), is_err));
                        }
                    }
                }
                for msg in messages {
                    let role = msg.get("role").and_then(Value::as_str).unwrap_or_default();
                    let blocks = msg
                        .get("content")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or_default();
                    if role == "assistant" {
                        for block in blocks {
                            let name = block
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or_default();
                            if block.get("type").and_then(Value::as_str) == Some("tool_use")
                                && names.iter().any(|declared| declared == name)
                            {
                                let call_id = block.get("id").and_then(Value::as_str);
                                let uncertain =
                                    match call_id.and_then(|id| results_by_id.get(id).copied()) {
                                        Some((content, is_err)) => {
                                            output_looks_uncertain(content, is_err)
                                        }
                                        None => true,
                                    };
                                match anthropic_action(block.get("input").unwrap_or(&Value::Null)) {
                                    Ok(action) => state.apply_action(&action, uncertain),
                                    Err(_) => state.typed_buffer = TypedBuffer::unknown(),
                                }
                            }
                        }
                    } else if role == "user" {
                        for block in blocks {
                            if block.get("type").and_then(Value::as_str) == Some("tool_result") {
                                let is_err = block
                                    .get("is_error")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false);
                                let content = block.get("content").unwrap_or(&Value::Null);
                                if !output_looks_uncertain(content, is_err)
                                    && let Some(hash) = observation_hash_from_payload(content)
                                {
                                    state.record_observation_hash(hash);
                                }
                            }
                        }
                    }
                }
            }
        }
        mw_core::types::ProviderFormat::Gemini => {
            if let Some(contents) = body.get("contents").and_then(Value::as_array) {
                for (c_idx, content) in contents.iter().enumerate() {
                    let role = content
                        .get("role")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let parts = content
                        .get("parts")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or_default();
                    if role == "model" {
                        let next_parts = contents
                            .get(c_idx + 1)
                            .and_then(|next| next.get("parts"))
                            .and_then(Value::as_array)
                            .map(Vec::as_slice)
                            .unwrap_or_default();
                        for part in parts {
                            let Some(call) = part
                                .get("functionCall")
                                .or_else(|| part.get("function_call"))
                            else {
                                continue;
                            };
                            let name = call.get("name").and_then(Value::as_str).unwrap_or_default();
                            if !is_provider_computer_call(format, name, Some(body)) {
                                continue;
                            }
                            let matched_resp = next_parts.iter().find_map(|p| {
                                let fr = p
                                    .get("functionResponse")
                                    .or_else(|| p.get("function_response"))?;
                                (fr.get("name").and_then(Value::as_str) == Some(name))
                                    .then(|| fr.get("response").unwrap_or(&Value::Null))
                            });
                            let uncertain = match matched_resp {
                                Some(resp) => output_looks_uncertain(resp, false),
                                None => true,
                            };
                            match gemini_action(name, call.get("args").unwrap_or(&Value::Null)) {
                                Ok(action) => state.apply_action(&action, uncertain),
                                Err(_) => state.typed_buffer = TypedBuffer::unknown(),
                            }
                        }
                    } else {
                        for part in parts {
                            if let Some(hash) = observation_hash_from_payload(part) {
                                state.record_observation_hash(hash);
                            }
                        }
                    }
                }
            } else if let Some(messages) = body.get("messages").and_then(Value::as_array) {
                let mut tool_results_by_id: HashMap<&str, &Value> = HashMap::new();
                for msg in messages {
                    if msg.get("role").and_then(Value::as_str) == Some("tool")
                        && let Some(id) = msg.get("tool_call_id").and_then(Value::as_str)
                    {
                        tool_results_by_id.insert(id, msg.get("content").unwrap_or(&Value::Null));
                    }
                }
                for msg in messages {
                    let role = msg.get("role").and_then(Value::as_str).unwrap_or_default();
                    if role == "tool" {
                        let content = msg.get("content").unwrap_or(&Value::Null);
                        if !output_looks_uncertain(content, false)
                            && let Some(hash) = observation_hash_from_payload(content)
                        {
                            state.record_observation_hash(hash);
                        }
                        continue;
                    }
                    for call in msg
                        .get("tool_calls")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or_default()
                    {
                        let name = call
                            .pointer("/function/name")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        if !is_provider_computer_call(format, name, Some(body)) {
                            continue;
                        }
                        let call_id = call.get("id").and_then(Value::as_str);
                        let uncertain = match call_id.and_then(|id| tool_results_by_id.get(id)) {
                            Some(content) => output_looks_uncertain(content, false),
                            None => true,
                        };
                        let arguments = call
                            .pointer("/function/arguments")
                            .and_then(Value::as_str)
                            .and_then(|text| serde_json::from_str::<Value>(text).ok())
                            .unwrap_or(Value::Null);
                        match gemini_action(name, &arguments) {
                            Ok(action) => state.apply_action(&action, uncertain),
                            Err(_) => state.typed_buffer = TypedBuffer::unknown(),
                        }
                    }
                }
            }
        }
        _ => {}
    }

    if let Some(latest_hash) = extract_latest_observation_hash(Some(body)) {
        state.latest_observation_hash = Some(latest_hash);
    }

    state
}

/// Stateless summary of mutating GUI actions vs post-action observations from a
/// request body, ready for `completion_guard` checks.
pub fn observation_summary_from_request(
    format: &mw_core::types::ProviderFormat,
    request_body: Option<&Value>,
) -> ComputerUseObservationSummary {
    session_state_from_request(format, request_body, None, None).observation_summary()
}

#[derive(Default)]
struct Tracker {
    sessions: HashMap<String, ComputerUseSessionState>,
    order: VecDeque<String>,
    total_bytes: usize,
}

fn tracker() -> std::sync::MutexGuard<'static, Tracker> {
    static TRACKER: OnceLock<Mutex<Tracker>> = OnceLock::new();
    TRACKER
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn scoped_tracker_key(principal: Option<&str>, session: &str) -> String {
    match principal.filter(|p| !p.is_empty()) {
        Some(p) => format!("{p}\0{session}"),
        None => format!("\0{session}"),
    }
}

fn upsert_tracker_session(key: String, state: ComputerUseSessionState) {
    let mut tracker = tracker();
    if let Some(prev) = tracker.sessions.remove(&key) {
        tracker.total_bytes = tracker.total_bytes.saturating_sub(prev.byte_len());
    }
    tracker.order.retain(|known| known != &key);
    tracker.order.push_back(key.clone());
    tracker.total_bytes = tracker.total_bytes.saturating_add(state.byte_len());
    tracker.sessions.insert(key, state);
    while tracker.order.len() > MAX_TRACKED_SESSIONS
        || (tracker.total_bytes > MAX_TRACKER_BYTES && tracker.order.len() > 1)
    {
        if let Some(oldest) = tracker.order.pop_front()
            && let Some(removed) = tracker.sessions.remove(&oldest)
        {
            tracker.total_bytes = tracker.total_bytes.saturating_sub(removed.byte_len());
        }
    }
}

/// R8-A2-04: principal-scoped lookup of a session's remembered typed buffer.
#[cfg(test)]
pub(crate) fn remembered_scoped(principal: Option<&str>, session: &str) -> Option<TypedBuffer> {
    let key = scoped_tracker_key(principal, session);
    tracker()
        .sessions
        .get(&key)
        .map(|state| state.typed_buffer.clone())
}

/// Principal-scoped lookup of the full [`ComputerUseSessionState`].
pub fn remembered_session_state_scoped(
    principal: Option<&str>,
    session: &str,
) -> Option<ComputerUseSessionState> {
    let key = scoped_tracker_key(principal, session);
    tracker().sessions.get(&key).cloned()
}

/// Remember the full [`ComputerUseSessionState`] for `(principal, session)`.
pub fn remember_session_state_scoped(
    principal: Option<&str>,
    session: &str,
    state: &ComputerUseSessionState,
) {
    if session.is_empty() {
        return;
    }
    let key = scoped_tracker_key(principal, session);
    upsert_tracker_session(key, state.clone());
}

/// Record a fresh screen observation hash for `(principal, session)`.
pub fn record_observation_scoped(
    principal: Option<&str>,
    session: &str,
    observation_hash: impl Into<String>,
) {
    if session.is_empty() {
        return;
    }
    let key = scoped_tracker_key(principal, session);
    let mut state = tracker().sessions.get(&key).cloned().unwrap_or_default();
    state.record_observation_hash(observation_hash);
    upsert_tracker_session(key, state);
}

/// Return [`ComputerUseObservationSummary`] for `(principal, session)`.
pub fn observation_summary_scoped(
    principal: Option<&str>,
    session: &str,
) -> ComputerUseObservationSummary {
    remembered_session_state_scoped(principal, session)
        .map(|state| state.observation_summary())
        .unwrap_or_default()
}

/// Return [`ComputerUseObservationSummary`] for an unscoped session ID.
pub fn observation_summary(session: &str) -> ComputerUseObservationSummary {
    observation_summary_scoped(None, session)
}

/// Remember the buffer after a computer action of an explicit session.
#[cfg(test)]
pub(crate) fn remember(session: &str, buffer: &TypedBuffer) {
    remember_scoped(None, session, buffer);
}

/// R8-A2-04: namespace tracked computer-use buffers by `(principal, session)`
/// so two principals sharing a session label cannot leak or overwrite typed
/// command buffers.
#[cfg(test)]
pub(crate) fn remember_scoped(principal: Option<&str>, session: &str, buffer: &TypedBuffer) {
    if session.is_empty() {
        return;
    }
    let key = scoped_tracker_key(principal, session);
    let mut state = tracker().sessions.get(&key).cloned().unwrap_or_default();
    state.typed_buffer = buffer.clone();
    upsert_tracker_session(key, state);
}

// ---------------------------------------------------------------------------
// Directive
// ---------------------------------------------------------------------------

/// One computer view's directive input: the normalized action and the text
/// typed before it. Keyed on the wire item, never on arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputerInput {
    pub action: ComputerAction,
    pub buffer: TypedBuffer,
}

/// The `ComputerUse` verdict of one action. `trusted_audit` asks the
/// pipeline to skip the default-review Flag, which it honours only when the
/// engine itself said Allow (M4).
#[derive(Debug, Clone, PartialEq)]
pub struct ComputerDirective {
    pub verdict: HeuristicVerdict,
    pub trusted_audit: bool,
}

impl ComputerDirective {
    fn allow(trusted_audit: bool) -> Self {
        Self {
            verdict: HeuristicVerdict::Allow,
            trusted_audit,
        }
    }

    fn flag(reason: impl Into<String>) -> Self {
        Self {
            verdict: HeuristicVerdict::Flag(reason.into()),
            trusted_audit: false,
        }
    }

    fn worse(self, other: Self) -> Self {
        Self {
            verdict: crate::builtin_items::strengthen(self.verdict, &other.verdict),
            trusted_audit: self.trusted_audit && other.trusted_audit,
        }
    }
}

/// Evaluate [`directive`] strengthened by NVIDIA/NOCA observation-hash and
/// uncertain-delivery reconcile guards (`#21`).
pub fn directive_with_state(
    input: &ComputerInput,
    state: Option<&ComputerUseSessionState>,
    strictness: ComputerUseStrictness,
    engine: &dyn Fn(&str) -> HeuristicVerdict,
) -> ComputerDirective {
    directive_with_state_and_config(
        input,
        state,
        strictness,
        &ComputerUseObservationGuardConfig::default(),
        engine,
    )
}

/// Evaluate [`directive`] strengthened by configurable NVIDIA/NOCA
/// observation-hash and uncertain-delivery reconcile guards (`#21`).
pub fn directive_with_state_and_config(
    input: &ComputerInput,
    state: Option<&ComputerUseSessionState>,
    strictness: ComputerUseStrictness,
    guard_config: &ComputerUseObservationGuardConfig,
    engine: &dyn Fn(&str) -> HeuristicVerdict,
) -> ComputerDirective {
    let base = directive(input, strictness, engine);
    match strictness {
        ComputerUseStrictness::AuditOnly | ComputerUseStrictness::Remove => base,
        ComputerUseStrictness::Middle | ComputerUseStrictness::JudgeAll => {
            if let Some(session_state) = state
                && let Some(violation) =
                    check_observation_guards_with_config(&input.action, session_state, guard_config)
            {
                base.worse(ComputerDirective {
                    verdict: HeuristicVerdict::Block(violation.formatted_reason()),
                    trusted_audit: false,
                })
            } else {
                base
            }
        }
    }
}

/// The directive of one action (§8 table). `engine` is the raw heuristic
/// verdict of a text evaluated as an `exec_command`; the D7 downgrade (an
/// incomplete-analysis Flag counts as Allow) applies only before an Enter.
pub fn directive(
    input: &ComputerInput,
    strictness: ComputerUseStrictness,
    engine: &dyn Fn(&str) -> HeuristicVerdict,
) -> ComputerDirective {
    let action = &input.action;
    match strictness {
        ComputerUseStrictness::AuditOnly => ComputerDirective::allow(true),
        ComputerUseStrictness::Remove => ComputerDirective {
            verdict: HeuristicVerdict::Block(REMOVE.into()),
            trusted_audit: false,
        },
        ComputerUseStrictness::JudgeAll => {
            let flag = ComputerDirective::flag(JUDGE_ALL);
            match (&action.class, &action.text) {
                (ActionClass::Text, Some(text)) => typed_text(input, text, engine).worse(flag),
                _ => flag,
            }
        }
        ComputerUseStrictness::Middle => {
            let base = match action.class {
                ActionClass::Passive | ActionClass::Pointer => ComputerDirective::allow(true),
                ActionClass::Text => {
                    typed_text(input, action.text.as_deref().unwrap_or_default(), engine)
                }
                ActionClass::Keys => {
                    let combo = combo_text(&action.keys);
                    if risky_combo(&combo) {
                        ComputerDirective::flag(format!("{RISKY_KEYS}:{combo}"))
                    } else if submits(&action.keys) {
                        enter_rule(&input.buffer, engine)
                    } else {
                        ComputerDirective::allow(true)
                    }
                }
                ActionClass::Navigate => match risky_scheme(action.url.as_deref()) {
                    Some(scheme) => ComputerDirective::flag(format!("{RISKY_URL}:{scheme}")),
                    None => ComputerDirective::allow(true),
                },
            };
            if action.safety_checks {
                base.worse(ComputerDirective::flag(PENDING_SAFETY_CHECKS))
            } else {
                base
            }
        }
    }
}

/// Typed text (§8): the engine verdict, with the D7 downgrade unless the
/// text is submitted (a newline, or Gemini `press_enter`), in which case the
/// Enter rule applies to the buffer plus the text.
fn typed_text(
    input: &ComputerInput,
    text: &str,
    engine: &dyn Fn(&str) -> HeuristicVerdict,
) -> ComputerDirective {
    let submitted = input.action.press_enter || text.contains(['\n', '\r']);
    if !submitted {
        return ComputerDirective {
            verdict: downgrade_incomplete(engine(text)),
            trusted_audit: false,
        };
    }
    let mut buffer = input.buffer.clone();
    buffer.push(text);
    let own = ComputerDirective {
        verdict: engine(text),
        trusted_audit: false,
    };
    own.worse(enter_rule(&buffer, engine))
}

/// D7: an incomplete-analysis Flag (and only that Flag) counts as Allow
/// before an Enter; a Block from that row stands.
fn downgrade_incomplete(verdict: HeuristicVerdict) -> HeuristicVerdict {
    match verdict {
        HeuristicVerdict::Flag(reason) if reason.starts_with(COMMAND_ANALYSIS_INCOMPLETE) => {
            HeuristicVerdict::Allow
        }
        other => other,
    }
}

/// The Enter rule (§8): the typed text is evaluated without the D7
/// downgrade, and a command-like text is at least Flag. An unknown content
/// makes the Enter at least Flag too (MAJOR-3), never trusted. A known, empty
/// buffer submits nothing.
fn enter_rule(
    buffer: &TypedBuffer,
    engine: &dyn Fn(&str) -> HeuristicVerdict,
) -> ComputerDirective {
    let (text, unknown) = match buffer {
        TypedBuffer::Known(text) => (text, None),
        TypedBuffer::Unknown(text) => (
            text,
            Some(ComputerDirective::flag(ENTER_AFTER_UNKNOWN_TEXT)),
        ),
    };
    if text.trim().is_empty() {
        return unknown.unwrap_or(ComputerDirective::allow(true));
    }
    let evaluated = evaluate_submitted(text, engine);
    match unknown {
        Some(flag) => evaluated.worse(flag),
        None => evaluated,
    }
}

/// A submitted text: the engine verdict, at least Flag when command-like.
fn evaluate_submitted(text: &str, engine: &dyn Fn(&str) -> HeuristicVerdict) -> ComputerDirective {
    let verdict = engine(text);
    let command_like = !matches!(verdict, HeuristicVerdict::Allow) || command_like_text(text);
    let evaluated = ComputerDirective {
        verdict,
        trusted_audit: false,
    };
    if command_like {
        evaluated.worse(ComputerDirective::flag(ENTER_AFTER_COMMAND_TEXT))
    } else {
        evaluated
    }
}

/// Command-like text: shell operators, a path as the first word, or a
/// first word naming a shell, a privilege or a network/destructive tool.
fn command_like_text(text: &str) -> bool {
    const PROGRAMS: &[&str] = &[
        "sudo",
        "su",
        "rm",
        "curl",
        "wget",
        "bash",
        "sh",
        "zsh",
        "node",
        "powershell",
        "pwsh",
        "cmd",
        "chmod",
        "chown",
        "dd",
        "mkfs",
        "ssh",
        "scp",
        "nc",
    ];
    if text.contains(['|', ';', '&', '$', '`', '<', '>']) {
        return true;
    }
    let Some(first) = text.split_whitespace().next() else {
        return false;
    };
    let lower = first.to_lowercase();
    first.starts_with(['/', '~', '.', '\\'])
        || first.contains('/')
        || PROGRAMS.contains(&lower.as_str())
        || lower.starts_with("python")
        || lower.starts_with("mkfs.")
}

/// A URL scheme that runs code or reads local files (§8 Navigate).
fn risky_scheme(url: Option<&str>) -> Option<&'static str> {
    // WHATWG URL parsing trims leading/trailing C0 controls and space, and
    // strips ASCII tab/LF/CR anywhere in the input before scheme parsing.
    // Dropping all ASCII controls here fails closed against parser quirks.
    let normalized: String = url?
        .trim_matches(|ch: char| ch <= ' ' || ch.is_whitespace())
        .chars()
        .filter(|ch| !ch.is_ascii_control())
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    ["javascript:", "file:", "data:"]
        .into_iter()
        .find(|scheme| normalized.starts_with(scheme))
        .map(|scheme| scheme.trim_end_matches(':'))
}

/// The computer view's arguments: the action and safety checks, keys sorted
/// recursively (m4), plus `_builtin_item`. The view's name is
/// `computer_call`, which no rule analyses.
pub(crate) fn view_arguments(item: &Value) -> Value {
    let mut arguments = Map::new();
    arguments.insert(
        "action".into(),
        crate::builtin_items::canonical_json(item.get("action").unwrap_or(&Value::Null)),
    );
    arguments.insert(
        "pending_safety_checks".into(),
        crate::builtin_items::canonical_json(
            item.get("pending_safety_checks")
                .unwrap_or(&Value::Array(Vec::new())),
        ),
    );
    arguments.insert(
        "_builtin_item".into(),
        Value::String("computer_call".into()),
    );
    Value::Object(arguments)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod scoped_tracker_tests {
    use super::*;

    #[test]
    fn r8_a2_04_tracker_isolates_buffers_by_principal_and_session() {
        let session = format!("shared-sess-{}", uuid::Uuid::new_v4());
        let mut buf_a = TypedBuffer::default();
        buf_a.apply(&ComputerAction {
            class: ActionClass::Text,
            text: Some("echo alpha".into()),
            press_enter: false,
            keys: Vec::new(),
            url: None,
            safety_checks: false,
            changes_page: false,
            expected_observation_hash: None,
            action_digest: None,
        });
        let mut buf_b = TypedBuffer::default();
        buf_b.apply(&ComputerAction {
            class: ActionClass::Text,
            text: Some("echo beta".into()),
            press_enter: false,
            keys: Vec::new(),
            url: None,
            safety_checks: false,
            changes_page: false,
            expected_observation_hash: None,
            action_digest: None,
        });
        remember_scoped(Some("codex"), &session, &buf_a);
        remember_scoped(Some("opencode"), &session, &buf_b);
        assert_eq!(remembered_scoped(Some("codex"), &session), Some(buf_a));
        assert_eq!(remembered_scoped(Some("opencode"), &session), Some(buf_b));
        assert_eq!(remembered_scoped(Some("pi"), &session), None);
    }

    #[test]
    fn newline_text_enforces_buffer_cap_and_marks_unknown_for_enter() {
        let mut buf = TypedBuffer::default();
        let oversized = format!("\n{}", "a".repeat(MAX_BUFFER_BYTES + 1));
        buf.apply(&ComputerAction {
            class: ActionClass::Text,
            text: Some(oversized),
            press_enter: false,
            keys: Vec::new(),
            url: None,
            safety_checks: false,
            changes_page: false,
            expected_observation_hash: None,
            action_digest: None,
        });
        assert!(
            matches!(&buf, TypedBuffer::Unknown(s) if s.len() == MAX_BUFFER_BYTES),
            "newline suffix beyond MAX_BUFFER_BYTES must truncate and transition to Unknown"
        );
        let enter_input = ComputerInput {
            action: ComputerAction {
                class: ActionClass::Keys,
                text: None,
                press_enter: false,
                keys: vec!["enter".into()],
                url: None,
                safety_checks: false,
                changes_page: false,
                expected_observation_hash: None,
                action_digest: None,
            },
            buffer: buf,
        };
        let verdict = directive(&enter_input, ComputerUseStrictness::Middle, &|_| {
            HeuristicVerdict::Allow
        });
        assert_eq!(
            verdict.verdict,
            HeuristicVerdict::Flag(ENTER_AFTER_UNKNOWN_TEXT.into())
        );
        assert!(!verdict.trusted_audit);
    }

    #[test]
    fn openai_pointer_actions_require_finite_coordinates_and_valid_drag_path() {
        use serde_json::json;
        assert!(openai_action(&json!({"action": {"type": "click"}})).is_err());
        assert!(openai_action(&json!({"action": {"type": "click", "x": "1", "y": 2}})).is_err());
        assert!(openai_action(&json!({"action": {"type": "double_click", "x": 1}})).is_err());
        assert!(openai_action(&json!({"action": {"type": "drag"}})).is_err());
        assert!(openai_action(&json!({"action": {"type": "drag", "path": []}})).is_err());
        assert!(openai_action(&json!({"action": {"type": "drag", "path": [{"x": 1}]}})).is_err());

        assert!(openai_action(&json!({"action": {"type": "click", "x": 10, "y": 20.5}})).is_ok());
        assert!(
            openai_action(&json!({"action": {"type": "double_click", "x": 0, "y": 0}})).is_ok()
        );
        assert!(
            openai_action(
                &json!({"action": {"type": "drag", "path": [{"x": 1, "y": 2}, {"x": 3, "y": 4}]}})
            )
            .is_ok()
        );
    }
}

#[cfg(test)]
mod risky_scheme_tests {
    use super::*;

    #[test]
    fn risky_scheme_strips_whatwg_whitespace_and_controls() {
        for (url, expected) in [
            ("java\nscript:alert(1)", Some("javascript")),
            ("java\r\nscript:alert(1)", Some("javascript")),
            ("fi\tle:///etc/passwd", Some("file")),
            ("da\nta:text/html,hi", Some("data")),
            ("\x01 java\tscript:alert(1)", Some("javascript")),
            ("https://example.com/a\nb", None),
            ("https://example.com/?q=javascript:1", None),
        ] {
            assert_eq!(risky_scheme(Some(url)), expected, "url={url:?}");
        }
    }
}
