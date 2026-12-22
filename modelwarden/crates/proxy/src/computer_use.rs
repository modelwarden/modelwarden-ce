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
use serde_json::{Map, Value};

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
const RISKY_KEYS: &str = "computer_use:risky_keys";
const RISKY_URL: &str = "computer_use:risky_url";

/// The action classes of §8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActionClass {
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
pub(crate) struct ComputerAction {
    pub(crate) class: ActionClass,
    /// The typed text ([`ActionClass::Text`]).
    pub(crate) text: Option<String>,
    /// Gemini `type_text_at.press_enter`: the text is submitted.
    pub(crate) press_enter: bool,
    /// Normalized key names, one combo ([`ActionClass::Keys`]).
    pub(crate) keys: Vec<String>,
    /// The URL to open ([`ActionClass::Navigate`]).
    pub(crate) url: Option<String>,
    /// OpenAI `pending_safety_checks` non-empty, or a Gemini
    /// `safety_decision`: the provider itself asks for confirmation.
    pub(crate) safety_checks: bool,
    /// A passive action that still loads another page (Gemini `go_back`,
    /// `go_forward`): the focused field, if any, is a different one.
    pub(crate) changes_page: bool,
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
        }
    }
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
    Ok(normalized)
}

/// An Anthropic `computer` tool input (`input.action`). Coordinates and
/// other fields are not policed; only the class, text and keys matter.
pub(crate) fn anthropic_action(input: &Value) -> Result<ComputerAction, String> {
    let action = input
        .get("action")
        .and_then(Value::as_str)
        .ok_or("computer input has no action")?;
    Ok(match action {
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
    })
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
pub(crate) enum TypedBuffer {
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
pub(crate) fn buffer_from_request(
    request_body: Option<&Value>,
    explicit_session: Option<&str>,
) -> TypedBuffer {
    // An unreadable earlier action may have typed anything.
    // Keep existing unscoped wrapper compiling while adding scoped variant.
    buffer_from_request_scoped(request_body, None, explicit_session)
}

/// R8-A2-04: principal-scoped variant of [`buffer_from_request`].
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
// Session tracker (fallback when the history is incomplete)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Tracker {
    buffers: HashMap<String, TypedBuffer>,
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

/// R8-A2-04: principal-scoped lookup of a session's remembered typed buffer.
pub(crate) fn remembered_scoped(principal: Option<&str>, session: &str) -> Option<TypedBuffer> {
    let key = scoped_tracker_key(principal, session);
    tracker().buffers.get(&key).cloned()
}

/// Remember the buffer after a computer action of an explicit session.
pub(crate) fn remember(session: &str, buffer: &TypedBuffer) {
    remember_scoped(None, session, buffer);
}

/// R8-A2-04: namespace tracked computer-use buffers by `(principal, session)`
/// so two principals sharing a session label cannot leak or overwrite typed
/// command buffers.
pub(crate) fn remember_scoped(principal: Option<&str>, session: &str, buffer: &TypedBuffer) {
    if session.is_empty() {
        return;
    }
    let key = scoped_tracker_key(principal, session);
    let mut tracker = tracker();
    if let Some(prev) = tracker.buffers.remove(&key) {
        tracker.total_bytes = tracker.total_bytes.saturating_sub(prev.byte_len());
    }
    tracker.order.retain(|known| known != &key);
    tracker.order.push_back(key.clone());
    tracker.total_bytes = tracker.total_bytes.saturating_add(buffer.byte_len());
    tracker.buffers.insert(key, buffer.clone());
    while tracker.order.len() > MAX_TRACKED_SESSIONS
        || (tracker.total_bytes > MAX_TRACKER_BYTES && tracker.order.len() > 1)
    {
        if let Some(oldest) = tracker.order.pop_front()
            && let Some(removed) = tracker.buffers.remove(&oldest)
        {
            tracker.total_bytes = tracker.total_bytes.saturating_sub(removed.byte_len());
        }
    }
}

// ---------------------------------------------------------------------------
// Directive
// ---------------------------------------------------------------------------

/// One computer view's directive input: the normalized action and the text
/// typed before it. Keyed on the wire item, never on arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ComputerInput {
    pub(crate) action: ComputerAction,
    pub(crate) buffer: TypedBuffer,
}

/// The `ComputerUse` verdict of one action. `trusted_audit` asks the
/// pipeline to skip the default-review Flag, which it honours only when the
/// engine itself said Allow (M4).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ComputerDirective {
    pub(crate) verdict: HeuristicVerdict,
    pub(crate) trusted_audit: bool,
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

/// The directive of one action (§8 table). `engine` is the raw heuristic
/// verdict of a text evaluated as an `exec_command`; the D7 downgrade (an
/// incomplete-analysis Flag counts as Allow) applies only before an Enter.
pub(crate) fn directive(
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
