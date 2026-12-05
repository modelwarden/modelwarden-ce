//! One private-key-block rule for the judge prompt mask and the stored-event
//! redaction.
//!
//! A block is masked whole: the armour, any traditional-PEM encryption
//! headers (`Proc-Type`, `DEK-Info`) and the base64 body, with line breaks
//! raw (LF, CRLF) or JSON-escaped (`\n`, `\r\n`). A BEGIN line with no END (a
//! read cut at its cap, a partial field) masks only the contiguous header and
//! base64 lines right after it, so the next command always stays visible.
//!
//! The patterns are literals so both callers compile the same text.

/// `-----BEGIN [KIND ]PRIVATE KEY-----`.
macro_rules! begin {
    () => {
        r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
    };
}

/// `-----END [KIND ]PRIVATE KEY-----`.
macro_rules! end {
    () => {
        r"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
    };
}

/// A line break with the line's own indentation: LF or CRLF, raw or
/// JSON-escaped.
macro_rules! line_break {
    () => {
        r"[ \t]*(?:\r?\n|(?:\\r)?\\n)[ \t]*"
    };
}

/// A traditional PEM encryption header (RFC 1421), in its strict shape only:
/// a header-like line that could be a command is never taken as one.
macro_rules! header {
    () => {
        r"(?:Proc-Type:[ \t]*[0-9]+,[A-Z-]+|DEK-Info:[ \t]*[A-Za-z0-9-]+(?:,[0-9A-Fa-f]+)?)"
    };
}

/// A base64 line of at least 8 characters (a slash may arrive as `\/`).
macro_rules! base64_line {
    () => {
        r"(?:[A-Za-z0-9+=]|\\?/){8,}"
    };
}

/// A whole block: BEGIN, optional encryption headers, a body of base64,
/// whitespace and escaped line breaks only, END. Replaced whole.
pub(crate) const BLOCK: &str = concat!(
    begin!(),
    "(?:",
    line_break!(),
    header!(),
    r")*(?:[A-Za-z0-9+/=\s]|\\[rn/])*?",
    end!(),
);

/// A BEGIN line with no END: group 1 is the BEGIN line, group 2 its line
/// break (empty when the body starts on the BEGIN line), group 3 the break
/// (or end of text) after the last masked line. The headers and the whole
/// base64 lines in between are masked; a line that isn't wholly one of them
/// ends the body and is never touched.
///
/// Known residual (phases 13–14): a fake key block can wrap a command line
/// that is itself base64-shaped (e.g. a bare `/var/tmp/...` path); it is
/// masked like key material, as it was before U12.
pub(crate) const OPEN_BODY: &str = concat!(
    "(",
    begin!(),
    ")(",
    line_break!(),
    r"|[ \t]*)(?:",
    header!(),
    line_break!(),
    ")*(?:",
    line_break!(),
    ")?",
    base64_line!(),
    "(?:",
    line_break!(),
    base64_line!(),
    ")*(",
    line_break!(),
    r"|[ \t]*$)",
);

/// The [`OPEN_BODY`] replacement for a mask of `<redacted>`.
pub(crate) const OPEN_BODY_REDACTED: &str = "${1}${2}<redacted>${3}";

#[cfg(test)]
mod tests {
    use super::*;
    use regex::Regex;

    fn mask(text: &str) -> String {
        let text = Regex::new(BLOCK).unwrap().replace_all(text, "<redacted>");
        Regex::new(OPEN_BODY)
            .unwrap()
            .replace_all(&text, OPEN_BODY_REDACTED)
            .into_owned()
    }

    /// A header-shaped line that is not a strict PEM header is never masked
    /// after an open BEGIN (it could be a command).
    #[test]
    fn an_open_begin_masks_only_key_shaped_lines() {
        let dash = "-----";
        let text =
            format!("{dash}BEGIN PRIVATE KEY{dash}\nMIIBVQIBADANBgkqhkiG9w0B\nX-Run: $(id)\nnext");
        let masked = mask(&text);
        assert!(!masked.contains("MIIBVQIBADANBgkqhkiG9w0B"), "{masked}");
        assert!(masked.contains("X-Run: $(id)\nnext"), "{masked}");
    }

    /// The patterns the callers compile are the ones here.
    #[test]
    fn both_patterns_compile() {
        Regex::new(BLOCK).unwrap();
        Regex::new(OPEN_BODY).unwrap();
    }
}
