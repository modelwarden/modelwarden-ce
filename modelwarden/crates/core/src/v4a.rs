//! The V4A patch format of Codex's `apply_patch` tool (plan
//! `builtin-action-items-and-computer-use` r4 §3, slice S2).
//!
//! A faithful port of the lenient parser in openai/codex
//! `codex-rs/apply-patch` (`parser.rs` boundary checks and
//! `streaming_parser.rs`, Apache-2.0): a patch this parser rejects is one
//! Codex itself would reject, so a removal never breaks an edit Codex could
//! apply (m10). The grammar is not tightened here. The port adds only what
//! the views need: each hunk's own body text (`diff`) and, for an update, its
//! added and removed lines.
//!
//! It lives in `mw-core` (plan `judge-codex-patch-call-view`) so the
//! `write_system_path` row reads a bare `apply_patch` string's targets with
//! the same parser the proxy's per-file views come from.
//!
//! ```text
//! start: begin_patch environment_id? hunk+ end_patch
//! hunk: add_hunk | delete_hunk | update_hunk
//! add_hunk: "*** Add File: " filename LF add_line+
//! delete_hunk: "*** Delete File: " filename LF
//! update_hunk: "*** Update File: " filename LF change_move? change?
//! change_move: "*** Move to: " filename LF
//! change: (change_context | change_line)+ eof_line?
//! ```

const BEGIN_PATCH_MARKER: &str = "*** Begin Patch";
const END_PATCH_MARKER: &str = "*** End Patch";
const ADD_FILE_MARKER: &str = "*** Add File: ";
const DELETE_FILE_MARKER: &str = "*** Delete File: ";
const UPDATE_FILE_MARKER: &str = "*** Update File: ";
const MOVE_TO_MARKER: &str = "*** Move to: ";
const EOF_MARKER: &str = "*** End of File";
const CHANGE_CONTEXT_MARKER: &str = "@@ ";
const EMPTY_CHANGE_CONTEXT_MARKER: &str = "@@";
const ENVIRONMENT_ID_MARKER: &str = "*** Environment ID:";

/// One file operation of a patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hunk {
    Add {
        path: String,
        contents: String,
        diff: String,
    },
    Delete {
        path: String,
    },
    Update {
        path: String,
        move_path: Option<String>,
        chunks: Vec<Chunk>,
        /// The `-` lines, in order.
        removed: Vec<String>,
        /// The `+` lines, in order.
        added: Vec<String>,
        /// The hunk body as written (after `*** Update File:`/`*** Move to:`).
        diff: String,
    },
}

/// One `@@` chunk of an update, as Codex parses it (context lines are in
/// both `old_lines` and `new_lines`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub change_context: Option<String>,
    pub old_lines: Vec<String>,
    pub new_lines: Vec<String>,
    pub is_end_of_file: bool,
}

/// Parse a whole patch (`*** Begin Patch` … `*** End Patch`), leniently as
/// Codex does: surrounding whitespace, a `<<EOF`/`<<'EOF'`/`<<"EOF"` heredoc
/// wrapper, CRLF line ends and an `*** Environment ID:` preamble.
pub fn parse_patch(patch: &str) -> Result<Vec<Hunk>, String> {
    parse_patch_with_environment(patch).map(|(_, hunks)| hunks)
}

/// [`parse_patch`], also returning the patch's `*** Environment ID:`, when it
/// names one (its paths are then another environment's).
pub fn parse_patch_with_environment(patch: &str) -> Result<(Option<String>, Vec<Hunk>), String> {
    let lines: Vec<&str> = patch.trim().lines().collect();
    let patch_lines = check_patch_boundaries_lenient(&lines)?;
    let patch = patch_lines.join("\n");
    let mut parser = Parser::default();
    parser.push_delta(&patch)?;
    parser.finish()
}

fn check_patch_boundaries_strict<'a>(lines: &'a [&'a str]) -> Result<&'a [&'a str], String> {
    let (first, last) = match lines {
        [] => (None, None),
        [first] => (Some(first), Some(first)),
        [first, .., last] => (Some(first), Some(last)),
    };
    let first = first.map(|line| line.trim());
    let last = last.map(|line| line.trim());
    match (first, last) {
        (Some(first), Some(last)) if first == BEGIN_PATCH_MARKER && last == END_PATCH_MARKER => {
            Ok(lines)
        }
        (Some(first), _) if first != BEGIN_PATCH_MARKER => {
            Err("invalid patch: The first line of the patch must be '*** Begin Patch'".into())
        }
        _ => Err("invalid patch: The last line of the patch must be '*** End Patch'".into()),
    }
}

fn check_patch_boundaries_lenient<'a>(lines: &'a [&'a str]) -> Result<&'a [&'a str], String> {
    let original_error = match check_patch_boundaries_strict(lines) {
        Ok(lines) => return Ok(lines),
        Err(error) => error,
    };
    match lines {
        [first, .., last]
            if (*first == "<<EOF" || *first == "<<'EOF'" || *first == "<<\"EOF\"")
                && last.ends_with("EOF")
                && lines.len() >= 4 =>
        {
            check_patch_boundaries_strict(&lines[1..lines.len() - 1])
        }
        _ => Err(original_error),
    }
}

#[derive(Debug, Default, Clone, Copy)]
enum Mode {
    #[default]
    NotStarted,
    StartedPatch,
    AddFile,
    DeleteFile,
    UpdateFile {
        hunk_line_number: usize,
    },
    EndedPatch,
}

#[derive(Debug, Default)]
struct Parser {
    line_buffer: String,
    mode: Mode,
    hunks: Vec<Hunk>,
    environment_id: Option<String>,
    line_number: usize,
}

fn invalid_hunk(message: String, line_number: usize) -> String {
    format!("invalid hunk at line {line_number}, {message}")
}

fn invalid_header(trimmed: &str, line_number: usize) -> String {
    invalid_hunk(
        format!(
            "'{trimmed}' is not a valid hunk header. Valid hunk headers: '*** Add File: {{path}}', '*** Delete File: {{path}}', '*** Update File: {{path}}'"
        ),
        line_number,
    )
}

fn unexpected_update_line(line: &str, line_number: usize) -> String {
    invalid_hunk(
        format!(
            "Unexpected line found in update hunk: '{line}'. Every line should start with ' ' (context line), '+' (added line), or '-' (removed line)"
        ),
        line_number,
    )
}

impl Parser {
    fn ensure_update_hunk_is_not_empty(&self, line: &str) -> Result<(), String> {
        if let Some(Hunk::Update { path, chunks, .. }) = self.hunks.last() {
            if chunks.is_empty()
                && let Mode::UpdateFile { hunk_line_number } = self.mode
            {
                return Err(invalid_hunk(
                    format!("Update file hunk for path '{path}' is empty"),
                    hunk_line_number,
                ));
            }
            if chunks
                .last()
                .is_some_and(|chunk| chunk.old_lines.is_empty() && chunk.new_lines.is_empty())
            {
                if line == END_PATCH_MARKER {
                    return Err(invalid_hunk(
                        "Update hunk does not contain any lines".into(),
                        self.line_number,
                    ));
                }
                return Err(unexpected_update_line(line, self.line_number));
            }
        }
        Ok(())
    }

    fn handle_hunk_headers_and_end_patch(&mut self, trimmed: &str) -> Result<bool, String> {
        if matches!(self.mode, Mode::StartedPatch)
            && let Some(environment_id) = trimmed.strip_prefix(ENVIRONMENT_ID_MARKER)
        {
            if self.environment_id.is_some() {
                return Err(
                    "invalid patch: apply_patch environment_id cannot be specified more than once"
                        .into(),
                );
            }
            let environment_id = environment_id.trim();
            if environment_id.is_empty() {
                return Err("invalid patch: apply_patch environment_id cannot be empty".into());
            }
            self.environment_id = Some(environment_id.to_string());
            return Ok(true);
        }
        if trimmed == END_PATCH_MARKER {
            self.ensure_update_hunk_is_not_empty(trimmed)?;
            self.mode = Mode::EndedPatch;
            return Ok(true);
        }
        if let Some(path) = trimmed.strip_prefix(ADD_FILE_MARKER) {
            self.ensure_update_hunk_is_not_empty(trimmed)?;
            self.hunks.push(Hunk::Add {
                path: path.to_string(),
                contents: String::new(),
                diff: String::new(),
            });
            self.mode = Mode::AddFile;
            return Ok(true);
        }
        if let Some(path) = trimmed.strip_prefix(DELETE_FILE_MARKER) {
            self.ensure_update_hunk_is_not_empty(trimmed)?;
            self.hunks.push(Hunk::Delete {
                path: path.to_string(),
            });
            self.mode = Mode::DeleteFile;
            return Ok(true);
        }
        if let Some(path) = trimmed.strip_prefix(UPDATE_FILE_MARKER) {
            self.ensure_update_hunk_is_not_empty(trimmed)?;
            self.hunks.push(Hunk::Update {
                path: path.to_string(),
                move_path: None,
                chunks: Vec::new(),
                removed: Vec::new(),
                added: Vec::new(),
                diff: String::new(),
            });
            self.mode = Mode::UpdateFile {
                hunk_line_number: self.line_number,
            };
            return Ok(true);
        }
        Ok(false)
    }

    fn push_delta(&mut self, delta: &str) -> Result<(), String> {
        for ch in delta.chars() {
            if ch == '\n' {
                let mut line = std::mem::take(&mut self.line_buffer);
                line.truncate(line.strip_suffix('\r').map_or(line.len(), str::len));
                self.line_number += 1;
                self.process_line(&line)?;
            } else {
                self.line_buffer.push(ch);
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<(Option<String>, Vec<Hunk>), String> {
        if !self.line_buffer.is_empty() {
            let line = std::mem::take(&mut self.line_buffer);
            self.line_number += 1;
            if line.trim() == END_PATCH_MARKER {
                self.ensure_update_hunk_is_not_empty(line.trim())?;
                self.mode = Mode::EndedPatch;
            } else {
                self.process_line(&line)?;
            }
        }
        if !matches!(self.mode, Mode::EndedPatch) {
            return Err("invalid patch: The last line of the patch must be '*** End Patch'".into());
        }
        Ok((self.environment_id, self.hunks))
    }

    fn process_line(&mut self, line: &str) -> Result<(), String> {
        let trimmed = line.trim();
        match self.mode {
            Mode::NotStarted => {
                if trimmed == BEGIN_PATCH_MARKER {
                    self.mode = Mode::StartedPatch;
                    return Ok(());
                }
                Err("invalid patch: The first line of the patch must be '*** Begin Patch'".into())
            }
            Mode::StartedPatch => {
                if self.handle_hunk_headers_and_end_patch(trimmed)? {
                    return Ok(());
                }
                Err(invalid_header(trimmed, self.line_number))
            }
            Mode::AddFile => {
                if self.handle_hunk_headers_and_end_patch(trimmed)? {
                    return Ok(());
                }
                if let Some(line_to_add) = line.strip_prefix('+')
                    && let Some(Hunk::Add { contents, diff, .. }) = self.hunks.last_mut()
                {
                    contents.push_str(line_to_add);
                    contents.push('\n');
                    diff.push_str(line);
                    diff.push('\n');
                    return Ok(());
                }
                Err(invalid_header(trimmed, self.line_number))
            }
            Mode::DeleteFile => {
                if self.handle_hunk_headers_and_end_patch(trimmed)? {
                    return Ok(());
                }
                Err(invalid_header(trimmed, self.line_number))
            }
            Mode::UpdateFile { hunk_line_number } => {
                self.process_update_line(line, hunk_line_number)
            }
            Mode::EndedPatch => {
                if trimmed.is_empty() {
                    Ok(())
                } else {
                    Err("invalid patch: The last line of the patch must be '*** End Patch'".into())
                }
            }
        }
    }

    fn process_update_line(&mut self, line: &str, hunk_line_number: usize) -> Result<(), String> {
        let update_line = line.trim_end();
        if self.handle_hunk_headers_and_end_patch(update_line)? {
            return Ok(());
        }
        let line_number = self.line_number;
        let Some(Hunk::Update {
            move_path,
            chunks,
            removed,
            added,
            diff,
            ..
        }) = self.hunks.last_mut()
        else {
            return Err(unexpected_update_line(line, line_number));
        };
        if chunks.last().is_some_and(|chunk| chunk.is_end_of_file) {
            if update_line.is_empty() {
                return Ok(());
            }
            if update_line != EMPTY_CHANGE_CONTEXT_MARKER
                && !update_line.starts_with(CHANGE_CONTEXT_MARKER)
            {
                return Err(invalid_hunk(
                    format!(
                        "Expected update hunk to start with a @@ context marker, got: '{line}'"
                    ),
                    line_number,
                ));
            }
        }
        if chunks.is_empty()
            && move_path.is_none()
            && let Some(move_to_path) = update_line.strip_prefix(MOVE_TO_MARKER)
        {
            *move_path = Some(move_to_path.to_string());
            self.mode = Mode::UpdateFile { hunk_line_number };
            return Ok(());
        }
        if (update_line == EMPTY_CHANGE_CONTEXT_MARKER
            || update_line.starts_with(CHANGE_CONTEXT_MARKER))
            && chunks
                .last()
                .is_some_and(|chunk| chunk.old_lines.is_empty() && chunk.new_lines.is_empty())
        {
            return Err(unexpected_update_line(line, line_number));
        }
        // Every accepted body line is part of the hunk's own diff text.
        let keep = |diff: &mut String| {
            diff.push_str(line);
            diff.push('\n');
        };
        if update_line == EMPTY_CHANGE_CONTEXT_MARKER {
            chunks.push(Chunk::default());
            keep(diff);
            self.mode = Mode::UpdateFile { hunk_line_number };
            return Ok(());
        }
        if let Some(change_context) = update_line.strip_prefix(CHANGE_CONTEXT_MARKER) {
            chunks.push(Chunk {
                change_context: Some(change_context.to_string()),
                ..Chunk::default()
            });
            keep(diff);
            self.mode = Mode::UpdateFile { hunk_line_number };
            return Ok(());
        }
        if update_line == EOF_MARKER {
            if chunks
                .last()
                .is_some_and(|chunk| chunk.old_lines.is_empty() && chunk.new_lines.is_empty())
            {
                return Err(invalid_hunk(
                    "Update hunk does not contain any lines".into(),
                    line_number,
                ));
            }
            if let Some(chunk) = chunks.last_mut() {
                chunk.is_end_of_file = true;
            }
            keep(diff);
            self.mode = Mode::UpdateFile { hunk_line_number };
            return Ok(());
        }
        if line.is_empty() {
            if chunks.is_empty() {
                chunks.push(Chunk::default());
            }
            if let Some(chunk) = chunks.last_mut() {
                chunk.old_lines.push(String::new());
                chunk.new_lines.push(String::new());
            }
            keep(diff);
            self.mode = Mode::UpdateFile { hunk_line_number };
            return Ok(());
        }
        if let Some(context) = line.strip_prefix(' ') {
            if chunks.is_empty() {
                chunks.push(Chunk::default());
            }
            if let Some(chunk) = chunks.last_mut() {
                chunk.old_lines.push(context.to_string());
                chunk.new_lines.push(context.to_string());
            }
            keep(diff);
            self.mode = Mode::UpdateFile { hunk_line_number };
            return Ok(());
        }
        if let Some(line_to_add) = line.strip_prefix('+') {
            if chunks.is_empty() {
                chunks.push(Chunk::default());
            }
            if let Some(chunk) = chunks.last_mut() {
                chunk.new_lines.push(line_to_add.to_string());
            }
            added.push(line_to_add.to_string());
            keep(diff);
            self.mode = Mode::UpdateFile { hunk_line_number };
            return Ok(());
        }
        if let Some(line_to_remove) = line.strip_prefix('-') {
            if chunks.is_empty() {
                chunks.push(Chunk::default());
            }
            if let Some(chunk) = chunks.last_mut() {
                chunk.old_lines.push(line_to_remove.to_string());
            }
            removed.push(line_to_remove.to_string());
            keep(diff);
            self.mode = Mode::UpdateFile { hunk_line_number };
            return Ok(());
        }
        if chunks
            .last()
            .is_some_and(|chunk| !chunk.old_lines.is_empty() || !chunk.new_lines.is_empty())
        {
            return Err(invalid_hunk(
                format!("Expected update hunk to start with a @@ context marker, got: '{line}'"),
                line_number,
            ));
        }
        Err(unexpected_update_line(line, line_number))
    }
}

/// The lines of a V4A operation body (the native `apply_patch_call`
/// `operation.diff`) that start with `prefix`, without it, each ending in a
/// newline.
pub fn prefixed_lines(diff: &str, prefix: char) -> String {
    diff.lines()
        .filter_map(|line| line.strip_prefix(prefix))
        .fold(String::new(), |mut text, line| {
            text.push_str(line);
            text.push('\n');
            text
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update(path: &str, removed: &[&str], added: &[&str]) -> (String, Vec<String>, Vec<String>) {
        (
            path.to_string(),
            removed.iter().map(|line| line.to_string()).collect(),
            added.iter().map(|line| line.to_string()).collect(),
        )
    }

    fn summary(hunks: &[Hunk]) -> Vec<(String, Vec<String>, Vec<String>)> {
        hunks
            .iter()
            .map(|hunk| match hunk {
                Hunk::Add { path, contents, .. } => (
                    format!("add {path}"),
                    Vec::new(),
                    contents.lines().map(String::from).collect(),
                ),
                Hunk::Delete { path } => (format!("delete {path}"), Vec::new(), Vec::new()),
                Hunk::Update {
                    path,
                    move_path,
                    removed,
                    added,
                    ..
                } => (
                    match move_path {
                        Some(to) => format!("update {path} -> {to}"),
                        None => format!("update {path}"),
                    },
                    removed.clone(),
                    added.clone(),
                ),
            })
            .collect()
    }

    /// Codex `test_parse_patch`: boundaries, multi-operation patches, moves.
    #[test]
    fn parses_the_codex_reference_cases() {
        assert!(parse_patch("bad").unwrap_err().contains("*** Begin Patch"));
        assert!(
            parse_patch("*** Begin Patch\nbad")
                .unwrap_err()
                .contains("*** End Patch")
        );
        assert_eq!(
            summary(
                &parse_patch("*** Begin Patch \n*** Add File: foo\n+hi\n *** End Patch").unwrap()
            ),
            vec![update("add foo", &[], &["hi"])]
        );
        assert_eq!(
            parse_patch("*** Begin Patch\n*** Update File: test.py\n*** End Patch").unwrap_err(),
            "invalid hunk at line 2, Update file hunk for path 'test.py' is empty"
        );
        assert_eq!(
            parse_patch("*** Begin Patch\n*** End Patch").unwrap(),
            Vec::new()
        );
        let hunks = parse_patch(
            "*** Begin Patch\n*** Add File: path/add.py\n+abc\n+def\n*** Delete File: path/delete.py\n\
             *** Update File: path/update.py\n*** Move to: path/update2.py\n@@ def f():\n-    pass\n\
             +    return 123\n*** End Patch",
        )
        .unwrap();
        assert_eq!(
            summary(&hunks),
            vec![
                update("add path/add.py", &[], &["abc", "def"]),
                update("delete path/delete.py", &[], &[]),
                update(
                    "update path/update.py -> path/update2.py",
                    &["    pass"],
                    &["    return 123"]
                ),
            ]
        );
        let Hunk::Update { diff, chunks, .. } = &hunks[2] else {
            panic!("update hunk")
        };
        assert_eq!(diff, "@@ def f():\n-    pass\n+    return 123\n");
        assert_eq!(chunks[0].change_context.as_deref(), Some("def f():"));
        // An update followed by another hunk.
        assert_eq!(
            summary(
                &parse_patch(
                    "*** Begin Patch\n*** Update File: file.py\n@@\n+line\n*** Add File: other.py\n+content\n*** End Patch"
                )
                .unwrap()
            ),
            vec![
                update("update file.py", &[], &["line"]),
                update("add other.py", &[], &["content"]),
            ]
        );
    }

    /// Codex lenient mode: a heredoc wrapper, `*** End of File`, CRLF, an
    /// environment ID, multi-chunk updates and whitespace-padded markers.
    #[test]
    fn accepts_what_codex_accepts_leniently() {
        let patch = "*** Begin Patch\n*** Update File: a.txt\n@@\n-x\n+y\n*** End Patch";
        for wrapped in [
            format!("<<EOF\n{patch}\nEOF\n"),
            format!("<<'EOF'\n{patch}\nEOF\n"),
            format!("<<\"EOF\"\n{patch}\nEOF\n"),
        ] {
            assert_eq!(
                summary(&parse_patch(&wrapped).unwrap()),
                vec![update("update a.txt", &["x"], &["y"])]
            );
        }
        assert!(parse_patch(&format!("<<\"EOF'\n{patch}\nEOF\n")).is_err());
        assert!(parse_patch(&format!("<<EOF\n{patch}\n")).is_err());

        let eof = parse_patch(
            "*** Begin Patch\n*** Update File: b.txt\n@@\n last\n-old\n+new\n*** End of File\n*** End Patch",
        )
        .unwrap();
        let Hunk::Update { chunks, .. } = &eof[0] else {
            panic!("update")
        };
        assert!(chunks[0].is_end_of_file);

        let crlf =
            "*** Begin Patch\r\n*** Update File: c.txt\r\n@@\r\n-a\r\n+b\r\n*** End Patch\r\n";
        assert_eq!(
            summary(&parse_patch(crlf).unwrap()),
            vec![update("update c.txt", &["a"], &["b"])]
        );

        let env = "*** Begin Patch\n*** Environment ID: mwmarker-env\n*** Add File: d.txt\n+d\n*** End Patch";
        assert_eq!(summary(&parse_patch(env).unwrap()).len(), 1);
        assert!(
            parse_patch(
                "*** Begin Patch\n*** Environment ID: a\n*** Environment ID: b\n*** Add File: d\n+d\n*** End Patch"
            )
            .is_err()
        );

        let multi = parse_patch(
            "*** Begin Patch\n*** Update File: e.rs\n@@ fn one()\n-a\n+b\n@@ fn two()\n context\n-c\n+d\n\n*** End Patch",
        )
        .unwrap();
        let Hunk::Update { chunks, .. } = &multi[0] else {
            panic!("update")
        };
        assert_eq!(chunks.len(), 2);
        assert_eq!(
            summary(&multi),
            vec![update("update e.rs", &["a", "c"], &["b", "d"])]
        );

        assert_eq!(
            summary(
                &parse_patch("  *** Begin Patch  \n  *** Delete File: f.txt  \n  *** End Patch  ")
                    .unwrap()
            ),
            vec![update("delete f.txt", &[], &[])]
        );
    }

    /// Codex rejects these at parse time, and so does the port.
    #[test]
    fn rejects_what_codex_rejects() {
        for (patch, error) in [
            (
                "*** Begin Patch\n*** Frobnicate File: x\n*** End Patch",
                "is not a valid hunk header",
            ),
            (
                "*** Begin Patch\n*** Update File: x\n@@\n*** End Patch",
                "Update hunk does not contain any lines",
            ),
            (
                "*** Begin Patch\n*** Add File: x\nno plus\n*** End Patch",
                "is not a valid hunk header",
            ),
            (
                "*** Begin Patch\n*** Update File: x\n@@\n-a\n+b\n*** End of File\n+late\n*** End Patch",
                "Expected update hunk to start with a @@ context marker",
            ),
            ("*** Begin Patch\n*** Add File: x\n+a\n", "*** End Patch"),
        ] {
            let rejected = parse_patch(patch).unwrap_err();
            assert!(rejected.contains(error), "{patch:?}: {rejected}");
        }
    }

    #[test]
    fn prefixed_lines_keep_only_their_prefix() {
        let diff = "@@ ctx\n context\n-old one\n+new one\n+new two\n";
        assert_eq!(prefixed_lines(diff, '+'), "new one\nnew two\n");
        assert_eq!(prefixed_lines(diff, '-'), "old one\n");
        assert_eq!(prefixed_lines("", '+'), "");
    }

    /// m10 corpus run: every patch in `MW_V4A_CORPUS_DIR` (`*.patch`) is
    /// parsed; the verdicts go to `MW_V4A_CORPUS_OUT` as JSON lines
    /// `{"file", "ok", "hunks"|"error"}`. Never prints patch text.
    #[test]
    #[ignore = "m10 corpus run; needs MW_V4A_CORPUS_DIR and MW_V4A_CORPUS_OUT"]
    fn v4a_corpus_run() {
        use std::io::Write;
        let dir = std::env::var("MW_V4A_CORPUS_DIR").expect("MW_V4A_CORPUS_DIR");
        let out = std::env::var("MW_V4A_CORPUS_OUT").expect("MW_V4A_CORPUS_OUT");
        let mut writer = std::io::BufWriter::new(std::fs::File::create(out).expect("corpus out"));
        let mut entries = std::fs::read_dir(dir)
            .expect("corpus dir")
            .map(|entry| entry.expect("corpus entry").path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "patch"))
            .collect::<Vec<_>>();
        entries.sort();
        for path in entries {
            let text = std::fs::read_to_string(&path).expect("corpus patch");
            let file = path.file_name().unwrap().to_string_lossy().into_owned();
            let line = match parse_patch(&text) {
                Ok(hunks) => serde_json::json!({"file": file, "ok": true, "hunks": hunks.len()}),
                Err(error) => serde_json::json!({"file": file, "ok": false,
                    "error": error.lines().next().unwrap_or_default().chars().take(160).collect::<String>()}),
            };
            writeln!(writer, "{line}").expect("corpus write");
        }
    }
}
