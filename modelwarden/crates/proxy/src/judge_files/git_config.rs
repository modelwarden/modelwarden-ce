//! Round 3, the configured-files table (review #15580/#15585, review #15582): a
//! hand parser for a git config file that keeps only the keys that run a
//! program. The shown text is built from the parsed keys, never by filtering
//! the file's lines, and anything the parser cannot classify fails closed:
//! the file is then "present, not parsed" and none of it is shown.

/// What a git config file holds, as far as the table shows it.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct GitConfig {
    /// `section[.subsection].key = value`, the allow-listed keys only,
    /// duplicates dropped, in file order.
    pub(super) shown: Vec<String>,
    /// It sets `core.hooksPath`, so `.git/hooks` may not be what runs.
    pub(super) hooks_path: bool,
    /// It includes another file (`include.path`, `includeIf.*.path`), which
    /// the table does not follow.
    pub(super) includes: bool,
    /// Entries of other keys, counted and never shown.
    pub(super) other: usize,
}

const MAX_SHOWN: usize = 64;

/// Parses a git config file, or says why it is left unparsed.
pub(super) fn parse(text: &str) -> Result<GitConfig, &'static str> {
    let mut config = GitConfig::default();
    let mut section: Option<(String, Option<String>)> = None;
    for raw in text.lines() {
        let mut line = raw.trim_start();
        if let Some(header) = line.strip_prefix('[') {
            let (parsed, rest) = parse_header(header)?;
            section = Some(parsed);
            line = rest.trim_start();
        }
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        let Some((name, sub)) = &section else {
            return Err("an entry before any section");
        };
        let (key, value) = parse_entry(line)?;
        let shown = match (name.as_str(), sub.as_deref(), key.as_str()) {
            (
                "core",
                None,
                "fsmonitor" | "pager" | "editor" | "sshcommand" | "hookspath" | "askpass"
                | "gitproxy",
            )
            | ("sequence", None, "editor")
            | ("diff", Some(_), "textconv" | "command")
            | ("diff", None, "external")
            | ("merge", Some(_), "driver")
            | ("gpg", _, "program")
            | ("filter", Some(_), "clean" | "smudge" | "process")
            | ("credential", None, "helper")
            | ("include", None, "path")
            | ("includeif", Some(_), "path") => true,
            ("alias", None, _) => value.trim_start().starts_with('!'),
            _ => false,
        };
        config.hooks_path |= name == "core" && key == "hookspath";
        config.includes |= matches!(name.as_str(), "include" | "includeif");
        if !shown {
            config.other += 1;
            continue;
        }
        // An include is shown by its path only, never its condition.
        let line = match sub {
            Some(sub) if name != "includeif" => format!("{name}.{sub}.{key} = {value}"),
            _ => format!("{name}.{key} = {value}"),
        };
        if !config.shown.contains(&line) && config.shown.len() < MAX_SHOWN {
            config.shown.push(line);
        }
    }
    Ok(config)
}

/// `section]`, `section "subsection"]` or `section.subsection]`, and what
/// follows the `]` on that line.
fn parse_header(text: &str) -> Result<((String, Option<String>), &str), &'static str> {
    let name_end = text
        .find([']', '"', ' ', '\t'])
        .ok_or("a section header without `]`")?;
    let name = &text[..name_end];
    if name.is_empty()
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.'))
    {
        return Err("a section name git would not accept");
    }
    let rest = text[name_end..].trim_start();
    if let Some(quoted) = rest.strip_prefix('"') {
        if name.contains('.') {
            return Err("a section header of two forms");
        }
        let mut sub = String::new();
        let mut chars = quoted.char_indices();
        while let Some((at, ch)) = chars.next() {
            match ch {
                '"' => {
                    let after = quoted[at + 1..]
                        .strip_prefix(']')
                        .ok_or("a subsection not closed by `\"]`")?;
                    return Ok(((name.to_ascii_lowercase(), Some(sub)), after));
                }
                '\\' => sub.push(chars.next().ok_or("an escape at the end of a header")?.1),
                _ => sub.push(ch),
            }
        }
        return Err("an unbalanced quote in a section header");
    }
    let after = rest
        .strip_prefix(']')
        .ok_or("a section header git would not accept")?;
    let lower = name.to_ascii_lowercase();
    Ok(match lower.split_once('.') {
        Some((section, sub)) => ((section.to_string(), Some(sub.to_string())), after),
        None => ((lower, None), after),
    })
}

/// `key`, `key = value`, with git's quoting and escapes. A value continued
/// on the next line is not parsed.
fn parse_entry(line: &str) -> Result<(String, String), &'static str> {
    let key_end = line
        .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '-'))
        .unwrap_or(line.len());
    let key = &line[..key_end];
    if !key.starts_with(|ch: char| ch.is_ascii_alphabetic()) {
        return Err("an entry name git would not accept");
    }
    let rest = line[key_end..].trim_start();
    if rest.is_empty() || rest.starts_with(['#', ';']) {
        return Ok((key.to_ascii_lowercase(), "true".to_string()));
    }
    let raw = rest.strip_prefix('=').ok_or("an entry without `=`")?;
    let mut value = String::new();
    let mut quoted = false;
    let mut chars = raw.trim_start().chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => quoted = !quoted,
            '\\' => match chars.next() {
                Some('n') => value.push('\n'),
                Some('t') => value.push('\t'),
                Some('b') => value.push('\u{8}'),
                Some(ch @ ('"' | '\\')) => value.push(ch),
                Some(_) => return Err("an escape git would not accept"),
                None => return Err("a value continued on the next line"),
            },
            '#' | ';' if !quoted => break,
            _ => value.push(ch),
        }
    }
    if quoted {
        return Err("an unbalanced quote in a value");
    }
    Ok((key.to_ascii_lowercase(), value.trim_end().to_string()))
}
