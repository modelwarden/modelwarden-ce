//! review #19707 round 5 (review #19926 finding 1, review #19932, #19935): the
//! judge's cut file text with the nested field overlay. Master's contract is
//! written out here, apart from the code: the text's lines joined with `\n`,
//! at most `FileReadBounds::DEFAULT.max_lines` (800) of them, then at most
//! `FileReadBounds::DEFAULT.max_bytes` (32,768) bytes at a character boundary,
//! and whether anything was cut. The overlay keeps that text and flag, masking
//! only its tokens inside it, a token the cut runs through up to the cut.

use super::executed::bounded_overlay;

const DEFAULT_LINES: usize = mw_wrapper::file_inspect::FileReadBounds::DEFAULT
    .max_lines
    .expect("default line bound");
const DEFAULT_BYTES: usize = mw_wrapper::file_inspect::FileReadBounds::DEFAULT.max_bytes;

/// Master's shown text and cut flag, from the contract above.
fn master(text: &str) -> (String, bool) {
    let lines: Vec<&str> = text.lines().collect();
    let mut shown = lines[..lines.len().min(DEFAULT_LINES)].join("\n");
    let mut cut = lines.len() > DEFAULT_LINES;
    if shown.len() > DEFAULT_BYTES {
        let mut end = DEFAULT_BYTES;
        while !shown.is_char_boundary(end) {
            end -= 1;
        }
        shown.truncate(end);
        cut = true;
    }
    (shown, cut)
}

fn launch() -> Vec<String> {
    vec!["launch_code".to_owned()]
}

/// `fill` bytes of comment lines, then `tail`.
fn filled(fill: usize, tail: &str) -> String {
    let mut text = String::new();
    while fill - text.len() > 128 {
        text.push_str(&format!("# {}\n", "f".repeat(61)));
    }
    let last = fill - text.len() - 1;
    text.push_str(&format!("#{}\n", "g".repeat(last - 1)));
    assert_eq!(text.len(), fill);
    text.push_str(tail);
    text
}

/// With no keys, or with keys and no nested candidate, the text and the flag
/// are master's, byte for byte: CRLF and LF endings, a final newline, more
/// than `DEFAULT_LINES`, more than `DEFAULT_BYTES`, a character across the cut, a
/// top-level field master masks.
#[test]
fn with_no_keys_or_no_candidate_the_text_and_flag_are_masters() {
    let many: String = (0..DEFAULT_LINES + 50)
        .map(|n| format!("echo line {n}\r\n"))
        .collect();
    let long = filled(DEFAULT_BYTES - 2, "€€ tail");
    let nested = filled(DEFAULT_BYTES - 192, "opt=launch_code=ab x\nmore");
    for text in [
        "",
        "one line",
        "a\r\nb\r\n",
        "launch_code=<redacted> plain\n",
        many.as_str(),
        long.as_str(),
    ] {
        for keys in [Vec::new(), launch()] {
            assert_eq!(bounded_overlay(text, &keys), master(text), "{keys:?}");
        }
    }
    assert_eq!(bounded_overlay(&nested, &[]), master(&nested));
    assert_eq!(master(&long).0.len(), DEFAULT_BYTES - 2);
    assert!(master(&long).1);
}

/// A field whose closing quote lies past the cut is still read whole: its
/// nested token before the cut is masked, every other kept byte and the flag
/// are master's, and the text is longer than the cap.
#[test]
fn a_field_whose_closing_quote_lies_past_the_cut_is_still_nested() {
    let line = "cmd=\"x launch_code=ab yyyyyyyyyy\"";
    let at = line.find("ab").unwrap();
    let text = filled(DEFAULT_BYTES - at - 6, &format!("{line}\nafter"));
    let (shown, cut) = master(&text);
    assert!(cut);
    assert!(
        shown.ends_with("launch_code=ab yyy"),
        "{}",
        &shown[DEFAULT_BYTES - 42..]
    );
    let (out, flag) = bounded_overlay(&text, &launch());
    assert!(flag);
    assert_eq!(
        out,
        shown.replacen("launch_code=ab yyy", "launch_code=<redacted> yyy", 1)
    );
    assert_eq!(out.len(), DEFAULT_BYTES + 8);
}

/// A token the cut runs through is masked up to the cut, with CRLF lines
/// before it (joined as master joins them), and in a bare owner.
#[test]
fn a_token_the_cut_runs_through_is_masked_up_to_the_cut() {
    for (line, kept) in [
        (
            "cmd=\"x launch_code=abcdefgh y\"",
            "cmd=\"x launch_code=abc",
        ),
        ("opt=launch_code=abcdefgh x", "opt=launch_code=abc"),
    ] {
        let at = line.find("abcdefgh").unwrap();
        let crlf: String = (0..10).map(|n| format!("echo {n}\r\n")).collect();
        let head = crlf.replace("\r\n", "\n");
        let text = format!(
            "{crlf}{}",
            filled(
                DEFAULT_BYTES - head.len() - at - 3,
                &format!("{line}\nafter")
            )
        );
        let (shown, cut) = master(&text);
        assert!(cut);
        assert!(shown.ends_with(kept), "{line}");
        let (out, flag) = bounded_overlay(&text, &launch());
        assert!(flag);
        assert_eq!(
            out,
            format!("{}<redacted>", &shown[..DEFAULT_BYTES - 3]),
            "{line}"
        );
    }
}

/// A line the `DEFAULT_LINES` cut drops is not shown, and a nested token on the
/// last shown line is masked; the flag is master's.
#[test]
fn the_line_cut_keeps_masters_lines() {
    let mut text: String = (0..DEFAULT_LINES - 1)
        .map(|n| format!("echo {n}\n"))
        .collect();
    text.push_str("opt=launch_code=ab x\nopt=launch_code=cd x\n");
    let (shown, cut) = master(&text);
    assert!(cut);
    assert!(shown.ends_with("opt=launch_code=ab x"));
    let (out, flag) = bounded_overlay(&text, &launch());
    assert!(flag);
    assert_eq!(
        out,
        shown.replacen("launch_code=ab", "launch_code=<redacted>", 1)
    );
}
