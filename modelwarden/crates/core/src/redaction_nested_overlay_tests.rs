//! review #19707 round 4: the nested field overlay's acceptance rows and oracles
//! (design `redaction-19707-r4-design.md`, part 4; review #19917 called the
//! table complete at dossier `32bcae1f`). Each row asserts the exact output of
//! both text paths, next to master's output for the same input.

use super::*;

fn keys(list: &[&str]) -> Vec<String> {
    list.iter().map(|key| (*key).to_owned()).collect()
}

fn launch() -> Vec<String> {
    keys(&["launch_code"])
}

/// The tip's two text paths: (Mask, Keep).
fn tip(input: &str, keys: &[String]) -> (String, String) {
    (
        redact_text_with_keys(input, keys),
        redact_file_text_with_keys(input, keys),
    )
}

/// Master's two text paths (the overlay's inputs).
fn master(input: &str, keys: &[String]) -> (String, String) {
    (
        redact_text_with_keys_base(input, keys),
        redact_file_text_with_keys_base(input, keys),
    )
}

/// O2 (review #19893), independent of the overlay's own splice: every byte
/// outside the accepted tokens equals master's, each accepted token holds no
/// quote, white space, backslash, separator, `,}]` or shell operator, and each
/// accepted field's ranges are in order inside the text.
fn frameless(base: &str, out: &str, keys: &[String]) {
    let context = RedactionContext::new(keys);
    let accepted: Vec<_> = nested_decisions(base, &context)
        .into_iter()
        .filter_map(|decision| decision.outcome.ok().map(|token| (decision.field, token)))
        .collect();
    let mut rebuilt = String::new();
    let mut copied = 0;
    for (field, token) in &accepted {
        assert_eq!(field.name.end, field.separator.start, "{base:?}: {field:?}");
        assert_eq!(
            field.separator.end, field.value.start,
            "{base:?}: {field:?}"
        );
        assert!(field.value.start <= token.start && token.end <= field.value.end);
        assert!(copied <= token.start, "{base:?}: accepted tokens overlap");
        let bytes = &base[token.clone()];
        assert!(
            !bytes.is_empty()
                && bytes
                    .chars()
                    .all(|c| { !c.is_whitespace() && !"\"'\\;&|<>,}]=:".contains(c) }),
            "{base:?}: an accepted token holds a delimiter: {bytes:?}"
        );
        rebuilt.push_str(&base[copied..token.start]);
        rebuilt.push_str(MASK);
        copied = token.end;
    }
    rebuilt.push_str(&base[copied..]);
    if keys.is_empty() || !has_field_syntax(base) {
        assert_eq!(out, base);
    } else {
        assert_eq!(out, rebuilt, "{base:?}: bytes outside the tokens changed");
    }
}

/// A row: both paths give `expected`, and O2 holds on each.
#[track_caller]
fn row(input: &str, keys: &[String], expected: &str) {
    let (mask, keep) = tip(input, keys);
    let (base_mask, base_keep) = master(input, keys);
    assert_eq!(mask, expected, "Mask, {input:?}");
    assert_eq!(keep, expected, "Keep, {input:?}");
    frameless(&base_mask, &mask, keys);
    frameless(&base_keep, &keep, keys);
}

/// A masked row: as [`row`], and master's own output leaves the token visible
/// (so the overlay did the work: a positive control).
#[track_caller]
fn masked(input: &str, keys: &[String], expected: &str) {
    let (base_mask, base_keep) = master(input, keys);
    assert_eq!(
        base_mask, input,
        "master masks nothing here, Mask: {input:?}"
    );
    assert_eq!(
        base_keep, input,
        "master masks nothing here, Keep: {input:?}"
    );
    assert_ne!(expected, input);
    row(input, keys, expected);
}

/// A row the base pass masks by itself since R3-names 1b (review #27284): a name
/// in the other quote kind inside a string is read there, so these rows, once
/// the overlay's positive controls, are masked before the overlay runs. Both
/// paths of the base and of the tip give `expected`.
#[track_caller]
fn masked_by_base(input: &str, keys: &[String], expected: &str) {
    let (base_mask, base_keep) = master(input, keys);
    assert_eq!(base_mask, expected, "base, Mask: {input:?}");
    assert_eq!(base_keep, expected, "base, Keep: {input:?}");
    row(input, keys, expected);
}

/// A row equal to master on both paths.
#[track_caller]
fn as_master(input: &str, keys: &[String]) {
    let (mask, keep) = tip(input, keys);
    let (base_mask, base_keep) = master(input, keys);
    assert_eq!(mask, base_mask, "Mask, {input:?}");
    assert_eq!(keep, base_keep, "Keep, {input:?}");
}

/// The decision for the sensitive field whose name starts at the only
/// occurrence of `name` in master's Mask output.
#[track_caller]
fn decision(input: &str, keys: &[String], name: &str) -> NestedDecision {
    let base = redact_text_with_keys_base(input, keys);
    assert_eq!(base.matches(name).count(), 1, "{name:?} once in {base:?}");
    let at = base.find(name).unwrap();
    nested_decisions(&base, &RedactionContext::new(keys))
        .into_iter()
        .find(|decision| decision.field.name.start == at)
        .unwrap_or_else(|| panic!("no decision for {name:?} in {base:?}"))
}

/// The span of the only occurrence of `text` in master's Mask output.
fn span_of(input: &str, keys: &[String], text: &str) -> std::ops::Range<usize> {
    let base = redact_text_with_keys_base(input, keys);
    assert_eq!(base.matches(text).count(), 1, "{text:?} once in {base:?}");
    let at = base.find(text).unwrap();
    at..at + text.len()
}

/// A skip row: the output is master's on both paths, and the named field's
/// recorded reason is `skip`.
#[track_caller]
fn skipped(input: &str, keys: &[String], name: &str, skip: NestedSkip) {
    as_master(input, keys);
    assert_eq!(decision(input, keys, name).outcome, Err(skip), "{input:?}");
}

/// An ownership skip with its accepted twin (review #19906, #19910): the twin
/// differs only in the foreign owner, and its candidate is masked.
#[track_caller]
fn ownership_twin(skip: &str, owner: &str, twin: &str, twin_expected: &str, name: &str) {
    let keys = launch();
    skipped(
        skip,
        &keys,
        name,
        NestedSkip::Overlap(span_of(skip, &keys, owner)),
    );
    assert!(decision(twin, &keys, name).outcome.is_ok(), "twin {twin:?}");
    row(twin, &keys, twin_expected);
}

// ---- Items 1 and 4: both ends of a quoted frame; the quoted child value ----

#[test]
fn item_1_a_token_next_to_either_end_of_a_quoted_frame_is_masked_inside_it() {
    let keys = launch();
    for (open, close) in [("cmd=\"", "\""), ("cmd='", "'")] {
        masked(
            &format!("{open}launch_code=ab tail{close} after"),
            &keys,
            &format!("{open}launch_code=<redacted> tail{close} after"),
        );
        masked(
            &format!("{open}head launch_code=ab{close} after"),
            &keys,
            &format!("{open}head launch_code=<redacted>{close} after"),
        );
    }
    for (open, close) in [("--opt \"", "\""), ("--opt '", "'")] {
        masked(
            &format!("{open}--launch_code ab tail{close} x"),
            &keys,
            &format!("{open}--launch_code <redacted> tail{close} x"),
        );
        masked(
            &format!("{open}head --launch_code ab{close} x"),
            &keys,
            &format!("{open}head --launch_code <redacted>{close} x"),
        );
    }
    masked_by_base(
        "{\"o\": \"x 'launch_code': ab\", \"p\": 1}",
        &keys,
        "{\"o\": \"x 'launch_code': <redacted>\", \"p\": 1}",
    );
}

#[test]
fn item_4_quoted_child_values_keep_their_quotes_and_never_borrow_foreign_ones() {
    let keys = launch();
    masked(
        "cmd=\"launch_code='ab' tail\"",
        &keys,
        "cmd=\"launch_code='<redacted>' tail\"",
    );
    masked(
        "cmd='launch_code=\"ab\"' tail",
        &keys,
        "cmd='launch_code=\"<redacted>\"' tail",
    );
    // A child closing on the last interior byte.
    masked(
        "cmd=\"x launch_code='ab'\"",
        &keys,
        "cmd=\"x launch_code='<redacted>'\"",
    );
    // A quoted value whose inner text is not a token: master's output.
    skipped(
        "cmd=\"launch_code='a b' tail\"",
        &keys,
        "launch_code",
        NestedSkip::NotToken,
    );
}

/// Item 4 (review #19926 finding 4): a "pair" made of foreign bytes. The
/// candidate's value reads as `'ab'`, a token ending a word, but its opening
/// quote is the closing quote of an argument's value: an ownership rejection
/// naming that argument. The twin's quotes are its own.
#[test]
fn item_4_a_pair_made_of_foreign_bytes_with_its_accepted_twin() {
    ownership_twin(
        "cmd=\"--k 'x launch_code='ab' z\"",
        "--k 'x launch_code='",
        "cmd=\"--k x launch_code='ab' z\"",
        "cmd=\"--k x launch_code='<redacted>' z\"",
        "launch_code",
    );
}

// ---- Items 2, 3 and 5: name, separator and bare-value ownership ----

#[test]
fn item_2_name_ownership_with_accepted_twins() {
    // A quoted-name header whose quotes may be a foreign value's delimiters, inside
    // a valid kept owner, and its twin whose quotes are its own: the base pass reads
    // a name in the other quote kind inside a string (R3-names 1b, review #27284), so
    // it masks both itself. The skip row reads either way, so it fails closed.
    let keys = launch();
    masked_by_base(
        "\"o\": \"k='launch_code': ab,\" x",
        &keys,
        "\"o\": \"k='launch_code': <redacted>,\" x",
    );
    masked_by_base(
        "\"o\": \"k=v 'launch_code': ab,\" x",
        &keys,
        "\"o\": \"k=v 'launch_code': <redacted>,\" x",
    );
    // Adjacent same-name and different-name kept fields stay byte for byte.
    masked(
        "cmd=\"a=1 launch_code=ab launch_code_x=q b=2\"",
        &keys,
        "cmd=\"a=1 launch_code=<redacted> launch_code_x=<redacted> b=2\"",
    );
}

#[test]
fn item_3_separator_ownership_with_accepted_twins() {
    let keys = launch();
    masked(
        "cmd=\"launch_code = ab\"",
        &keys,
        "cmd=\"launch_code = <redacted>\"",
    );
    masked(
        "cmd=\"launch_code: ab\"",
        &keys,
        "cmd=\"launch_code: <redacted>\"",
    );
    masked(
        "cmd=\"launch_code=ab\"",
        &keys,
        "cmd=\"launch_code=<redacted>\"",
    );
    masked(
        "--opt \"--launch_code   ab\" z",
        &keys,
        "--opt \"--launch_code   <redacted>\" z",
    );
    // A separator ending at the enclosing boundary: no value there; its twin
    // with a value is masked.
    as_master("cmd=\"x launch_code=\" y=1", &keys);
    masked(
        "cmd=\"x launch_code=v\" y=1",
        &keys,
        "cmd=\"x launch_code=<redacted>\" y=1",
    );
    // An independent following field is kept byte for byte.
    masked(
        "cmd=\"launch_code=ab next=cd\"",
        &keys,
        "cmd=\"launch_code=<redacted> next=cd\"",
    );
}

/// Item 3 (review #19926 finding 4): a separator borrowing a foreign field's
/// bytes. The candidate (an assignment, a token ending a word, inside a kept
/// owner) has its name and `=` inside an argument's value: an ownership
/// rejection naming that argument. The twin differs only in that argument.
#[test]
fn item_3_a_borrowed_separator_with_its_accepted_twin() {
    ownership_twin(
        "cmd=\"--k launch_code= ab\"",
        "--k launch_code=",
        "cmd=\"--k v launch_code= ab\"",
        "cmd=\"--k v launch_code= <redacted>\"",
        "launch_code",
    );
}

#[test]
fn item_5_bare_child_values() {
    let keys = launch();
    // Bare nesting: the child inside a bare value.
    masked(
        "opt=launch_code=ab x",
        &keys,
        "opt=launch_code=<redacted> x",
    );
    // A child ending before, at and after each bare terminator: a run that
    // stops at a shell operator stops inside a word, so the field is skipped
    // whole; one that ends at White_Space, `,`, `}`, `]` or the enclosing
    // value's own closing quote ends a word.
    skipped(
        "cmd=\"launch_code=ab;x\"",
        &keys,
        "launch_code",
        NestedSkip::WordContinues,
    );
    masked(
        "cmd=\"launch_code=ab ;x\"",
        &keys,
        "cmd=\"launch_code=<redacted> ;x\"",
    );
    masked_by_base(
        "{\"o\": \"'launch_code': ab,\"}",
        &keys,
        "{\"o\": \"'launch_code': <redacted>,\"}",
    );
    masked_by_base(
        "{\"o\": \"'launch_code': ab}x\"}",
        &keys,
        "{\"o\": \"'launch_code': <redacted>}x\"}",
    );
    // An assignment's run holds `}`, so `ab}x` is no token there.
    skipped(
        "{\"o\": \"opt=launch_code=ab}x\"}",
        &keys,
        "launch_code",
        NestedSkip::NotToken,
    );
    // review #19895's original shape, a foreign opener inside the proposed mask:
    // the quote makes the value no token, a lexical rejection, master's output.
    skipped(
        "cmd=\"'k':x'launch_code':ab\" tail",
        &keys,
        "'launch_code'",
        NestedSkip::NotToken,
    );
    // A true child-owned value, including text resembling another field's.
    masked(
        "cmd=\"launch_code=ab-cd.ef tail\"",
        &keys,
        "cmd=\"launch_code=<redacted> tail\"",
    );
}

#[test]
fn item_5_ownership_rejection_with_its_accepted_twin() {
    // An eligible whole span (a token, inside a valid kept owner) partially
    // overlapping an independent field: skipped, with the field named.
    ownership_twin(
        "cmd=\"launch_code=ab--cd x\" z",
        "--cd x",
        "cmd=\"launch_code=ab-cd x\" z",
        "cmd=\"launch_code=<redacted> x\" z",
        "launch_code=",
    );
}

// ---- Item 6: empty, blank, unclosed ----

#[test]
fn item_6_empty_blank_and_unclosed_values() {
    let keys = launch();
    // A separator then white space reads the next run as the value, as master's
    // pattern does; a separator at the enclosing end reads none.
    masked(
        "cmd=\"launch_code= x\"",
        &keys,
        "cmd=\"launch_code= <redacted>\"",
    );
    as_master("cmd=\"x launch_code=\" z", &keys);
    skipped(
        "cmd='x launch_code=\"\" y'",
        &keys,
        "launch_code",
        NestedSkip::NotToken,
    );
    skipped(
        "cmd=\"x launch_code='' y\"",
        &keys,
        "launch_code",
        NestedSkip::NotToken,
    );
    skipped(
        "cmd=\"x launch_code='  ' y\"",
        &keys,
        "launch_code",
        NestedSkip::NotToken,
    );
    // A lone foreign quote and an unmatched opener.
    as_master("cmd=\"x launch_code='ab y\"", &keys);
    skipped(
        "cmd=\"x launch_code=ab' y\"",
        &keys,
        "launch_code",
        NestedSkip::WordContinues,
    );
    // Normal siblings untouched; the parent kept whether the child is masked
    // or rejected.
    masked(
        "cmd=\"a=1 launch_code=ab b=2\" c=3",
        &keys,
        "cmd=\"a=1 launch_code=<redacted> b=2\" c=3",
    );
}

// ---- Item 7: line breaks and escapes ----

#[test]
fn item_7_line_breaks_and_escapes() {
    let keys = launch();
    for end in ["\n", "\r\n", "\r", "\u{2028}", "\u{85}"] {
        masked(
            &format!("opt=launch_code=ab{end}next"),
            &keys,
            &format!("opt=launch_code=<redacted>{end}next"),
        );
    }
    // An escaped quote: the match `ab\` holds a backslash, so it is skipped and
    // nothing shorter is masked (review #19906, row 7).
    skipped(
        "cmd=\"x launch_code=ab\\\" y\" z",
        &keys,
        "launch_code",
        NestedSkip::NotToken,
    );
    // An apostrophe in a word (`don't`) is skipped, the field whole: an
    // assignment's bare run stops inside the word, and a quoted name's bare run
    // holds the apostrophe, so it is no token.
    skipped(
        "cmd=\"launch_code=don't x\"",
        &keys,
        "launch_code",
        NestedSkip::WordContinues,
    );
    skipped(
        "{\"o\": \"'launch_code': don't x\"}",
        &keys,
        "'launch_code'",
        NestedSkip::NotToken,
    );
}

// ---- Item 8: Mask, Keep, retained sensitive owners ----

#[test]
fn item_8_operators_already_masked_values_and_retained_sensitive_owners() {
    let keys = launch();
    // An operator-bearing value is never a token: master's output on each path,
    // every operator kept under Keep.
    skipped(
        "cmd=\"launch_code='a|b' x\"",
        &keys,
        "launch_code",
        NestedSkip::NotToken,
    );
    skipped(
        "{\"o\": \"'launch_code': a|b x\"}",
        &keys,
        "'launch_code'",
        NestedSkip::NotToken,
    );
    // A bare `a|b`: the assignment's run stops at the operator, inside the
    // word, so nothing shorter is masked, on either path.
    skipped(
        "cmd=\"launch_code=a|b x\"",
        &keys,
        "launch_code",
        NestedSkip::WordContinues,
    );
    for op in [";", "&", "|", "<", ">", "\\"] {
        as_master(&format!("cmd=\"launch_code=a{op}b x\""), &keys);
    }
    // An already-masked value is preserved.
    as_master("launch_code=ab cmd=\"x\"", &keys);
    // A sensitive owner Keep's operator guard left intact (its value starts at
    // the quote that closes `echo "…`) with a nested token inside it: masked on
    // the file path; Mask's master masked the owner whole.
    let input = "echo \"launch_code=\" | opt=launch_code=zz\" end";
    let (base_mask, base_keep) = master(input, &keys);
    let (mask, keep) = tip(input, &keys);
    assert_eq!(mask, base_mask);
    assert_eq!(base_keep, input);
    assert_eq!(
        keep,
        "echo \"launch_code=\" | opt=launch_code=<redacted>\" end"
    );
    frameless(&base_keep, &keep, &keys);
}

// ---- Item 9: cursor and resume; the active-owner limit ----

#[test]
fn item_9_skips_never_stop_later_siblings() {
    let keys = launch();
    masked(
        "cmd=\"launch_code=ab--cd x launch_code=ef\"",
        &keys,
        "cmd=\"launch_code=ab--cd x launch_code=<redacted>\"",
    );
    masked(
        "cmd=\"launch_code='a b' launch_code=cd\"",
        &keys,
        "cmd=\"launch_code='a b' launch_code=<redacted>\"",
    );
    // A pop then a sibling.
    masked(
        "a=\"b='launch_code=cd'\" e=\"launch_code=fg\"",
        &keys,
        "a=\"b='launch_code=<redacted>'\" e=\"launch_code=<redacted>\"",
    );
}

/// An earlier sensitive field whose long value is no token never counts the
/// fields inside its value, after a later candidate, against that candidate:
/// the count is of the fields around the candidate's start only.
#[test]
fn item_9_an_earlier_long_value_never_inflates_a_later_count() {
    let keys = launch();
    let tail: Vec<String> = (1..=20).map(|k| format!("k{k}={k}")).collect();
    let tail = tail.join(" ");
    let input = format!("cmd=\"launch_code='x launch_code=tok {tail}' z\"");
    let inner = "launch_code=tok";
    let base = redact_text_with_keys_base(&input, &keys);
    assert_eq!(base, input);
    let at = base.find(inner).unwrap();
    let decisions = nested_decisions(&base, &RedactionContext::new(&keys));
    let outer = &decisions[0];
    assert_eq!(outer.outcome, Err(NestedSkip::NotToken), "{outer:?}");
    let candidate = decisions
        .iter()
        .find(|decision| decision.field.name.start == at)
        .unwrap();
    let token = at + "launch_code=".len()..at + inner.len();
    assert_eq!(candidate.outcome, Ok(token));
    masked(
        &input,
        &keys,
        &format!("cmd=\"launch_code='x launch_code=<redacted> {tail}' z\""),
    );
}

// ---- The lexical skips and the top-level rule, each with its accepted twin ----

#[test]
fn a_long_argument_name_is_skipped_and_a_single_dash_is_masked() {
    let keys = launch();
    skipped(
        "cmd=\"launch_code=--x tail\"",
        &keys,
        "launch_code=",
        NestedSkip::LongArgumentName,
    );
    masked(
        "cmd=\"launch_code=-x tail\"",
        &keys,
        "cmd=\"launch_code=<redacted> tail\"",
    );
}

#[test]
fn an_assignment_name_is_skipped_and_a_plain_word_after_it_is_masked() {
    let keys = launch();
    for separator in ["=", ":", " =", " :"] {
        let input = format!("cmd=\"launch_code=ab {separator}c tail\"");
        skipped(&input, &keys, "launch_code=", NestedSkip::AssignmentName);
    }
    masked(
        "cmd=\"launch_code=ab c tail\"",
        &keys,
        "cmd=\"launch_code=<redacted> c tail\"",
    );
}

#[test]
fn a_top_level_field_is_masters_and_a_nested_one_is_masked() {
    let keys = launch();
    let context = RedactionContext::new(&keys);
    let top = nested_decisions("x launch_code=ab y", &context);
    assert_eq!(top.len(), 1);
    assert_eq!(top[0].outcome, Err(NestedSkip::NotNested));
    let nested = nested_decisions("x opt=\"launch_code=ab\" y", &context);
    assert_eq!(nested.len(), 1);
    assert!(nested[0].outcome.is_ok(), "{nested:?}");
}

/// `depth` assignment frames, alternating bare and quoted, around one
/// candidate, then an eligible sibling outside them.
fn nested_frames(depth: usize) -> String {
    let mut text = String::from("launch_code=ab");
    for level in 0..depth {
        text = format!("f{level}=\"{}\"", text.replace('"', "'"));
        if level % 2 == 1 {
            text = format!("g{level}={text}");
        }
    }
    format!("{text} sib=\"launch_code=cd\"")
}

#[test]
fn item_9_the_active_owner_limit_and_a_later_sibling() {
    let keys = launch();
    let context = RedactionContext::new(&keys);
    for (owners, accepted) in [(16, true), (17, false)] {
        let mut text = String::from("launch_code=ab");
        for level in 0..owners {
            text = format!("o{level}={text}");
        }
        let text = format!("{text} sib=\"launch_code=cd\"");
        let decisions = nested_decisions(&text, &context);
        let first = &decisions[0];
        assert_eq!(
            first.outcome.is_ok(),
            accepted,
            "{owners} owners: {first:?}"
        );
        if !accepted {
            assert_eq!(first.outcome, Err(NestedSkip::TooManyOwners));
            // R13-A-2: overlay MUST fail closed at the owner limit rather than leaking `ab`.
            let masked = nested_field_overlay(&text, &keys);
            assert!(
                masked.contains("launch_code=<redacted>"),
                "{owners} owners leaked candidate: {masked}"
            );
            assert!(!masked.contains("launch_code=ab"), "{masked}");
        }
        let last = decisions.last().unwrap();
        assert!(last.outcome.is_ok(), "the later sibling: {last:?}");
    }
    // A long mixed chain: every decision in order, forward only.
    let text = nested_frames(12);
    let decisions = nested_decisions(&text, &context);
    assert!(
        decisions
            .windows(2)
            .all(|pair| pair[0].field.name.start < pair[1].field.name.start)
    );
}

// ---- Item 10: one revision ----

#[test]
fn item_10_length_changing_masks_multibyte_text_and_new_boundaries() {
    let keys = launch();
    // A top-level sensitive value master masks (three bytes become ten)
    // before a protected owner: every range is taken on master's output,
    // seven bytes on from the input's. The ranges are counted from the
    // written pieces, never from a search.
    let input = "launch_code=abc cmd=\"x launch_code=zz\"";
    let base = redact_text_with_keys_base(input, &keys);
    assert_eq!(base, "launch_code=<redacted> cmd=\"x launch_code=zz\"");
    let shift = MASK.len() - "abc".len();
    assert_eq!(shift, 7);
    let owner_at = "launch_code=abc ".len() + shift;
    let name_at = owner_at + "cmd=\"x ".len();
    let token_at = name_at + "launch_code=".len();
    // Master's marker reads as no value (a bare run stops at `<`), so the
    // nested field is the only candidate.
    let decisions = nested_decisions(&base, &RedactionContext::new(&keys));
    assert_eq!(decisions.len(), 1, "{decisions:?}");
    let candidate = &decisions[0];
    assert_eq!(candidate.field.name, name_at..name_at + 11);
    assert_eq!(candidate.field.separator, name_at + 11..token_at);
    assert_eq!(candidate.field.value, token_at..token_at + 2);
    assert_eq!(candidate.outcome, Ok(token_at..token_at + 2));
    // The owner holds it on master's output, not at the input's offsets.
    assert_eq!(&base[owner_at..owner_at + 5], "cmd=\"");
    assert_ne!(&input[owner_at..owner_at + 5], "cmd=\"");
    row(
        input,
        &keys,
        "launch_code=<redacted> cmd=\"x launch_code=<redacted>\"",
    );
    // Several overlay masks before a protected owner; repeated equal values.
    masked(
        "a=\"launch_code=zz\" b=\"launch_code=zz\" c=\"launch_code=zz q=1\"",
        &keys,
        "a=\"launch_code=<redacted>\" b=\"launch_code=<redacted>\" c=\"launch_code=<redacted> q=1\"",
    );
    // Multibyte text around names and tokens.
    masked(
        "cmd=\"€ launch_code=ab🙂 ü\" é",
        &keys,
        "cmd=\"€ launch_code=<redacted> ü\" é",
    );
    // A marker that makes a new boundary: re-redacted, the tip of the tip hides
    // at least what master of master hides, and the marker stays.
    let once = redact_text_with_keys("opt=launch_code=ab x", &keys);
    assert_eq!(once, "opt=launch_code=<redacted> x");
    let twice = redact_text_with_keys(&once, &keys);
    assert_eq!(twice, once);
    assert!(!twice.contains("ab x"));
}

// ---- Item 11 and C1: names, separators and writes; JSON keys ----

#[test]
fn item_11_accepted_and_skipped_ranges_are_recorded() {
    let keys = launch();
    let input = "cmd=\"x launch_code: ab\"";
    let accepted = decision(input, &keys, "launch_code");
    assert_eq!(accepted.field.name, span_of(input, &keys, "launch_code"));
    assert_eq!(accepted.field.separator, span_of(input, &keys, ": "));
    assert_eq!(accepted.outcome, Ok(span_of(input, &keys, "ab")));
    let skip = "cmd=\"launch_code=ab--cd x\" z";
    let skipped = decision(skip, &keys, "launch_code=");
    assert_eq!(skipped.field.value, span_of(skip, &keys, "ab--cd"));
    assert_eq!(
        skipped.outcome,
        Err(NestedSkip::Overlap(span_of(skip, &keys, "--cd x")))
    );
}

/// Round 5 (review #19926 finding 2): a token where a property name may stand
/// is skipped, with its twin as a value; an escaped key in an embedded
/// document too; and the rule's documented excess, a string opening with `:`.
#[test]
fn a_token_where_a_property_name_may_stand_is_skipped_with_its_twin() {
    let keys = launch();
    skipped(
        "{\"opt=launch_code=ab x\": 1}",
        &keys,
        "launch_code",
        NestedSkip::PropertyName,
    );
    masked(
        "{\"k\": \"opt=launch_code=ab x\"}",
        &keys,
        "{\"k\": \"opt=launch_code=<redacted> x\"}",
    );
    skipped(
        "{'opt=launch_code=ab x' :\n1}",
        &keys,
        "launch_code",
        NestedSkip::PropertyName,
    );
    skipped(
        "{\"payload\": \"{\\\"cmd='a launch_code=x y'\\\": 1}\"}",
        &keys,
        "launch_code",
        NestedSkip::PropertyName,
    );
    // Round 6: a value inside a document embedded in a string is master's.
    skipped(
        "{\"payload\": \"{\\\"k\\\": \\\"opt=launch_code=ab x\\\"}\"}",
        &keys,
        "launch_code",
        NestedSkip::EmbeddedDocument,
    );
    skipped(
        "cmd=\"run 'x' launch_code=tok ':8080'\"",
        &keys,
        "launch_code",
        NestedSkip::PropertyName,
    );
    masked(
        "cmd=\"run 'x' launch_code=tok 8080\"",
        &keys,
        "cmd=\"run 'x' launch_code=<redacted> 8080\"",
    );
}

/// Round 5 (review #19926 finding 3): the whole-word rule after a quoted
/// value's closing quote, each skip with its twin.
#[test]
fn a_quoted_value_whose_word_goes_on_is_skipped_with_its_twin() {
    let keys = launch();
    for skip in [
        "cmd=\"launch_code='ab'cd x\"",
        "cmd=\"launch_code='ab'; x\"",
        "cmd=\"x launch_code='ab')\"",
        "cmd='x launch_code=\"ab\"cd y'",
    ] {
        skipped(skip, &keys, "launch_code", NestedSkip::WordContinues);
    }
    masked(
        "cmd=\"launch_code='ab' x\"",
        &keys,
        "cmd=\"launch_code='<redacted>' x\"",
    );
    masked(
        "cmd=\"launch_code='ab', x\"",
        &keys,
        "cmd=\"launch_code='<redacted>', x\"",
    );
}

/// The Argument/QuotedName pair the generator cannot write (review #19926):
/// one argument owner holding a quoted-name field, master's output on both
/// paths. Master's quoted-name pass reads the bare value on over the
/// argument's closing quote and masks it whole, so nothing is nested; a quoted
/// leaf value is masked whole by master too.
#[test]
fn argument_over_quoted_name_is_masters_at_the_delimiter() {
    let keys = launch();
    for (input, out) in [
        (
            "--opt \"'launch_code': ab\" z",
            "--opt \"'launch_code': <redacted> z",
        ),
        (
            "--opt \"x 'launch_code': 'ab'\" z",
            "--opt \"x 'launch_code': <redacted>\" z",
        ),
    ] {
        assert_eq!(master(input, &keys), (out.to_owned(), out.to_owned()));
        row(input, &keys, out);
    }
}

/// C1 (review #19894 composed 1): a key that is sensitive only after master's
/// projection keeps master's sensitivity, emitted key and member value.
#[test]
fn c1_json_keys_stay_masters() {
    let keys = keys(&["launch_code", "passwordredactedcmdlaunchcodezz"]);
    let context = RedactionContext::new(&keys);
    let object = serde_json::json!({
        "password=1 cmd=\"launch_code=zz\"": 42,
        "inert": "plain",
        "sibling": "cmd=\"launch_code=zz\"",
    });
    let tip = redact_json(&object, &keys);
    let master = redact_value(&object, &context, 0, 0);
    assert_eq!(
        tip["password=<redacted> cmd=\"launch_code=zz\""],
        "<redacted>"
    );
    assert_eq!(
        master["password=<redacted> cmd=\"launch_code=zz\""],
        "<redacted>"
    );
    assert_eq!(tip["inert"], master["inert"]);
    // Only a plain string value gets the overlay.
    assert_eq!(master["sibling"], "cmd=\"launch_code=zz\"");
    assert_eq!(tip["sibling"], "cmd=\"launch_code=<redacted>\"");
    let tip_keys: Vec<_> = tip.as_object().unwrap().keys().collect();
    let master_keys: Vec<_> = master.as_object().unwrap().keys().collect();
    assert_eq!(tip_keys, master_keys);
}

// ---- C3: structured branches; embedded JSON stays master's ----

#[test]
fn c3_embedded_json_documents_apply_overlay_to_leaf_strings_and_keep_property_names() {
    let keys = launch();
    let document =
        r#"{"cmd":"opt=launch_code=abc x","opt=launch_code=abc":1,"opt=launch_code=xyz":2}"#;
    let one = serde_json::json!({ "args": document });
    let two = serde_json::json!({ "outer": serde_json::to_string(&one).unwrap() });
    // R13-A-1: plain-string leaves inside embedded JSON get the nested custom-key
    // overlay while property names stay untouched (no key collapse), and stay idempotent.
    let tip_one = redact_json(&one, &keys);
    assert_eq!(redact_json(&tip_one, &keys), tip_one);
    let shown: serde_json::Value = serde_json::from_str(tip_one["args"].as_str().unwrap()).unwrap();
    assert_eq!(shown["cmd"], "opt=launch_code=<redacted> x");
    assert_eq!(shown["opt=launch_code=abc"], 1);
    assert_eq!(shown["opt=launch_code=xyz"], 2);

    let tip_two = redact_json(&two, &keys);
    assert_eq!(redact_json(&tip_two, &keys), tip_two);
    let inner_doc: serde_json::Value =
        serde_json::from_str(tip_two["outer"].as_str().unwrap()).unwrap();
    let inner_shown: serde_json::Value =
        serde_json::from_str(inner_doc["args"].as_str().unwrap()).unwrap();
    assert_eq!(inner_shown["cmd"], "opt=launch_code=<redacted> x");
    assert_eq!(inner_shown["opt=launch_code=abc"], 1);
    assert_eq!(inner_shown["opt=launch_code=xyz"], 2);
}

/// R13-A-1: even when a dangling `Cookie:` triggers the raw branch after parsing
/// embedded JSON, the leaf-string overlay has already masked the nested custom key.
#[test]
fn c3_a_raw_branch_after_a_parse_masks_embedded_nested_custom_keys() {
    let keys = launch();
    let text = r#"{"note":"opt=launch_code=ab x","a":"header Cookie:","b":"sib"}"#;
    assert!(parses_as_embedded_json(text));
    let value = serde_json::json!({ "s": text });
    let tip = redact_json(&value, &keys);
    assert_eq!(redact_json(&tip, &keys), tip);
    let shown = tip["s"].as_str().unwrap();
    assert!(!parses_as_embedded_json(shown), "{shown}");
    assert!(shown.contains("opt=launch_code=<redacted> x"), "{shown}");
    assert!(!shown.contains("opt=launch_code=ab x"), "{shown}");
}

#[test]
fn c3_plain_strings_get_the_overlay_once_and_branches_stay_masters() {
    let keys = launch();
    let context = RedactionContext::new(&keys);
    let value = serde_json::json!({
        "plain": "cmd=\"launch_code=zz\"",
        "list": ["opt=launch_code=zz x", 3],
        "stable": "nothing here",
        "marker": "cmd=\"launch_code=<redacted>\"",
    });
    let tip = redact_json(&value, &keys);
    let master = redact_value(&value, &context, 0, 0);
    assert_eq!(tip["plain"], "cmd=\"launch_code=<redacted>\"");
    assert_eq!(tip["list"][0], "opt=launch_code=<redacted> x");
    assert_eq!(tip["list"][1], master["list"][1]);
    assert_eq!(tip["stable"], master["stable"]);
    assert_eq!(tip["marker"], master["marker"]);
    // The depth bound: master's `<redacted>` with no overlay.
    let mut deep = serde_json::json!("cmd=\"launch_code=zz\"");
    for _ in 0..70 {
        deep = serde_json::json!([deep]);
    }
    assert_eq!(
        redact_json(&deep, &keys),
        redact_value(&deep, &context, 0, 0)
    );
    // No keys, no overlay.
    let none = redact_json(&value, &[]);
    assert_eq!(
        none,
        redact_value(&value, &RedactionContext::new(&[]), 0, 0)
    );
}

// ---- O1, O2, O3: the constructive generator ----

/// The three forms the generator writes; a quoted name in either quote kind,
/// with `: ` or a tight `:` (which a bare quoted-name value, holding no white
/// space, can hold).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    Assignment,
    Argument,
    QuotedName(char, &'static str),
}

impl Form {
    const ALL: [Form; 6] = [
        Form::Assignment,
        Form::Argument,
        Form::QuotedName('"', ": "),
        Form::QuotedName('\'', ": "),
        Form::QuotedName('"', ":"),
        Form::QuotedName('\'', ":"),
    ];

    /// The form's row or column in the 3x3 matrix.
    fn kind(self) -> &'static str {
        match self {
            Form::Assignment => "Assignment",
            Form::Argument => "Argument",
            Form::QuotedName(..) => "QuotedName",
        }
    }
}

/// A generated value: the leaf's token `tok` (bare, or quoted with `quote`),
/// or a frame holding a child (quoted with `quote`, a word on either side of
/// the child when `pad`, or bare where the form's bare run admits it).
enum Gen {
    Leaf {
        quote: Option<char>,
    },
    Frame {
        form: Form,
        quote: Option<char>,
        pad: bool,
        child: Box<Gen>,
    },
}

/// What the generator recorded: the text, the leaf's name, separator, token
/// and whole value (with its quotes), and each frame around it, outermost
/// first.
struct Written {
    text: String,
    name: std::ops::Range<usize>,
    separator: std::ops::Range<usize>,
    token: std::ops::Range<usize>,
    value: std::ops::Range<usize>,
    frames: Vec<FrameRecord>,
}

/// A frame as the generator wrote it: its form, its header (name and
/// separator), its inner text's range, and whether quotes delimit it.
#[derive(Clone)]
struct FrameRecord {
    form: Form,
    header: std::ops::Range<usize>,
    inner: std::ops::Range<usize>,
    quoted: bool,
}

impl Written {
    fn shifted(mut self, by: usize) -> Self {
        let shift = |range: &mut std::ops::Range<usize>| *range = range.start + by..range.end + by;
        shift(&mut self.name);
        shift(&mut self.separator);
        shift(&mut self.token);
        shift(&mut self.value);
        for frame in &mut self.frames {
            shift(&mut frame.header);
            shift(&mut frame.inner);
        }
        self
    }

    /// Whether a value ending at `end` ends a word: White_Space, `,}]` or the
    /// text's end follows, or a quoted frame's own closing quote.
    fn ends_word(&self, end: usize) -> bool {
        self.text[end..]
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || matches!(c, ',' | '}' | ']'))
            || self
                .frames
                .iter()
                .any(|frame| frame.quoted && frame.inner.end == end)
    }

    /// Where a bare run of `form`'s pass starting at `from` ends: at the first
    /// character its bare class does not admit, or at `limit`.
    fn run_end(&self, form: Form, from: usize, limit: usize) -> usize {
        let bare = match form {
            Form::QuotedName(..) => Bare::QuotedName,
            _ => Bare::Assignment,
        };
        self.text[from..limit]
            .char_indices()
            .find(|(_, c)| !bare.admits(*c))
            .map_or(limit, |(at, _)| from + at)
    }

    /// Where each frame's inner text ends as its own form's pass reads it: a
    /// pass sees only frames of its form, so a bare frame's run goes on over
    /// any character its class admits (a foreign closing quote included) until
    /// its innermost same-form frame's inner text ends.
    fn read_ends(&self) -> Vec<usize> {
        let mut ends: Vec<usize> = Vec::new();
        for (at, frame) in self.frames.iter().enumerate() {
            let limit = self.frames[..at]
                .iter()
                .zip(&ends)
                .rev()
                .find(|(outer, _)| outer.form.kind() == frame.form.kind())
                .map_or(self.text.len(), |(_, end)| *end);
            ends.push(if frame.quoted {
                frame.inner.end
            } else {
                self.run_end(frame.form, frame.inner.start, limit)
            });
        }
        ends
    }

    /// The overlay's outcome for the leaf, derived from the record alone: the
    /// leaf's own form's pass reads a bare value on in that form's bare class
    /// until its innermost same-form frame's inner text ends (as that pass
    /// reads it, [`Written::read_ends`]); the value is taken only when that run
    /// is exactly the token and ends a word ([`Written::ends_word`]). A quoted
    /// value is its quoted token, taken when its closing quote ends a word.
    fn overlay_masks(&self, leaf: Form, quoted_leaf: bool) -> bool {
        if quoted_leaf {
            return self.ends_word(self.value.end);
        }
        let read = self.read_ends();
        let limit = self
            .frames
            .iter()
            .zip(&read)
            .rev()
            .find(|(frame, _)| frame.form.kind() == leaf.kind())
            .map_or(self.text.len(), |(_, end)| *end);
        let run_end = self.run_end(leaf, self.token.start, limit);
        run_end == self.token.end && self.ends_word(self.token.end)
    }
}

/// A field of `form` named `name`, written at offset 0: its name's range
/// (with an argument's `--` and a quoted name's quotes) and its separator's.
fn header(form: Form, name: &str) -> (std::ops::Range<usize>, std::ops::Range<usize>) {
    let (name_len, separator_len) = match form {
        Form::Assignment => (name.len(), "=".len()),
        Form::Argument => ("--".len() + name.len(), " ".len()),
        Form::QuotedName(q, separator) => (name.len() + 2 * q.len_utf8(), separator.len()),
    };
    (0..name_len, name_len..name_len + separator_len)
}

/// A field of `form` holding `content` (quoted with `quote`, or bare), and the
/// offset of `content` in it.
fn write_field(form: Form, name: &str, content: &str, quote: Option<char>) -> (String, usize) {
    let head = match form {
        Form::Assignment => format!("{name}="),
        Form::Argument => format!("--{name} "),
        Form::QuotedName(q, separator) => format!("{q}{name}{q}{separator}"),
    };
    match quote {
        Some(q) => (format!("{head}{q}{content}{q}"), head.len() + q.len_utf8()),
        None => (format!("{head}{content}"), head.len()),
    }
}

/// Writes `chain` with the sensitive leaf `launch_code` of `leaf` form (token
/// `tok`) at its bottom. A quoted frame's content has a word on either side;
/// a bare frame's content is its child alone, after an `x` when the child
/// starts with a quote (a value starting with a quote that closes is a quoted
/// value, in master's grammar too, so the bare frame would not hold it).
fn write(chain: &Gen, leaf: Form, level: usize) -> Written {
    match chain {
        Gen::Leaf { quote } => {
            let (text, at) = write_field(leaf, "launch_code", "tok", *quote);
            let edge = quote.map_or(0, char::len_utf8);
            let (name, separator) = header(leaf, "launch_code");
            Written {
                name,
                separator,
                token: at..at + 3,
                value: at - edge..at + 3 + edge,
                text,
                frames: Vec::new(),
            }
        }
        Gen::Frame {
            form,
            quote,
            pad,
            child,
        } => {
            let inner = write(child, leaf, level + 1);
            let (content, shift) = match quote {
                Some(_) if !pad => (inner.text.clone(), 0),
                Some(_) => {
                    let word = format!("w{level} ");
                    (format!("{word}{} z{level}", inner.text), word.len())
                }
                None if inner.text.starts_with(['"', '\'']) => (format!("x{}", inner.text), 1),
                None => (inner.text.clone(), 0),
            };
            let frame_name = format!("f{level}");
            let (text, at) = write_field(*form, &frame_name, &content, *quote);
            let (name, separator) = header(*form, &frame_name);
            let own = FrameRecord {
                form: *form,
                header: name.start..separator.end,
                inner: at..at + content.len(),
                quoted: quote.is_some(),
            };
            let inner = inner.shifted(at + shift);
            let mut frames = vec![own];
            frames.extend(inner.frames);
            Written {
                text,
                name: inner.name,
                separator: inner.separator,
                token: inner.token,
                value: inner.value,
                frames,
            }
        }
    }
}

/// Whether `chain`'s frames can hold their content as written: a quoted frame's
/// content holds no quote of its kind, a bare frame's child holds only
/// characters its form's bare run admits.
fn writable(chain: &Gen, leaf: Form) -> bool {
    match chain {
        Gen::Leaf { .. } => true,
        Gen::Frame {
            form, quote, child, ..
        } => {
            let inner = write(child, leaf, 1).text;
            let fits = match quote {
                Some(q) => !inner.contains(*q),
                None => {
                    let bare = match form {
                        Form::QuotedName(..) => Bare::QuotedName,
                        _ => Bare::Assignment,
                    };
                    inner.chars().all(|c| bare.admits(c))
                }
            };
            fits && writable(child, leaf)
        }
    }
}

/// Whether the leaf's value is quoted.
fn quoted_leaf(chain: &Gen) -> bool {
    match chain {
        Gen::Leaf { quote } => quote.is_some(),
        Gen::Frame { child, .. } => quoted_leaf(child),
    }
}

/// The frame whose value holds the leaf.
fn leaf_owner(chain: &Gen) -> Form {
    match chain {
        Gen::Frame { form, child, .. } => match **child {
            Gen::Leaf { .. } => *form,
            _ => leaf_owner(child),
        },
        Gen::Leaf { .. } => unreachable!("a chain has at least one frame"),
    }
}

/// The generator's prediction of master's output from its own record: each
/// master pass reads one form, and a non-sensitive match it keeps is passed
/// over whole, so master leaves the leaf exactly when a frame of the leaf's
/// form holds it; otherwise that pass masks it as a top-level value.
///
/// Moved by R3-names 3b (review #27732 (1), review #27768), for a quoted-name leaf
/// only: the quoted-name pass reads into a quoted-name frame's quoted value
/// (since 1b), and in there a bare quoted-name run ends at its first quote
/// (since 3b). A quoted-name leaf's name holds a quote, so neither frame passes
/// over it. A bare quoted-name frame outside every quoted quoted-name frame
/// still does: at depth 0 nothing moved (ruling A).
fn master_leaves(chain: &Gen, leaf: Form) -> bool {
    fn walk(chain: &Gen, leaf: Form, read_into: bool) -> bool {
        match chain {
            Gen::Leaf { .. } => false,
            Gen::Frame {
                form, quote, child, ..
            } => {
                let quoted_name = matches!(form, Form::QuotedName(..));
                let read_on = quoted_name
                    && matches!(leaf, Form::QuotedName(..))
                    && (read_into || quote.is_some());
                (form.kind() == leaf.kind() && !read_on)
                    || walk(child, leaf, read_into || (quoted_name && quote.is_some()))
            }
        }
    }
    walk(chain, leaf, false)
}

/// [`master_leaves`] as it stood before R3-names 3b: every frame of the leaf's
/// form passes over it. Kept to name the chains 3b moved.
fn master_leaves_before_3b(chain: &Gen, leaf: Form) -> bool {
    match chain {
        Gen::Leaf { .. } => false,
        Gen::Frame { form, child, .. } => {
            form.kind() == leaf.kind() || master_leaves_before_3b(child, leaf)
        }
    }
}

/// Whether a quoted quoted-name frame holds the leaf: the only place 3b may move
/// a chain (review #27768).
fn quoted_name_ancestor(chain: &Gen) -> bool {
    match chain {
        Gen::Leaf { .. } => false,
        Gen::Frame {
            form, quote, child, ..
        } => {
            (matches!(form, Form::QuotedName(..)) && quote.is_some()) || quoted_name_ancestor(child)
        }
    }
}

/// Every frame chain of `depth` frames over a leaf of each value kind: each
/// frame of any form, double-quoted or single-quoted (with or without the
/// words around its child) or bare.
fn chains(depth: usize) -> Vec<Gen> {
    if depth == 0 {
        return [None, Some('"'), Some('\'')]
            .into_iter()
            .map(|quote| Gen::Leaf { quote })
            .collect();
    }
    let mut out = Vec::new();
    for child in chains(depth - 1) {
        for form in Form::ALL {
            for (quote, pad) in [
                (Some('"'), true),
                (Some('"'), false),
                (Some('\''), true),
                (Some('\''), false),
                (None, false),
            ] {
                out.push(Gen::Frame {
                    form,
                    quote,
                    pad,
                    child: Box::new(clone_gen(&child)),
                });
            }
        }
    }
    out
}

fn clone_gen(chain: &Gen) -> Gen {
    match chain {
        Gen::Leaf { quote } => Gen::Leaf { quote: *quote },
        Gen::Frame {
            form,
            quote,
            pad,
            child,
        } => Gen::Frame {
            form: *form,
            quote: *quote,
            pad: *pad,
            child: Box::new(clone_gen(child)),
        },
    }
}

/// A text path's reader: `(text, keys)` to its output.
type TextReader = fn(&str, &[String]) -> String;

/// O1, O2 and O3 over the 3x3 form matrix (the leaf's owner's form, the leaf's
/// form) at depths 2 and 3, quoted names in both quote kinds: for each writable
/// chain, the generator predicts master's output from its record and asserts
/// it; where master leaves the leaf, the overlay masks exactly the recorded
/// token, with its field's value ending there, and nothing else; where master
/// masks it, the overlay keeps master's output. Positive control: per cell, a
/// measured number of overlay masks. The chains R3-names 3b moved are named,
/// each inside a quoted quoted-name frame, and the per-cell counts drop by them
/// only (review #27768).
#[test]
fn o1_o2_o3_the_constructive_generator() {
    let keys = launch();
    let context = RedactionContext::new(&keys);
    let mut texts_by_cell: std::collections::BTreeMap<String, usize> = Default::default();
    let mut masks_by_cell: std::collections::BTreeMap<String, usize> = Default::default();
    let mut skips_by_cell: std::collections::BTreeMap<String, usize> = Default::default();
    let mut generated = 0;
    let mut shifted_masks = 0;
    // The chains R3-names 3b moved, and what the old model counted for them per
    // cell on the two paths.
    let mut moved: Vec<String> = Vec::new();
    let mut moved_at_depth_0: Vec<String> = Vec::new();
    let mut moved_masks_by_cell: std::collections::BTreeMap<String, usize> = Default::default();
    let mut moved_skips_by_cell: std::collections::BTreeMap<String, usize> = Default::default();
    for depth in [2, 3] {
        for chain in chains(depth) {
            for leaf in Form::ALL {
                if !writable(&chain, leaf) {
                    continue;
                }
                let inner = write(&chain, leaf, 0);
                let text = &format!("head {} tail", inner.text);
                let written = Written {
                    text: text.clone(),
                    ..inner.shifted(5)
                };
                assert_eq!(&text[written.token.clone()], "tok", "{text:?}");
                assert_eq!(
                    &text[written.name.clone()].replace(['-', '"', '\''], ""),
                    "launch_code"
                );
                // The frames' headers and delimiters lie outside the token.
                for frame in &written.frames {
                    assert!(
                        frame.header.end <= written.token.start
                            && frame.inner.start <= written.value.start
                            && written.value.end <= frame.inner.end,
                        "{text:?}"
                    );
                }
                generated += 1;
                let cell = format!("{}/{}", leaf_owner(&chain).kind(), leaf.kind());
                *texts_by_cell.entry(cell.clone()).or_default() += 1;
                let leaves = master_leaves(&chain, leaf);
                let masks = leaves && written.overlay_masks(leaf, quoted_leaf(&chain));
                if master_leaves_before_3b(&chain, leaf) != leaves {
                    if !quoted_name_ancestor(&chain) {
                        moved_at_depth_0.push(text.clone());
                    }
                    // The old model left the leaf, and the overlay masked it (only
                    // the layer moved) or skipped it (a secret 3b newly masks;
                    // review #27787), on each of the two paths.
                    let masked_before = written.overlay_masks(leaf, quoted_leaf(&chain));
                    let how = if masked_before {
                        "layer moved"
                    } else {
                        "newly masked"
                    };
                    moved.push(format!("{how}: {text:?}"));
                    let counts = if masked_before {
                        &mut moved_masks_by_cell
                    } else {
                        &mut moved_skips_by_cell
                    };
                    *counts.entry(cell.clone()).or_default() += 2;
                }
                // O1: master's output, from the record (a top-level value is
                // masked whole, quotes included), and the overlay's.
                let mut predicted = text.clone();
                if !leaves {
                    predicted.replace_range(written.value.clone(), MASK);
                }
                let mut expected = text.clone();
                if masks {
                    expected.replace_range(written.token.clone(), MASK);
                } else {
                    expected.clone_from(&predicted);
                }
                // Item 10 in the generator (review #19926 finding 4): the same
                // text after a top-level sensitive value master masks, three
                // bytes becoming ten, so every range on master's output is
                // seven bytes on from the input's.
                let shifted_text = format!("launch_code=abc {}", &text["head ".len()..]);
                let shifted = Written {
                    text: format!("launch_code=<redacted> {}", &predicted["head ".len()..]),
                    ..write(&chain, leaf, 0).shifted("launch_code=<redacted> ".len())
                };
                for (input, record, base_out, out_expected) in [
                    (text, &written, predicted.clone(), expected.clone()),
                    (
                        &shifted_text,
                        &shifted,
                        shifted.text.clone(),
                        format!("launch_code=<redacted> {}", &expected["head ".len()..]),
                    ),
                ] {
                    for (path, base, out) in [
                        (
                            "Mask",
                            redact_text_with_keys_base(input, &keys),
                            redact_text_with_keys(input, &keys),
                        ),
                        (
                            "Keep",
                            redact_file_text_with_keys_base(input, &keys),
                            redact_file_text_with_keys(input, &keys),
                        ),
                    ] {
                        frameless(&base, &out, &keys);
                        assert_eq!(base, base_out, "master, {path}, {input:?}");
                        assert_eq!(out, out_expected, "{path}, {input:?}");
                        let accepted: Vec<_> = nested_decisions(&base, &context)
                            .into_iter()
                            .filter(|decision| decision.outcome.is_ok())
                            .collect();
                        if masks {
                            // Master left the leaf and its value is one token
                            // ending a word: the overlay masks exactly the
                            // recorded token, and its field's name, separator
                            // and value are the record's.
                            assert_eq!(accepted.len(), 1, "{path}, {input:?}");
                            assert_eq!(accepted[0].outcome, Ok(record.token.clone()));
                            assert_eq!(accepted[0].field.name, record.name, "{input:?}");
                            assert_eq!(accepted[0].field.separator, record.separator);
                            assert_eq!(accepted[0].field.value, record.value);
                            if input == text {
                                *masks_by_cell.entry(cell.clone()).or_default() += 1;
                            } else {
                                shifted_masks += 1;
                            }
                        } else {
                            // Master masked the leaf as a top-level value, or
                            // the leaf's own pass reads a longer value (the
                            // documented cross-form miss): master's output.
                            assert!(accepted.is_empty(), "{path}, {input:?}");
                            if leaves && input == text {
                                *skips_by_cell.entry(cell.clone()).or_default() += 1;
                            }
                        }
                    }
                }
                // O3, readers that show f(f(x)), on each path: the tip of the
                // tip hides at least what master of master hides.
                let readers: [(&str, TextReader, TextReader); 2] = [
                    ("Mask", redact_text_with_keys, redact_text_with_keys_base),
                    (
                        "Keep",
                        redact_file_text_with_keys,
                        redact_file_text_with_keys_base,
                    ),
                ];
                for (path, tip_reader, master_reader) in readers {
                    let tip_twice = tip_reader(&tip_reader(text, &keys), &keys);
                    let master_twice = master_reader(&master_reader(text, &keys), &keys);
                    if !master_twice.contains("tok") {
                        assert!(!tip_twice.contains("tok"), "{path}, {text:?}");
                    }
                }
                let value = serde_json::Value::String(text.clone());
                let tip_twice = redact_json(&redact_json(&value, &keys), &keys);
                let master_twice =
                    redact_value(&redact_value(&value, &context, 0, 0), &context, 0, 0);
                if !master_twice.to_string().contains("tok") {
                    assert!(
                        !tip_twice.to_string().contains("tok"),
                        "structured, {text:?}"
                    );
                }
            }
        }
    }
    eprintln!(
        "generator: {generated} texts; texts per cell {texts_by_cell:?}; overlay masks per cell {masks_by_cell:?}; \
         master left, overlay skipped, per cell {skips_by_cell:?}"
    );
    let layer_moved = moved
        .iter()
        .filter(|chain| chain.starts_with("layer moved"))
        .count();
    eprintln!(
        "generator: {} chains moved by R3-names 3b, the base masking the leaf: {layer_moved} \
         the overlay masked before (only the layer moved; per cell and path \
         {moved_masks_by_cell:?}), {} newly masked (a fix; per cell and path \
         {moved_skips_by_cell:?}):\n  {}",
        moved.len(),
        moved.len() - layer_moved,
        moved.join("\n  ")
    );
    // review #27768: 3b moves a chain only inside a quoted quoted-name frame; one
    // outside every such frame would be a depth-0 change (ruling A).
    assert!(
        moved_at_depth_0.is_empty(),
        "moved at depth 0: {moved_at_depth_0:#?}"
    );
    assert!(!moved.is_empty(), "positive control: 3b moved no chain");
    assert!(
        generated >= GENERATED_AT_LEAST,
        "the generator wrote {generated} texts"
    );
    // The positive-control bar, measured on this generator (deterministic).
    for (cell, minimum) in POSITIVE_CONTROL {
        // A cell's count drops only by the moved chains the old model had the
        // overlay mask.
        let got = masks_by_cell.get(*cell).copied().unwrap_or(0);
        let moved_here = moved_masks_by_cell.get(*cell).copied().unwrap_or(0);
        assert!(
            got + moved_here >= *minimum,
            "cell {cell}: {got} overlay masks and {moved_here} moved, at least {minimum} \
             expected; all: {masks_by_cell:?}"
        );
    }
    assert!(!texts_by_cell.contains_key("Argument/QuotedName"));
    // The shifted variant masks exactly where the plain one does.
    assert_eq!(shifted_masks, masks_by_cell.values().sum::<usize>());
    // The misses, with the moved chains the old model counted there.
    let mut misses_before_3b = skips_by_cell.clone();
    for (cell, count) in &moved_skips_by_cell {
        *misses_before_3b.entry(cell.clone()).or_default() += count;
    }
    let misses: Vec<(&str, usize)> = misses_before_3b
        .iter()
        .map(|(cell, count)| (cell.as_str(), *count))
        .collect();
    assert_eq!(misses, CROSS_FORM_MISSES);
}

/// Per (leaf owner's form, leaf form) cell, the overlay masks the generator
/// must see, counted over both paths (measured on this generator; dossier
/// receipt `checks/redact-19707/r4/generator-measure-7.txt`). Eight of the nine
/// cells; Argument/QuotedName has no writable text at depths 2 and 3: an
/// argument frame holds White_Space (its separator), so only a quoted frame
/// holds it, and both quote kinds are then taken by its value and the leaf's
/// quoted name, while master leaves a quoted-name leaf only inside a
/// quoted-name frame.
const POSITIVE_CONTROL: &[(&str, usize)] = &[
    ("Argument/Argument", 96),
    ("Argument/Assignment", 168),
    ("Assignment/Argument", 16),
    ("Assignment/Assignment", 1048),
    ("Assignment/QuotedName", 48),
    ("QuotedName/Argument", 32),
    ("QuotedName/Assignment", 160),
    ("QuotedName/QuotedName", 912),
];

/// The documented cross-form misses, exactly (both paths): master leaves a
/// quoted-name leaf with a bare value, and the leaf's own pass, which does not
/// see the other forms' quotes, reads the value on past the token (`tok'`), so
/// it is no token and the text stays master's (review #19895's shape).
const CROSS_FORM_MISSES: &[(&str, usize)] =
    &[("Assignment/QuotedName", 48), ("QuotedName/QuotedName", 48)];

/// The texts the generator writes (measured).
const GENERATED_AT_LEAST: usize = 2084;

/// Round 6 (review #19950): a quote's decoded escape depth, so one key's two
/// quotes are one kind however its own backslashes are escaped.
#[test]
fn escape_depth_decodes_each_level() {
    for (run, depth) in [
        (0, 0),
        (1, 1),
        (2, 0),
        (3, 2),
        (4, 0),
        (5, 1),
        (7, 3),
        (11, 2),
    ] {
        assert_eq!(escape_depth(run), depth, "{run} backslashes");
    }
}

/// Round 6 (review #19950, review #19952): a key ending in a data backslash
/// (one backslash before its opening quote, five before its closing one) is a
/// property name, in a whole document and in one the cut leaves open. A value
/// token beside the document, at depth 0, is masked.
#[test]
fn a_key_ending_in_a_data_backslash_is_a_property_name_with_a_control() {
    let keys = launch();
    skipped(
        r#"{"payload": "{\"opt=launch_code=ab x\\\\\": 1}"}"#,
        &keys,
        "launch_code",
        NestedSkip::PropertyName,
    );
    skipped(
        r#"{"payload": "{\"opt=launch_code=ab x\\\\\": 1, \"more"#,
        &keys,
        "launch_code",
        NestedSkip::PropertyName,
    );
    masked(
        r#"{"payload": "{\"a\\\\\": 1}", "k": "opt=launch_code=cd x"}"#,
        &keys,
        r#"{"payload": "{\"a\\\\\": 1}", "k": "opt=launch_code=<redacted> x"}"#,
    );
}

/// Round 6 (review #19950): names written with `\u0022` or `\u0027` are read
/// once their part is decoded: in a whole document (kept whole), in a literal
/// that is no document, in a document the cut leaves open, and one level
/// deeper in a shell string. Each twin, without the colon, is masked.
#[test]
fn a_name_written_with_a_unicode_escape_is_skipped_with_its_twin() {
    let keys = launch();
    skipped(
        r#"{"payload": "{\u0022opt=launch_code=ab x\u0022: 1}"}"#,
        &keys,
        "launch_code",
        NestedSkip::EmbeddedDocument,
    );
    for (skip, twin, twin_expected) in [
        (
            r#"{"o": "x {\u0022opt=launch_code=ab x\u0022: 1"}"#,
            r#"{"o": "x {\u0022opt=launch_code=ab x\u0022 1"}"#,
            r#"{"o": "x {\u0022opt=launch_code=<redacted> x\u0022 1"}"#,
        ),
        (
            r#"{"o": "x \u0027opt=launch_code=ab x\u0027: 1"}"#,
            r#"{"o": "x \u0027opt=launch_code=ab x\u0027 1"}"#,
            r#"{"o": "x \u0027opt=launch_code=<redacted> x\u0027 1"}"#,
        ),
        (
            r#"{"payload": "{\u0022opt=launch_code=ab x\u0022: 1, \u0022more"#,
            r#"{"payload": "{\u0022opt=launch_code=ab x\u0022 1, \u0022more"#,
            r#"{"payload": "{\u0022opt=launch_code=<redacted> x\u0022 1, \u0022more"#,
        ),
        (
            r#"{"o": "sh -c \"x {\\u0022opt=launch_code=ab x\\u0022: 1\""}"#,
            r#"{"o": "sh -c \"x {\\u0022opt=launch_code=ab x\\u0022 1\""}"#,
            r#"{"o": "sh -c \"x {\\u0022opt=launch_code=<redacted> x\\u0022 1\""}"#,
        ),
    ] {
        skipped(skip, &keys, "launch_code", NestedSkip::PropertyName);
        masked(twin, &keys, twin_expected);
    }
}

/// Round 6: only a name is kept, never a value beside it. A value in a
/// literal that holds a name but is no document is masked; a single-quoted
/// name's value too.
#[test]
fn a_value_beside_a_decoded_name_is_masked() {
    let keys = launch();
    masked(
        r#"sh -c "d={\"a\": 1}; opt=launch_code=ab x""#,
        &keys,
        r#"sh -c "d={\"a\": 1}; opt=launch_code=<redacted> x""#,
    );
    masked_by_base(
        r#"{"o": "x 'launch_code': ab"}"#,
        &keys,
        r#"{"o": "x 'launch_code': <redacted>"}"#,
    );
}

/// Round 6: a part still escaped after [`DECODE_LEVELS`] levels is kept as
/// master shows it; its twin, escaped three levels, is masked.
#[test]
fn a_part_escaped_deeper_than_the_decoded_levels_is_kept() {
    let keys = launch();
    let deep = "u005c".repeat(DECODE_LEVELS + 1);
    skipped(
        &format!(r#"{{"o": "\{deep} opt=launch_code=ab x"}}"#),
        &keys,
        "launch_code",
        NestedSkip::EmbeddedDocument,
    );
    masked(
        r#"{"o": "\u005cu005cu005c opt=launch_code=ab x"}"#,
        &keys,
        r#"{"o": "\u005cu005cu005c opt=launch_code=<redacted> x"}"#,
    );
}

/// Round 6: the lenient decoder and its raw offsets.
#[test]
fn a_json_string_decodes_with_the_raw_offset_of_each_byte() {
    let decoded = Decoded::of(r#"a\"b\u0022\u00e9\ud83d\ude00\q\"#);
    assert_eq!(decoded.text, "a\"b\"\u{e9}\u{1f600}\\q\\");
    let at = |text: &str| decoded.raw_at[decoded.text.find(text).unwrap()];
    assert_eq!(
        [at("a"), at("\"b"), at("b"), at("\"\u{e9}"), at("\u{e9}")],
        [0, 1, 3, 4, 10]
    );
    assert_eq!(at("\u{1f600}"), 16);
    assert_eq!(at("\\q"), 28);
    assert_eq!(*decoded.raw_at.last().unwrap(), 31);
    assert_eq!(decoded.raw_at.len(), decoded.text.len() + 1);
    assert_eq!(decoded.raw_span(1..3, 100), 101..104);
    assert_eq!(Decoded::of(r#"\ud800x"#).text, "\u{fffd}x");
    assert_eq!(Decoded::of(r#"\u12"#).text, r#"\u12"#);
}
