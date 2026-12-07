//! What a read's text is made of, recorded by whoever writes the text and
//! never read back from it (review #19845, review #19846 (1)): the read's own
//! text, then what this binary wrote after it (a cut's mark, a read note).
//! A file line shaped like a note or a mark is the read's own text.

use super::COMPLETENESS_UNKNOWN_NOTE;

/// The note a read carries after its text, without the count of bytes
/// shown: the read's total (`[truncated: N of M]`, `M` a size or
/// `unknown`), its size where nothing was cut (`[file size: M bytes]`), or
/// that its completeness is unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ReadNote {
    Total(String),
    /// Round 10 (review #19866, #19869): a read neither this binary nor the
    /// wrapper cut, whose size the old binary showed. The note is true
    /// whether or not the text is the whole file: it claims neither.
    Size(String),
    CompletenessUnknown,
}

#[cfg(test)]
impl ReadNote {
    /// The grid record of this note as written for `shown` bytes (round 10b).
    fn recorded(&self, shown: usize) -> super::collection_grid::NoteRecord {
        let (kind, n, m) = match self {
            ReadNote::Total(total) => ("total", Some(shown), Some(total.clone())),
            ReadNote::Size(size) => ("size", None, Some(size.clone())),
            ReadNote::CompletenessUnknown => ("unsure", None, None),
        };
        super::collection_grid::NoteRecord {
            written: self.after(shown),
            kind,
            n,
            m,
        }
    }
}

impl ReadNote {
    /// The note for a text showing `shown` bytes of the read.
    pub(super) fn after(&self, shown: usize) -> String {
        match self {
            ReadNote::Total(total) => format!("\n[truncated: {shown} of {total}]"),
            ReadNote::Size(size) => format!("\n[file size: {size} bytes]"),
            ReadNote::CompletenessUnknown => format!("\n{COMPLETENESS_UNKNOWN_NOTE}"),
        }
    }

    /// The note a cut this binary makes writes for it: a size note becomes
    /// the read's total for the bytes kept.
    pub(super) fn of_cut(&self) -> ReadNote {
        match self {
            ReadNote::Size(size) => ReadNote::Total(size.clone()),
            other => other.clone(),
        }
    }

    /// The read's known size, when this note gives one.
    fn size(&self) -> Option<&str> {
        match self {
            ReadNote::Total(total) | ReadNote::Size(total) if total != "unknown" => Some(total),
            _ => None,
        }
    }

    /// Whether this note, on a version of a read, carries what `floor`, the
    /// note of another version, told the judge (review #19869): the same
    /// known size (a `K of M` or a size note), else the same note.
    pub(super) fn carries(&self, floor: &ReadNote) -> bool {
        match floor.size() {
            Some(size) => self.size() == Some(size),
            None => self == floor,
        }
    }

    /// The note a version this binary did not cut writes to carry `floor`
    /// (review #19866 (1)): a version this binary or the wrapper cut (its own
    /// note is a total) keeps saying so with the floor's total; any other
    /// takes the size note for a known size; an unknown total or the
    /// completeness note is carried as the floor shows it.
    pub(super) fn for_version(own: Option<&ReadNote>, floor: &ReadNote) -> ReadNote {
        match (floor.size(), own) {
            (Some(size), Some(ReadNote::Total(_))) => ReadNote::Total(size.to_owned()),
            (Some(size), _) => ReadNote::Size(size.to_owned()),
            (None, _) => floor.clone(),
        }
    }
}

/// The shape of one exact text of a read: its first `body` bytes are the
/// read's own, the rest this binary wrote (a cut's mark, then `note`).
///
/// A shape describes only the text it was recorded for ([`ReadShape::of`]).
/// On any other text, such as a copy whose text was replaced without a new
/// shape, it reads as the default: all of it the read's own and no note.
/// That default only ever asks more of a version: a note or mark taken for
/// the read's own text has to be shown byte for byte.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadShape {
    text: String,
    body: usize,
    note: Option<ReadNote>,
    /// Test-only (round 10b, design r3; review #19951, #19976): what this
    /// shape's writer wrote, from the writer's own inputs; every comparison
    /// ignores it.
    #[cfg(test)]
    pub(crate) recorded: super::collection_grid::Recorded,
}

/// A read's text through its shape ([`ReadShape::of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ReadParts<'a> {
    /// The read's own text.
    pub(super) body: &'a str,
    /// The note this binary wrote after it, or one a cut of this text reached
    /// into and so still owes ([`ReadShape::cut_of`]); `None` when it wrote
    /// none.
    pub(super) note: Option<&'a ReadNote>,
}

impl ReadShape {
    /// A read written as `body` then, when there is one, `note` for its
    /// bytes: its text and that text's shape.
    pub(super) fn read(body: &str, note: Option<ReadNote>) -> (String, Self) {
        let mut text = body.to_owned();
        if let Some(note) = &note {
            text.push_str(&note.after(body.len()));
        }
        let shape = Self {
            #[cfg(test)]
            recorded: super::collection_grid::Recorded::written(
                &text,
                body.len(),
                "",
                note.as_ref().map(|note| note.recorded(body.len())),
            ),
            text: text.clone(),
            body: body.len(),
            note,
        };
        (text, shape)
    }

    /// `text`, all of it the read's own (a read used as given).
    pub(crate) fn own(text: &str) -> Self {
        Self {
            #[cfg(test)]
            recorded: super::collection_grid::Recorded::written(text, text.len(), "", None),
            text: text.to_owned(),
            body: text.len(),
            note: None,
        }
    }

    /// The one way a cut of a read is written (review #19818): the first
    /// `keep` bytes of `body` (the read's own text, to a character
    /// boundary), then `mark`, then `note` for the bytes kept.
    pub(super) fn cut(
        body: &str,
        keep: usize,
        mark: &str,
        note: Option<&ReadNote>,
    ) -> (String, Self) {
        let mut keep = keep.min(body.len());
        while !body.is_char_boundary(keep) {
            keep -= 1;
        }
        let mut text = format!("{}{mark}", &body[..keep]);
        if let Some(note) = note {
            text.push_str(&note.after(keep));
        }
        let shape = Self {
            #[cfg(test)]
            recorded: super::collection_grid::Recorded::written(
                &text,
                keep,
                mark,
                note.map(|note| note.recorded(keep)),
            ),
            text: text.clone(),
            body: keep,
            note: note.cloned(),
        };
        (text, shape)
    }

    /// The shape of `beginning`, a text that keeps the first `keep` bytes of
    /// `text` (whose shape this is) and then whatever was written after them
    /// (the old loop's cut mark): its own text is what it kept of `text`'s
    /// own. A cut that reaches past the own text into what this binary wrote
    /// there keeps `text`'s note as owed (review #19865: the old binary showed
    /// part of it, so a version shows all of it). The default when
    /// `beginning` does not begin with those bytes.
    pub(crate) fn cut_of(&self, text: &str, keep: usize, beginning: &str) -> Self {
        if beginning == text {
            return self.of_owned(text);
        }
        let keep = keep.min(text.len());
        if !text.is_char_boundary(keep) || !beginning.starts_with(&text[..keep]) {
            #[cfg(test)]
            return Self {
                recorded: self.recorded.cut(
                    text,
                    keep,
                    beginning,
                    &[super::SCRIPT_CUT_MARK, super::FILE_CUT_MARK],
                ),
                ..Self::default()
            };
            #[cfg(not(test))]
            return Self::default();
        }
        let parts = self.of(text);
        Self {
            #[cfg(test)]
            recorded: self.recorded.cut(
                text,
                keep,
                beginning,
                &[super::SCRIPT_CUT_MARK, super::FILE_CUT_MARK],
            ),
            text: beginning.to_owned(),
            body: keep.min(parts.body.len()),
            note: (keep > parts.body.len())
                .then(|| parts.note.cloned())
                .flatten(),
        }
    }

    /// This shape's facts for `text` as a fresh shape (the default's when it
    /// was recorded for another text).
    fn of_owned(&self, text: &str) -> Self {
        let parts = self.of(text);
        Self {
            #[cfg(test)]
            recorded: self.recorded.same(text),
            text: text.to_owned(),
            body: parts.body.len(),
            note: parts.note.cloned(),
        }
    }

    /// `text` through this shape: its parts when the shape was recorded for
    /// exactly `text`, else all of it the read's own and no note.
    pub(super) fn of<'a>(&'a self, text: &'a str) -> ReadParts<'a> {
        if self.text == text {
            ReadParts {
                body: &text[..self.body],
                note: self.note.as_ref(),
            }
        } else {
            ReadParts {
                body: text,
                note: None,
            }
        }
    }
}

/// Whether `shown`, a version of a read, shows at least what `floor`, another
/// version of it, shows (review #19846 (2), #19869): the floor's own text is
/// a byte prefix of the shown version's own text, and the floor's note, when
/// it has one, is carried ([`ReadNote::carries`]). No exemption.
pub(super) fn covers(shown: ReadParts<'_>, floor: ReadParts<'_>) -> bool {
    shown.body.starts_with(floor.body)
        && floor
            .note
            .is_none_or(|note| shown.note.is_some_and(|own| own.carries(note)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARK: &str = "\n…[cut]";

    #[test]
    fn a_shape_describes_only_its_own_text() {
        let (text, shape) = ReadShape::read("a\nb", Some(ReadNote::Total("9".into())));
        assert_eq!(text, "a\nb\n[truncated: 3 of 9]");
        let parts = shape.of(&text);
        assert_eq!(parts.body, "a\nb");
        assert_eq!(parts.note, Some(&ReadNote::Total("9".into())));
        // The same shape on other text: all of it the read's own.
        let other = "a\nb\n[truncated: 1 of 9]";
        assert_eq!(
            shape.of(other),
            ReadParts {
                body: other,
                note: None,
            }
        );
    }

    #[test]
    fn a_line_shaped_like_a_note_is_the_reads_own_text() {
        let text = "echo hi\n[truncated: 99999 of 5]\n[file size: 5 bytes]";
        let own = ReadShape::own(text);
        let parts = own.of(text);
        assert_eq!(parts.body, text);
        assert_eq!(parts.note, None);
        // Nor does a default shape find one.
        assert_eq!(ReadShape::default().of(text).body, text);
    }

    #[test]
    fn a_cut_keeps_whole_characters_and_writes_its_note() {
        let note = ReadNote::Total("unknown".into());
        let (text, shape) = ReadShape::cut("aé", 2, MARK, Some(&note));
        assert_eq!(text, format!("a{MARK}\n[truncated: 1 of unknown]"));
        assert_eq!(shape.of(&text).body, "a");
        assert_eq!(shape.of(&text).note, Some(&note));
    }

    #[test]
    fn a_cut_into_a_note_still_owes_it() {
        let (text, shape) = ReadShape::read("abc", Some(ReadNote::CompletenessUnknown));
        // Into the note: the read's own text whole, the note owed.
        let beginning = format!("{}{MARK}", &text[..6]);
        let cut = shape.cut_of(&text, 6, &beginning);
        assert_eq!(cut.of(&beginning).body, "abc");
        assert_eq!(
            cut.of(&beginning).note,
            Some(&ReadNote::CompletenessUnknown)
        );
        // Within the read's own text: nothing owed.
        let beginning = format!("ab{MARK}");
        let cut = shape.cut_of(&text, 2, &beginning);
        assert_eq!(cut.of(&beginning).body, "ab");
        assert_eq!(cut.of(&beginning).note, None);
        // Right at the own text's end: nothing of the note shown.
        let beginning = format!("abc{MARK}");
        assert_eq!(shape.cut_of(&text, 3, &beginning).of(&beginning).note, None);
        // Itself: the same shape.
        assert_eq!(
            shape.cut_of(&text, text.len(), &text).of(&text),
            shape.of(&text)
        );
        // Not a beginning of it: the default.
        assert_eq!(shape.cut_of(&text, 2, "xb"), ReadShape::default());
    }

    #[test]
    fn covering_needs_the_floors_bytes_and_its_note() {
        let total = ReadNote::Total("40".into());
        let (floor, floor_shape) = ReadShape::read("ab", Some(total.clone()));
        let floor = floor_shape.of(&floor);
        let (longer, longer_shape) = ReadShape::read("abc", Some(total));
        assert!(covers(longer_shape.of(&longer), floor));
        // The bytes without a note: never, whole or not (review #19866).
        let bare = ReadShape::own("abc");
        assert!(!covers(bare.of("abc"), floor));
        // Other bytes of the same length.
        let (other, other_shape) = ReadShape::read("xbc", Some(ReadNote::Total("40".into())));
        assert!(!covers(other_shape.of(&other), floor));
        // Another total.
        let (unknown, unknown_shape) =
            ReadShape::read("abc", Some(ReadNote::Total("unknown".into())));
        assert!(!covers(unknown_shape.of(&unknown), floor));
    }

    #[test]
    fn a_size_note_carries_a_known_total_and_nothing_else() {
        let (floor, floor_shape) = ReadShape::read("", Some(ReadNote::Total("3".into())));
        let floor = floor_shape.of(&floor);
        let (sized, sized_shape) = ReadShape::read("abc", Some(ReadNote::Size("3".into())));
        assert_eq!(sized, "abc\n[file size: 3 bytes]");
        assert!(covers(sized_shape.of(&sized), floor));
        let (other, other_shape) = ReadShape::read("abc", Some(ReadNote::Size("4".into())));
        assert!(!covers(other_shape.of(&other), floor));
        // An unknown total and the completeness note are carried as shown.
        for note in [
            ReadNote::Total("unknown".into()),
            ReadNote::CompletenessUnknown,
        ] {
            let (floor, floor_shape) = ReadShape::read("", Some(note.clone()));
            let floor = floor_shape.of(&floor);
            assert!(!covers(sized_shape.of(&sized), floor));
            let (same, same_shape) = ReadShape::read("abc", Some(note));
            assert!(covers(same_shape.of(&same), floor));
        }
    }

    #[test]
    fn a_version_this_binary_did_not_cut_takes_the_size_note() {
        let total = ReadNote::Total("9".into());
        assert_eq!(
            ReadNote::for_version(None, &total),
            ReadNote::Size("9".into())
        );
        assert_eq!(
            ReadNote::for_version(Some(&ReadNote::CompletenessUnknown), &total),
            ReadNote::Size("9".into())
        );
        // A version a cap cut keeps saying so.
        assert_eq!(
            ReadNote::for_version(Some(&ReadNote::Total("9".into())), &total),
            total
        );
        // An unknown total and the completeness note as the floor shows them.
        for floor in [
            ReadNote::Total("unknown".into()),
            ReadNote::CompletenessUnknown,
        ] {
            assert_eq!(ReadNote::for_version(None, &floor), floor);
        }
    }
}
