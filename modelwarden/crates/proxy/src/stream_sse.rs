//! SSE (Server-Sent Events) framing utilities.
//!
//! Extracted from `streaming.rs` during module refactoring — parses raw SSE
//! byte streams into events and drains complete frames from a buffer.

#[derive(Debug)]
pub(crate) struct SseEvent {
    pub(crate) event: Option<String>,
    pub(crate) data: String,
}

/// Parse a single raw SSE byte slice into an `SseEvent`, distinguishing
/// invalid UTF-8 bytes (`Err`) from a valid-UTF-8 frame with no `data:` line
/// (`Ok(None)`, e.g. comment/keepalive frames).
///
/// Security invariant (Antinomy #010 Bug 1): streaming safety pipelines MUST
/// check `Err` and fail closed rather than falling back to raw-byte
/// `Passthrough`.
pub(crate) fn parse_sse_strict(raw_event: &[u8]) -> Result<Option<SseEvent>, std::str::Utf8Error> {
    let text = std::str::from_utf8(raw_event)?;
    let mut event = None;
    let mut data_lines = Vec::new();

    for line in sse_lines(text) {
        if let Some(rest) = line.strip_prefix("event:") {
            event = Some(strip_one_space(rest).to_owned());
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(strip_one_space(rest).to_owned());
        }
    }

    if data_lines.is_empty() {
        return Ok(None);
    }

    Ok(Some(SseEvent {
        event,
        data: data_lines.join("\n"),
    }))
}

/// Parse a single raw SSE byte slice into an `SseEvent`.
///
/// Returns `None` when there is no data line or when `raw_event` is not valid
/// UTF-8. Security-sensitive callers should call [`parse_sse_strict`] instead
/// so invalid UTF-8 fails closed.
pub(crate) fn parse_sse(raw_event: &[u8]) -> Option<SseEvent> {
    parse_sse_strict(raw_event).ok().flatten()
}

fn strip_one_space(value: &str) -> &str {
    value.strip_prefix(' ').unwrap_or(value)
}

/// The lines of SSE text: CRLF, LF and a lone CR each end a line (SSE
/// specification), as `str::lines` does for the first two only. Every reader of
/// an event's lines goes through this: a reader that misses the lone CR reads a
/// whole event as one line and passes its `data:` on unread (Reviewer, Batch A).
/// Like `str::lines`, a final terminator yields no empty last line.
pub(crate) fn sse_lines(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let Some(at) = rest.find(['\r', '\n']) else {
            return Some(std::mem::take(&mut rest));
        };
        let line = &rest[..at];
        let width = if rest[at..].starts_with("\r\n") { 2 } else { 1 };
        rest = &rest[at + width..];
        Some(line)
    })
}

/// Drain all complete SSE events from `buffer`, leaving any trailing
/// incomplete event data in place for the next call.
pub(crate) fn drain_complete_sse_events(buffer: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let mut events = Vec::new();

    while let Some(event) = drain_next_complete_sse_event(buffer) {
        events.push(event);
    }

    events
}

/// Drain one complete SSE event from `buffer`, leaving all later events and
/// any trailing incomplete event in place. Streaming callers can use this to
/// avoid retaining every event from a large transport chunk at once.
pub(crate) fn drain_next_complete_sse_event(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    let (end, delimiter_len) = next_sse_delimiter(buffer, Input::Live)?;
    Some(buffer.drain(..end + delimiter_len).collect())
}

/// Return the byte bounds of the next complete event at or after `start`.
///
/// Streaming callers that need to process many events incrementally can use
/// these bounds to copy one frame at a time and advance a cursor, compacting
/// the backing buffer only occasionally.  That avoids repeatedly draining the
/// front of a large `Vec`, which otherwise turns a burst of frames into an
/// O(n²) sequence of memmoves.
pub(crate) fn next_complete_sse_event_bounds(
    buffer: &[u8],
    start: usize,
) -> Option<(usize, usize)> {
    event_bounds(buffer, start, Input::Live)
}

/// Error returned when [`IncrementalSseScanner`] exceeds its aggregate
/// byte-inspection budget across chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SseScanBudgetExceeded;

/// Incremental live SSE frame scanner that preserves the delimiter scan cursor
/// across chunk arrivals and enforces an aggregate scan-work budget, preventing
/// O(N²) rescans on heavily fragmented events.
#[derive(Debug, Clone, Copy)]
pub(crate) struct IncrementalSseScanner {
    resume_from: usize,
    scanned_bytes: usize,
    max_scan_bytes: usize,
}

impl IncrementalSseScanner {
    pub(crate) fn with_scan_budget(max_scan_bytes: usize) -> Self {
        Self {
            resume_from: 0,
            scanned_bytes: 0,
            max_scan_bytes,
        }
    }

    #[cfg(test)]
    pub(crate) fn scanned_bytes(&self) -> usize {
        self.scanned_bytes
    }

    /// Find the byte bounds of the next complete live SSE event in `buffer`
    /// at or after `start`, resuming from the saved delimiter cursor instead of
    /// rescanning bytes already known not to begin a blank line.
    pub(crate) fn next_event_bounds(
        &mut self,
        buffer: &[u8],
        start: usize,
    ) -> Result<Option<(usize, usize)>, SseScanBudgetExceeded> {
        if start > buffer.len() {
            return Ok(None);
        }
        let mut index = start.max(self.resume_from).min(buffer.len());
        while index < buffer.len() {
            if self.scanned_bytes >= self.max_scan_bytes {
                return Err(SseScanBudgetExceeded);
            }
            self.scanned_bytes = self.scanned_bytes.saturating_add(1);
            if !matches!(buffer[index], b'\n' | b'\r') {
                index += 1;
                continue;
            }
            let Some(first) = line_terminator_len(buffer, index, Input::Live) else {
                self.resume_from = index;
                return Ok(None);
            };
            let next = index + first;
            if next == buffer.len() {
                self.resume_from = index;
                return Ok(None);
            }
            if matches!(buffer[next], b'\n' | b'\r') {
                let Some(second) = line_terminator_len(buffer, next, Input::Live) else {
                    self.resume_from = index;
                    return Ok(None);
                };
                let Some(event_end) = next.checked_add(second) else {
                    return Err(SseScanBudgetExceeded);
                };
                self.resume_from = event_end;
                return Ok(Some((start, event_end)));
            }
            index = next;
        }
        self.resume_from = buffer.len();
        Ok(None)
    }

    /// Update the saved cursor after `buffer.drain(..consumed)`.
    pub(crate) fn on_drain(&mut self, consumed: usize) {
        self.resume_from = self.resume_from.saturating_sub(consumed);
    }
}

/// [`next_complete_sse_event_bounds`] for closed input: an event already cut
/// out by the framer, or a body whose end is the stream's end. A CR as the last
/// byte ends its line there, because no byte can follow it; on live input it
/// waits, so re-framing an already cut `\r\r`, `\n\r` or `\r\n\r` event with
/// the live form finds no event at all (Reviewer, Batch A).
pub(crate) fn next_closed_sse_event_bounds(buffer: &[u8], start: usize) -> Option<(usize, usize)> {
    event_bounds(buffer, start, Input::Closed)
}

/// The one reader every framer calls for its stream's events: the next complete
/// event at or after `start`, with `buffer` read as live input while more bytes
/// may come and as closed input once the stream has `ended`. CRLF, LF and a lone
/// CR each end a line; a CR as the last byte waits for the next one, which
/// decides between CR and CRLF, and at the stream's end it ends its line
/// (review #27036). A framer that cuts live input with this and never calls it
/// with `ended` at its end leaves a last event that ends in a lone CR unread.
pub(crate) fn next_sse_event_bounds(
    buffer: &[u8],
    start: usize,
    ended: bool,
) -> Option<(usize, usize)> {
    event_bounds(
        buffer,
        start,
        if ended { Input::Closed } else { Input::Live },
    )
}

/// [`next_sse_event_bounds`] from the front of `buffer`, drained out of it.
pub(crate) fn drain_next_sse_event(buffer: &mut Vec<u8>, ended: bool) -> Option<Vec<u8>> {
    let (_, end) = next_sse_event_bounds(buffer, 0, ended)?;
    Some(buffer.drain(..end).collect())
}

/// `raw_event` (an event already cut out, so closed input) as the client gets
/// it. An event holding a lone CR (a CR not followed by LF) has every line end
/// written as LF; any other event is returned unchanged, byte for byte.
///
/// The proxy reads an event by the SSE specification's lines, where a lone CR
/// ends a line. A client that splits lines on LF only reads a lone CR as part
/// of its line, so `data: {"a":` CR `1}` is one JSON line to it and a fragment
/// to the proxy: forwarded as it came, a call the proxy never read as one could
/// reach such a client. Written with LF, every reader sees the proxy's lines.
/// CRLF already reads the same both ways (review #27062).
pub(crate) fn reframe_lone_cr(raw_event: Vec<u8>) -> Vec<u8> {
    let lone_cr = |at: usize| raw_event[at] == b'\r' && raw_event.get(at + 1) != Some(&b'\n');
    if !(0..raw_event.len()).any(lone_cr) {
        return raw_event;
    }
    let mut out = Vec::with_capacity(raw_event.len());
    let mut at = 0;
    while at < raw_event.len() {
        if raw_event[at] == b'\r' {
            out.push(b'\n');
            if raw_event.get(at + 1) == Some(&b'\n') {
                at += 1;
            }
        } else {
            out.push(raw_event[at]);
        }
        at += 1;
    }
    out
}

/// Whether `raw_event` is exactly one complete event, read as closed input.
pub(crate) fn is_one_complete_sse_event(raw_event: &[u8]) -> bool {
    next_closed_sse_event_bounds(raw_event, 0)
        .is_some_and(|(start, end)| start == 0 && end == raw_event.len())
}

/// Every complete event of a closed input, in order; a final unterminated
/// fragment is left out.
#[cfg(test)]
pub(crate) fn closed_sse_events(buffer: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut offset = 0;
    std::iter::from_fn(move || {
        let (start, end) = next_closed_sse_event_bounds(buffer, offset)?;
        offset = end;
        Some(&buffer[start..end])
    })
}

/// For a consumer that frames one byte at a time: the end of the event in
/// `buffer`, given that it held no complete event before its last byte was
/// pushed. By the live rule of [`next_complete_sse_event_bounds`], only the last
/// six bytes can hold the blank line that byte completed (a blank line is at
/// most four bytes, and a final lone CR is decided by the byte after it). When
/// that byte decided a lone CR, it is not part of the event: it opens the next
/// one, so the end is short of the buffer's.
pub(crate) fn event_end_after_push(buffer: &[u8]) -> Option<usize> {
    let from = buffer.len().saturating_sub(6);
    let (start, len) = next_sse_delimiter(&buffer[from..], Input::Live)?;
    Some(from + start + len)
}

/// Whether more bytes may still follow the buffer's last one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Input {
    Live,
    Closed,
}

fn event_bounds(buffer: &[u8], start: usize, input: Input) -> Option<(usize, usize)> {
    if start > buffer.len() {
        return None;
    }
    let (end, delimiter_len) = next_sse_delimiter(&buffer[start..], input)?;
    let event_end = start.checked_add(end)?.checked_add(delimiter_len)?;
    Some((start, event_end))
}

/// A line terminator at `at`: its length, or `None` when `at` holds no
/// terminator, or holds a CR as the last byte of live input (it may be the
/// first half of a CRLF, so its length is not known yet).
fn line_terminator_len(buffer: &[u8], at: usize, input: Input) -> Option<usize> {
    match buffer.get(at)? {
        b'\n' => Some(1),
        b'\r' => match buffer.get(at + 1) {
            Some(b'\n') => Some(2),
            Some(_) => Some(1),
            None if input == Input::Closed => Some(1),
            None => None,
        },
        _ => None,
    }
}

/// The first blank line: an event ends where a line terminator (CRLF, LF or a
/// lone CR, as the SSE specification defines them) is followed by another.
/// Returns the first terminator's index and the length of both. Clients parse
/// every one of these forms, so a form missed here would let a tool call reach
/// the client inside a frame read as unparsed passthrough (Batch A sweep).
///
/// A CR as the last byte waits for the next one, so an event's end never
/// depends on where the transport split the stream. One pass over the bytes:
/// separate searches per delimiter form would rescan the whole tail for every
/// event in a burst.
fn next_sse_delimiter(buffer: &[u8], input: Input) -> Option<(usize, usize)> {
    let mut index = 0;
    while index < buffer.len() {
        if !matches!(buffer[index], b'\n' | b'\r') {
            index += 1;
            continue;
        }
        let first = line_terminator_len(buffer, index, input)?;
        let next = index + first;
        if next == buffer.len() {
            return None;
        }
        if matches!(buffer[next], b'\n' | b'\r') {
            let second = line_terminator_len(buffer, next, input)?;
            return Some((index, first + second));
        }
        index = next;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::next_complete_sse_event_bounds;

    #[test]
    fn complete_event_bounds_wait_for_fragmented_delimiter() {
        let mut buffer = b"data: one\n".to_vec();
        assert!(next_complete_sse_event_bounds(&buffer, 0).is_none());

        buffer.extend_from_slice(b"\ndata: two\n\n");
        let (first_start, first_end) = next_complete_sse_event_bounds(&buffer, 0).unwrap();
        assert_eq!(&buffer[first_start..first_end], b"data: one\n\n");
        let (second_start, second_end) =
            next_complete_sse_event_bounds(&buffer, first_end).unwrap();
        assert_eq!(&buffer[second_start..second_end], b"data: two\n\n");
    }

    #[test]
    fn incremental_scanner_handles_split_delimiters_and_stays_linear() {
        use super::{IncrementalSseScanner, SseScanBudgetExceeded};

        for (chunks, expected) in [
            (
                vec!["data: one\n", "\ndata: two\r", "\n\r", "\n"],
                vec![b"data: one\n\n".as_slice(), b"data: two\r\n\r\n".as_slice()],
            ),
            (
                vec!["data: cr\r", "\r", "data: next\n\n"],
                vec![b"data: cr\r\r".as_slice(), b"data: next\n\n".as_slice()],
            ),
            (
                vec!["data: mixed\n", "\r", "data: tail\r", "\nx\n\n"],
                vec![
                    b"data: mixed\n\r".as_slice(),
                    b"data: tail\r\nx\n\n".as_slice(),
                ],
            ),
        ] {
            let mut pending = Vec::new();
            let mut scanner = IncrementalSseScanner::with_scan_budget(1024);
            let mut frames = Vec::new();
            for chunk in chunks {
                pending.extend_from_slice(chunk.as_bytes());
                let mut consumed = 0;
                while let Some((start, end)) =
                    scanner.next_event_bounds(&pending, consumed).unwrap()
                {
                    consumed = end;
                    frames.push(pending[start..end].to_vec());
                }
                pending.drain(..consumed);
                scanner.on_drain(consumed);
            }
            let expected_vecs: Vec<Vec<u8>> = expected.into_iter().map(<[u8]>::to_vec).collect();
            assert_eq!(frames, expected_vecs);
        }

        // Single 2000-byte event delivered 1 byte at a time must scan linearly.
        let mut payload = b"data: ".to_vec();
        payload.extend(std::iter::repeat_n(b'a', 2000));
        payload.extend_from_slice(b"\r\n\r\n");
        let mut pending = Vec::new();
        let mut scanner = IncrementalSseScanner::with_scan_budget(payload.len() * 4);
        let mut got = Vec::new();
        for byte in payload.iter().copied() {
            pending.push(byte);
            let mut consumed = 0;
            while let Some((start, end)) = scanner.next_event_bounds(&pending, consumed).unwrap() {
                consumed = end;
                got.push(pending[start..end].to_vec());
            }
            pending.drain(..consumed);
            scanner.on_drain(consumed);
        }
        assert_eq!(got, vec![payload.clone()]);
        assert!(
            scanner.scanned_bytes() <= payload.len() * 2,
            "expected linear scan work, got {} for {} bytes",
            scanner.scanned_bytes(),
            payload.len()
        );

        // Exhausting the aggregate scan budget fails closed.
        let mut tiny = IncrementalSseScanner::with_scan_budget(4);
        assert_eq!(
            tiny.next_event_bounds(b"data: 123456\n\n", 0),
            Err(SseScanBudgetExceeded)
        );
    }

    #[test]
    fn output_leakage_native_limits_shared_sse_delimiters_keep_first_event() {
        for (buffer, ends) in [
            (b"a\n\nb\r\n\r\nc".as_slice(), [3, 8]),
            (b"a\r\n\r\nb\n\nc".as_slice(), [5, 8]),
            (b"a\r\n\r\n\n\nc".as_slice(), [5, 7]),
        ] {
            assert_eq!(
                next_complete_sse_event_bounds(buffer, 0),
                Some((0, ends[0]))
            );
            assert_eq!(
                next_complete_sse_event_bounds(buffer, ends[0]),
                Some((ends[0], ends[1]))
            );
            assert_eq!(next_complete_sse_event_bounds(buffer, ends[1]), None);
        }
        for incomplete in [b"".as_slice(), b"a\n", b"a\r\n\r"] {
            assert_eq!(next_complete_sse_event_bounds(incomplete, 0), None);
        }
    }

    /// Every blank-line form the SSE specification gives an event's end: a line
    /// terminator (CRLF, LF or a lone CR) followed by another, in any mix.
    #[test]
    fn every_blank_line_form_ends_an_event_and_a_trailing_cr_waits() {
        for (delimiter, end) in [
            ("\n\n", 3),
            ("\r\r", 3),
            ("\r\n\r\n", 5),
            ("\n\r\n", 4),
            ("\r\n\n", 4),
            ("\n\r", 3),
            ("\r\n\r", 4),
            ("\r\r\n", 4),
        ] {
            let buffer = format!("a{delimiter}b");
            assert_eq!(
                next_complete_sse_event_bounds(buffer.as_bytes(), 0),
                Some((0, end)),
                "{delimiter:?}"
            );
            // Cut right after the delimiter: a trailing CR may be half a CRLF on live
            // input, and ends its line on closed input (an event already cut out).
            let cut = &buffer.as_bytes()[..end];
            let expected = (!delimiter.ends_with('\r')).then_some((0, end));
            assert_eq!(
                next_complete_sse_event_bounds(cut, 0),
                expected,
                "{delimiter:?} at the end of the buffer"
            );
            assert_eq!(
                super::next_closed_sse_event_bounds(cut, 0),
                Some((0, end)),
                "{delimiter:?} at the end of closed input"
            );
            assert!(super::is_one_complete_sse_event(cut), "{delimiter:?}");
        }
        for incomplete in [b"a\r".as_slice(), b"a\rb\r", b"a\nb\r\n", b"a\r\n"] {
            assert_eq!(super::next_closed_sse_event_bounds(incomplete, 0), None);
        }
        for incomplete in [b"a\r".as_slice(), b"a\rb\r", b"a\nb\r\n"] {
            assert_eq!(next_complete_sse_event_bounds(incomplete, 0), None);
        }
    }

    #[test]
    fn a_lone_cr_ends_a_line_inside_an_event() {
        let event = super::parse_sse(b"event: x\rdata: one\rdata: two\r\n\r\n").unwrap();
        assert_eq!(event.event.as_deref(), Some("x"));
        assert_eq!(event.data, "one\ntwo");
        let lines: Vec<&str> = super::sse_lines("a\r\nb\nc\rd\r\r\ne\r").collect();
        assert_eq!(lines, ["a", "b", "c", "d", "", "e"]);
        assert_eq!(super::sse_lines("").count(), 0);
    }

    /// `str::lines` on the text with every lone CR made an LF: the reference
    /// model for [`super::sse_lines`].
    fn reference_lines(text: &str) -> Vec<String> {
        let mut lf = String::with_capacity(text.len());
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            lf.push(if c == '\r' && chars.peek() != Some(&'\n') {
                '\n'
            } else {
                c
            });
        }
        lf.lines().map(str::to_owned).collect()
    }

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// Frames as a streaming consumer cuts them: append each chunk, take every
    /// complete event from a cursor, compact. Returns the frames and what is left.
    fn frames_by_chunks(chunks: &[&[u8]]) -> (Vec<Vec<u8>>, Vec<u8>) {
        let mut buffer = Vec::new();
        let mut frames = Vec::new();
        for chunk in chunks {
            buffer.extend_from_slice(chunk);
            let mut cursor = 0;
            while let Some((start, end)) = next_complete_sse_event_bounds(&buffer, cursor) {
                assert!(start == cursor && end > start && end <= buffer.len());
                frames.push(buffer[start..end].to_vec());
                cursor = end;
            }
            buffer.drain(..cursor);
        }
        (frames, buffer)
    }

    /// Seeded (`MW_SWEEP_SEED`, `MW_SWEEP_CASES`; the standing rule, #26227):
    /// where the transport splits a stream never moves an event's end. Streams of
    /// lines with every terminator, blank lines of every form, bytes of multi-byte
    /// UTF-8 and stray separators, cut into random chunks (one byte included), give
    /// the frames the whole stream gives; the frames and the remainder are the
    /// input; every frame but the remainder ends in a blank line, and none holds one
    /// before its end.
    #[test]
    fn sweep_frames_do_not_depend_on_where_the_transport_splits() {
        const PIECES: [&[u8]; 14] = [
            b"data: x",
            b"event: e",
            b": c",
            b"data:",
            "é漢😀".as_bytes(),
            b"\n",
            b"\r",
            b"\r\n",
            b"\n\n",
            b"\r\r",
            b"\r\n\r\n",
            b"\n\r\n",
            b"\r\n\r",
            b"id: 7",
        ];
        let setting = |name: &str, default: u64| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(default)
        };
        let seed = setting("MW_SWEEP_SEED", 26391);
        let cases = setting("MW_SWEEP_CASES", 3000);
        let mut rng = SplitMix64(seed);
        let mut split_framed = 0;
        for case in 0..cases {
            let stream: Vec<u8> = (0..1 + rng.below(12))
                .flat_map(|_| PIECES[rng.below(PIECES.len())].iter().copied())
                .collect();
            let (whole, whole_rest) = frames_by_chunks(&[&stream]);
            let mut sizes = Vec::new();
            let mut left = stream.len();
            while left > 0 {
                let width = if rng.below(2) == 0 { 2 } else { 8 };
                let size = (1 + rng.below(width)).min(left);
                sizes.push(size);
                left -= size;
            }
            let mut at = 0;
            let chunks: Vec<&[u8]> = sizes
                .iter()
                .map(|size| {
                    at += size;
                    &stream[at - size..at]
                })
                .collect();
            let (chunked, chunked_rest) = frames_by_chunks(&chunks);
            let shown = format!(
                "seed={seed} case={case} stream={:?} sizes={sizes:?}",
                String::from_utf8_lossy(&stream)
            );
            assert_eq!(
                (&chunked, &chunked_rest),
                (&whole, &whole_rest),
                "{shown}: the chunked frames differ"
            );
            let joined: Vec<u8> = whole.iter().flatten().chain(&whole_rest).copied().collect();
            assert_eq!(
                joined, stream,
                "{shown}: frames and remainder are not the input"
            );
            for frame in &whole {
                // A frame ending in a lone CR was decided by the byte after it, so the
                // check reads the frame short of its last byte: no blank line may
                // complete there.
                assert!(
                    matches!(frame.last(), Some(b'\n' | b'\r'))
                        && super::next_sse_delimiter(&frame[..frame.len() - 1], super::Input::Live)
                            .is_none(),
                    "{shown}: a frame holds a blank line before its end: {:?}",
                    String::from_utf8_lossy(frame)
                );
                // A consumer reading a frame already cut out reads it as closed input:
                // it is exactly one complete event there, whatever its blank line.
                assert!(
                    super::is_one_complete_sse_event(frame),
                    "{shown}: a frame is not one event read as closed input: {:?}",
                    String::from_utf8_lossy(frame)
                );
            }
            // Closed input: the live frames, then the remainder only when its last CR
            // was all that kept it from being an event.
            let closed: Vec<Vec<u8>> = super::closed_sse_events(&stream)
                .map(<[u8]>::to_vec)
                .collect();
            let mut expected = whole.clone();
            if super::is_one_complete_sse_event(&whole_rest) {
                expected.push(whole_rest.clone());
            }
            assert_eq!(closed, expected, "{shown}: closed input frames differ");
            // A consumer framing one byte at a time (token usage's pass-through capture)
            // cuts the same frames and keeps the same remainder.
            let mut by_bytes = Vec::new();
            let mut pending = Vec::new();
            for byte in &stream {
                pending.push(*byte);
                if let Some(end) = super::event_end_after_push(&pending) {
                    let rest = pending.split_off(end);
                    by_bytes.push(std::mem::replace(&mut pending, rest));
                }
            }
            assert_eq!(
                (&by_bytes, &pending),
                (&whole, &whole_rest),
                "{shown}: byte-at-a-time frames differ"
            );
            let text = std::str::from_utf8(&stream).expect("the pieces are UTF-8");
            let lines: Vec<String> = super::sse_lines(text).map(str::to_owned).collect();
            assert_eq!(lines, reference_lines(text), "{shown}: sse_lines differs");
            if whole.len() > 1 && sizes.len() > 1 {
                split_framed += 1;
            }
        }
        assert!(
            split_framed > cases / 4,
            "seed={seed}: only {split_framed} cases framed several events across chunks"
        );
    }
}

/// Seeded inputs for every framer's line-end sweep (review #27036). Each site
/// writes its fixture streams with LF line ends; [`mixed`](line_end_sweep::mixed)
/// rewrites every line end at random as LF, CRLF or a lone CR, the stream's last
/// one a lone CR in half the cases, and [`chunks`](line_end_sweep::chunks) cuts
/// the bytes at random, between a CR and its LF too. The invariant at each site:
/// it reads the events of the LF form, never fails a complete stream, and adds
/// no event. The rows: `bridge_streaming`, `bridge_responses_encoder`,
/// `native_ollama::client_stream`, `native_gemini::transport` and
/// `judge_subscription`. A new framer adds its own.
#[cfg(test)]
pub(crate) mod line_end_sweep {
    use serde_json::Value;

    /// SplitMix64.
    pub(crate) struct Rng(u64);

    impl Rng {
        pub(crate) fn below(&mut self, bound: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            ((z ^ (z >> 31)) % bound as u64) as usize
        }
    }

    fn setting(name: &str, default: u64) -> u64 {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    }

    /// The seed (`MW_SWEEP_SEED`, default 27036), its generator, and the number
    /// of cases (`MW_SWEEP_CASES`, else `default_cases`).
    pub(crate) fn sweep(default_cases: u64) -> (u64, Rng, u64) {
        let seed = setting("MW_SWEEP_SEED", 27036);
        (seed, Rng(seed), setting("MW_SWEEP_CASES", default_cases))
    }

    /// `lf`, written with LF line ends only, with each line end replaced at
    /// random by LF, CRLF or a lone CR. A lone CR is never followed by the LF of
    /// an empty next line: the two would read as one CRLF, which is another
    /// stream. With `final_cr`, the last line end is a lone CR, so the stream
    /// ends in one.
    pub(crate) fn mixed(lf: &[u8], rng: &mut Rng, final_cr: bool) -> Vec<u8> {
        assert!(!lf.contains(&b'\r'), "fixtures are written with LF only");
        let last = lf.iter().rposition(|byte| *byte == b'\n');
        let mut out = Vec::with_capacity(lf.len() + lf.len() / 8);
        let mut after_lone_cr = false;
        for (index, byte) in lf.iter().enumerate() {
            if *byte != b'\n' {
                out.push(*byte);
                after_lone_cr = false;
                continue;
            }
            let form = if final_cr && Some(index) == last {
                2
            } else if after_lone_cr {
                1 + rng.below(2)
            } else {
                rng.below(3)
            };
            match form {
                0 => out.push(b'\n'),
                1 => out.extend_from_slice(b"\r\n"),
                _ => out.push(b'\r'),
            }
            after_lone_cr = form == 2;
        }
        out
    }

    /// `stream` cut at random sizes, and between the CR and the LF of a CRLF in
    /// about half of them.
    pub(crate) fn chunks(stream: &[u8], rng: &mut Rng) -> Vec<Vec<u8>> {
        let mut cuts = Vec::new();
        let mut at = 0;
        while at < stream.len() {
            at += match rng.below(4) {
                0 => 1,
                1 => 2,
                2 => 1 + rng.below(16),
                _ => 1 + rng.below(200),
            };
            if at < stream.len() {
                cuts.push(at);
            }
        }
        for index in 1..stream.len() {
            if stream[index - 1] == b'\r' && stream[index] == b'\n' && rng.below(2) == 0 {
                cuts.push(index);
            }
        }
        cuts.sort_unstable();
        cuts.dedup();
        let mut out = Vec::with_capacity(cuts.len() + 1);
        let mut from = 0;
        for cut in cuts {
            out.push(stream[from..cut].to_vec());
            from = cut;
        }
        out.push(stream[from..].to_vec());
        out
    }

    /// A site's output read back for comparing two runs: each event's name and
    /// data (JSON where it parses), with what differs between runs blanked
    /// (UUIDs, `created` times), then any bytes after the last event.
    pub(crate) fn events(output: &[u8]) -> Vec<(Option<String>, Value)> {
        let mut events = Vec::new();
        let mut end = 0;
        while let Some((start, stop)) = super::next_closed_sse_event_bounds(output, end) {
            end = stop;
            let Some(sse) = super::parse_sse(&output[start..stop]) else {
                continue;
            };
            let mut data = serde_json::from_str(&sse.data).unwrap_or(Value::String(sse.data));
            scrub(&mut data);
            events.push((sse.event, data));
        }
        if end < output.len() {
            events.push((
                Some("<bytes after the last event>".into()),
                Value::String(String::from_utf8_lossy(&output[end..]).into_owned()),
            ));
        }
        events
    }

    /// Bytes shown with their line ends visible, for a failure message.
    pub(crate) fn shown(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).escape_debug().to_string()
    }

    fn scrub(value: &mut Value) {
        match value {
            Value::Object(map) => {
                for (key, item) in map.iter_mut() {
                    if matches!(key.as_str(), "created" | "created_at") && item.is_number() {
                        *item = Value::from(0);
                    } else {
                        scrub(item);
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(scrub),
            Value::String(text) => *text = without_uuids(text),
            _ => {}
        }
    }

    fn without_uuids(text: &str) -> String {
        const SHAPE: &[u8; 36] = b"xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx";
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut index = 0;
        while index < bytes.len() {
            let uuid = bytes.len() - index >= SHAPE.len()
                && SHAPE
                    .iter()
                    .zip(&bytes[index..index + SHAPE.len()])
                    .all(|(shape, byte)| {
                        if *shape == b'-' {
                            *byte == b'-'
                        } else {
                            byte.is_ascii_hexdigit()
                        }
                    });
            if uuid {
                out.push_str("<uuid>");
                index += SHAPE.len();
            } else {
                let ch = text[index..]
                    .chars()
                    .next()
                    .expect("index is on a char boundary");
                out.push(ch);
                index += ch.len_utf8();
            }
        }
        out
    }

    #[test]
    fn mixed_line_ends_keep_the_stream_and_end_in_a_lone_cr_when_asked() {
        let lf = b"event: a\ndata: 1\n\ndata: 2\n\n";
        let (seed, mut rng, cases) = sweep(200);
        let mut forms = [0usize; 3];
        for case in 0..cases {
            let final_cr = case % 2 == 0;
            let stream = mixed(lf, &mut rng, final_cr);
            for (index, byte) in stream.iter().enumerate() {
                let before = index.checked_sub(1).map(|at| stream[at]);
                let after = stream.get(index + 1);
                match (byte, before, after) {
                    (b'\n', Some(b'\r'), _) => forms[1] += 1,
                    (b'\n', _, _) => forms[0] += 1,
                    (b'\r', _, Some(b'\n')) => {}
                    (b'\r', _, _) => forms[2] += 1,
                    _ => {}
                }
            }
            let read: Vec<_> = super::closed_sse_events(&stream)
                .filter_map(super::parse_sse)
                .map(|sse| (sse.event, sse.data))
                .collect();
            assert_eq!(
                read,
                vec![
                    (Some("a".to_owned()), "1".to_owned()),
                    (None, "2".to_owned())
                ],
                "seed={seed} case={case}: {}",
                shown(&stream)
            );
            if final_cr {
                assert_eq!(stream.last(), Some(&b'\r'), "seed={seed} case={case}");
            }
            let pieces = chunks(&stream, &mut rng);
            assert_eq!(pieces.concat(), stream, "seed={seed} case={case}");
        }
        assert!(
            forms.iter().all(|count| *count > 0),
            "seed={seed}: a line-end form never came up: {forms:?}"
        );
    }
}
