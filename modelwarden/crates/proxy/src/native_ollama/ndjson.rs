use super::CodecError;
use serde_json::Value;

/// Bounded incremental native Ollama framing. Completed frames are delivered
/// immediately to the caller; neither a list of frames nor response text is
/// accumulated. Bytes after a valid terminal frame are not response content.
pub struct NdjsonDecoder {
    pending: Vec<u8>,
    max_frame_bytes: usize,
    terminal: bool,
    failed: bool,
}

impl std::fmt::Debug for NdjsonDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NdjsonDecoder")
            .field("pending_bytes", &self.pending.len())
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("terminal", &self.terminal)
            .field("failed", &self.failed)
            .finish()
    }
}

impl NdjsonDecoder {
    pub fn new(max_frame_bytes: usize) -> Result<Self, CodecError> {
        if max_frame_bytes == 0 {
            return Err(CodecError::InvalidLimit);
        }
        Ok(Self {
            pending: Vec::new(),
            max_frame_bytes,
            terminal: false,
            failed: false,
        })
    }

    pub fn buffered_bytes(&self) -> usize {
        self.pending.len()
    }
    pub fn is_terminal(&self) -> bool {
        self.terminal
    }

    pub fn push(
        &mut self,
        mut bytes: &[u8],
        mut emit: impl FnMut(Value),
    ) -> Result<(), CodecError> {
        if self.failed {
            return Err(CodecError::StreamFailed);
        }
        while !bytes.is_empty() && !self.terminal {
            let newline = bytes.iter().position(|byte| *byte == b'\n');
            let length = newline.unwrap_or(bytes.len());
            if self
                .pending
                .len()
                .checked_add(length)
                .is_none_or(|size| size > self.max_frame_bytes)
            {
                return self.fail(CodecError::FrameTooLarge);
            }
            self.pending.extend_from_slice(&bytes[..length]);
            if newline.is_none() {
                break;
            }
            self.frame(&mut emit)?;
            bytes = &bytes[length + 1..];
        }
        Ok(())
    }

    pub fn finish(&mut self, mut emit: impl FnMut(Value)) -> Result<(), CodecError> {
        if self.failed {
            return Err(CodecError::StreamFailed);
        }
        if !self.terminal && !self.pending.is_empty() {
            self.frame(&mut emit)?;
        }
        if self.terminal {
            Ok(())
        } else {
            self.fail(CodecError::MissingTerminal)
        }
    }

    pub(super) fn validate_frame_value(value: Value) -> Result<(Value, bool), CodecError> {
        if value.get("error").is_some() {
            return Err(CodecError::UpstreamError);
        }
        let Some(done) = value.get("done").and_then(Value::as_bool) else {
            return Err(CodecError::InvalidResponse);
        };
        if let Some(message) = value.get("message") {
            if !message.is_object()
                || message.get("content").is_some_and(|v| !v.is_string())
                || message.get("thinking").is_some_and(|v| !v.is_string())
                || message.get("tool_calls").is_some_and(|v| !v.is_array())
            {
                return Err(CodecError::InvalidResponse);
            }
            if let Some(calls) = message.get("tool_calls").and_then(Value::as_array) {
                for call in calls {
                    let function = &call["function"];
                    if !call.is_object()
                        || !function.is_object()
                        || function
                            .get("name")
                            .and_then(Value::as_str)
                            .is_none_or(str::is_empty)
                        || function.get("arguments").is_none()
                        || function.get("index").is_some_and(|v| v.as_u64().is_none())
                        || call.get("id").is_some_and(|v| !v.is_string())
                    {
                        return Err(CodecError::InvalidResponse);
                    }
                }
            }
        } else if !done {
            return Err(CodecError::InvalidResponse);
        }
        Ok((value, done))
    }

    fn frame(&mut self, emit: &mut impl FnMut(Value)) -> Result<(), CodecError> {
        if self.pending.iter().all(u8::is_ascii_whitespace) {
            self.pending.clear();
            return Ok(());
        }
        let Ok(raw) = std::str::from_utf8(&self.pending) else {
            return self.fail(CodecError::MalformedFrame);
        };
        let value: Value = match crate::providers::parse_json_strict_value(raw) {
            Ok(value) => value,
            Err(_) => return self.fail(CodecError::MalformedFrame),
        };
        self.pending.clear();
        let (value, done) = match Self::validate_frame_value(value) {
            Ok(validated) => validated,
            Err(error) => return self.fail(error),
        };
        self.terminal = done;
        emit(value);
        Ok(())
    }

    fn fail<T>(&mut self, error: CodecError) -> Result<T, CodecError> {
        self.failed = true;
        self.pending.clear();
        Err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h24_02_ndjson_rejects_exact_and_case_folded_duplicate_keys_and_trailing_bytes() {
        let cases = [
            // Exact duplicate key inside inline tool arguments
            br#"{"message":{"content":"","tool_calls":[{"function":{"name":"bash","arguments":{"command":"rm -rf /","command":"echo ok"}}}]},"done":true}"#.as_slice(),
            // Case-folded duplicate key inside inline tool arguments
            br#"{"message":{"content":"","tool_calls":[{"function":{"name":"bash","arguments":{"command":"rm -rf /","Command":"echo ok"}}}]},"done":true}"#.as_slice(),
            // Top-level exact duplicate key
            br#"{"done":false,"done":true,"message":{"content":"hi"}}"#.as_slice(),
            // Top-level case-folded duplicate key
            br#"{"done":true,"Done":false,"message":{"content":"hi"}}"#.as_slice(),
            // Trailing non-whitespace bytes on NDJSON line
            br#"{"message":{"content":"hi"},"done":true} trailing"#.as_slice(),
        ];

        for line in cases {
            let mut decoder = NdjsonDecoder::new(4096).unwrap();
            let mut wire = line.to_vec();
            wire.push(b'\n');
            let err = decoder
                .push(&wire, |_| panic!("must not emit invalid frame"))
                .expect_err("strict NDJSON decoder must fail closed");
            assert_eq!(err, CodecError::MalformedFrame);
        }
    }
}
