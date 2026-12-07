//! Native Gemini GenerateContent transport, normalized before tool safety.
//! Explicit native endpoints are separate from Gemini-labelled Chat gateways.
use mw_core::types::{ProviderEntry, ProviderFormat};

mod request;
pub(crate) use request::from_chat_request;
mod normalizer;
#[cfg(test)]
pub(crate) use normalizer::Normalizer;
mod transport;
pub(crate) use transport::{forward, prepare_native_request};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodecError {
    InvalidEndpoint,
    InvalidRequest,
    UnsupportedParameter,
    InvalidMessage,
    InvalidToolHistory,
    ConflictingControl,
    InvalidResponse,
    FrameTooLarge,
    MissingTerminal,
    FirstFrameTimeout,
    ReadFailed,
}

impl std::fmt::Display for CodecError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidEndpoint => "invalid native Gemini endpoint or model",
            Self::InvalidRequest => "invalid native Gemini request",
            Self::UnsupportedParameter => {
                "request control is not supported by the native Gemini adapter"
            }
            Self::InvalidMessage => "invalid or unsupported native Gemini message content",
            Self::InvalidToolHistory => {
                "native Gemini tool history has invalid arguments or mismatched call identity"
            }
            Self::ConflictingControl => "conflicting native Gemini generation controls",
            Self::InvalidResponse => "invalid native Gemini response",
            Self::FrameTooLarge => "native Gemini response frame or tool count exceeds its limit",
            Self::MissingTerminal => "native Gemini response ended without a terminal candidate",
            Self::FirstFrameTimeout => "native Gemini first response frame timed out",
            Self::ReadFailed => "native Gemini response read failed",
        })
    }
}

impl std::error::Error for CodecError {}

pub(crate) fn is_native(entry: &ProviderEntry) -> bool {
    !entry.transparent_forward && native_endpoint(entry)
}

/// Parsed path/host only: query strings cannot opt a compatibility route into
/// another protocol. A local peer can opt in with a full GenerateContent URL.
pub(crate) fn native_endpoint(entry: &ProviderEntry) -> bool {
    if entry.format != ProviderFormat::Gemini {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(&entry.endpoint) else {
        return false;
    };
    let path = url.path().trim_end_matches('/');
    (url.host_str() == Some("generativelanguage.googleapis.com")
        && matches!(path, "" | "/v1" | "/v1beta"))
        || path.ends_with("/models")
        || path.rsplit_once("/models/").is_some_and(|(_, resource)| {
            !resource.contains('/')
                && (resource.ends_with(":generateContent")
                    || resource.ends_with(":streamGenerateContent"))
        })
}

pub(crate) fn request_url(entry: &ProviderEntry, stream: bool) -> Result<String, CodecError> {
    if !native_endpoint(entry) {
        return Err(CodecError::InvalidEndpoint);
    }
    let model = entry.model.strip_prefix("models/").unwrap_or(&entry.model);
    if model.is_empty()
        || !model
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CodecError::InvalidEndpoint);
    }
    let mut url = reqwest::Url::parse(&entry.endpoint).map_err(|_| CodecError::InvalidEndpoint)?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(CodecError::InvalidEndpoint);
    }
    let path = url.path().trim_end_matches('/');
    let prefix = if let Some((prefix, _)) = path.rsplit_once("/models/") {
        prefix
    } else if let Some(prefix) = path.strip_suffix("/models") {
        prefix
    } else if path.is_empty() {
        "/v1beta"
    } else {
        path
    };
    let method = if stream {
        "streamGenerateContent"
    } else {
        "generateContent"
    };
    let path = format!("{prefix}/models/{model}:{method}");
    url.set_path(&path);
    let query: Vec<_> = url
        .query_pairs()
        .filter(|(key, _)| key != "alt")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    url.set_query(None);
    if !query.is_empty() || stream {
        let mut pairs = url.query_pairs_mut();
        pairs.extend_pairs(query);
        if stream {
            pairs.append_pair("alt", "sse");
        }
    }
    url.set_fragment(None);
    Ok(url.into())
}

#[cfg(test)]
mod tests;
