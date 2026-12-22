use serde::{Deserialize, Serialize};

const VALID_INTERVALS: &[u64] = &[30, 60, 300];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UptimeMonitoringConfig {
    #[serde(default)]
    pub enabled: bool,

    #[serde(default)]
    pub endpoints: Vec<UptimeEndpoint>,
}

/// Sanitize an uptime endpoint URL for logs, `Debug`, API overviews, and
/// validation errors by stripping userinfo, query parameters, and fragments.
pub(crate) fn sanitize_uptime_url_for_display(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(mut parsed) = url::Url::parse(trimmed) {
        let had_userinfo = !parsed.username().is_empty() || parsed.password().is_some();
        let had_query = parsed.query().is_some();
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        parsed.set_query(None);
        parsed.set_fragment(None);
        let mut out = parsed.to_string();
        if had_userinfo && let Some(sep) = out.find("://") {
            out.insert_str(sep + 3, "<redacted>@");
        }
        if had_query {
            out.push_str("?<redacted>");
        }
        return out;
    }
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let (base, had_query) = match without_frag.split_once('?') {
        Some((b, _)) => (b, true),
        None => (without_frag, false),
    };
    let mut sanitized = if let Some((scheme, rest)) = base.split_once("://") {
        let authority_end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let path = &rest[authority_end..];
        let clean_auth = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host);
        let prefix = if authority.contains('@') {
            "<redacted>@"
        } else {
            ""
        };
        format!("{scheme}://{prefix}{clean_auth}{path}")
    } else {
        crate::redaction::redact_text(base)
    };
    if had_query {
        sanitized.push_str("?<redacted>");
    }
    sanitized
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UptimeEndpoint {
    pub name: String,

    pub url: String,

    #[serde(default = "default_uptime_method")]
    pub method: String,

    #[serde(default = "default_uptime_expected_status_min")]
    pub expected_status_min: u16,

    #[serde(default = "default_uptime_expected_status_max")]
    pub expected_status_max: u16,

    #[serde(default = "default_uptime_timeout_secs")]
    pub timeout_secs: u64,

    #[serde(default = "default_uptime_interval_seconds")]
    pub interval_seconds: u64,
}

impl std::fmt::Debug for UptimeEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UptimeEndpoint")
            .field("name", &self.name)
            .field("url", &sanitize_uptime_url_for_display(&self.url))
            .field("method", &self.method)
            .field("expected_status_min", &self.expected_status_min)
            .field("expected_status_max", &self.expected_status_max)
            .field("timeout_secs", &self.timeout_secs)
            .field("interval_seconds", &self.interval_seconds)
            .finish()
    }
}

impl UptimeMonitoringConfig {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        let mut names = std::collections::HashSet::new();
        for endpoint in &self.endpoints {
            if let Err(error) = endpoint.validate() {
                errors.push(error);
            }
            if !names.insert(&endpoint.name) {
                errors.push("uptime endpoint names must be unique".to_string());
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

impl UptimeEndpoint {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("uptime endpoint name must not be empty".to_string());
        }
        if self.url.trim().is_empty() {
            return Err("uptime endpoint url must not be empty".to_string());
        }
        let url = self.url.trim();
        let safe_url = sanitize_uptime_url_for_display(url);
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(format!(
                "uptime endpoint url must start with http:// or https://, got: {safe_url}"
            ));
        }
        if url.len() > 2048 {
            return Err(format!(
                "uptime endpoint url exceeds maximum length: {safe_url}"
            ));
        }
        if crate::egress_policy::validate_configured_http_url_syntax(url).is_err() {
            return Err(format!("uptime endpoint url is not allowed: {safe_url}"));
        }
        crate::egress::validate_http_url(url, crate::egress::TrustZone::OperatorEndpoint, None)
            .map_err(|_| format!("uptime endpoint url is disallowed: {safe_url}"))?;
        if !matches!(self.method.to_uppercase().as_str(), "GET" | "HEAD" | "POST") {
            return Err(format!(
                "uptime endpoint method must be GET, HEAD, or POST, got: {}",
                self.method
            ));
        }
        if !(100..=599).contains(&self.expected_status_min)
            || !(100..=599).contains(&self.expected_status_max)
        {
            return Err("uptime expected status codes must be between 100 and 599".to_string());
        }
        if self.expected_status_min > self.expected_status_max {
            return Err(format!(
                "uptime endpoint expected_status_min ({}) must be <= expected_status_max ({})",
                self.expected_status_min, self.expected_status_max
            ));
        }
        if self.timeout_secs < 1 || self.timeout_secs > 120 {
            return Err(format!(
                "uptime endpoint timeout_secs must be between 1 and 120, got: {}",
                self.timeout_secs
            ));
        }
        if !VALID_INTERVALS.contains(&self.interval_seconds) {
            return Err(format!(
                "uptime endpoint interval_seconds must be 30, 60, or 300, got: {}",
                self.interval_seconds
            ));
        }
        Ok(())
    }
}

fn default_uptime_method() -> String {
    "GET".to_string()
}

fn default_uptime_expected_status_min() -> u16 {
    200
}

fn default_uptime_expected_status_max() -> u16 {
    299
}

fn default_uptime_timeout_secs() -> u64 {
    10
}

fn default_uptime_interval_seconds() -> u64 {
    60
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_endpoint_validation_passes() {
        let ep = UptimeEndpoint {
            name: "my-api".to_string(),
            url: "https://example.com/health".to_string(),
            method: "GET".to_string(),
            expected_status_min: 200,
            expected_status_max: 299,
            timeout_secs: 10,
            interval_seconds: 60,
        };
        assert!(ep.validate().is_ok());
    }

    #[test]
    fn endpoint_rejects_empty_name() {
        let ep = UptimeEndpoint {
            name: "".to_string(),
            url: "https://example.com".to_string(),
            ..default_endpoint()
        };
        assert!(ep.validate().is_err());
    }

    #[test]
    fn endpoint_rejects_missing_url() {
        let ep = UptimeEndpoint {
            name: "test".to_string(),
            url: "".to_string(),
            ..default_endpoint()
        };
        assert!(ep.validate().is_err());
    }

    #[test]
    fn endpoint_rejects_non_http_url() {
        let ep = UptimeEndpoint {
            name: "test".to_string(),
            url: "ws://bad.example.com".to_string(),
            ..default_endpoint()
        };
        assert!(ep.validate().is_err());
    }

    #[test]
    fn endpoint_rejects_invalid_url() {
        let ep = UptimeEndpoint {
            name: "test".to_string(),
            url: "http://".to_string(),
            ..default_endpoint()
        };
        assert!(ep.validate().is_err());
    }

    #[test]
    fn endpoint_rejects_bad_method() {
        let ep = UptimeEndpoint {
            name: "test".to_string(),
            url: "https://example.com".to_string(),
            method: "DELETE".to_string(),
            ..default_endpoint()
        };
        assert!(ep.validate().is_err());
    }

    #[test]
    fn endpoint_accepts_head_method() {
        let ep = UptimeEndpoint {
            name: "test".to_string(),
            url: "https://example.com".to_string(),
            method: "HEAD".to_string(),
            ..default_endpoint()
        };
        assert!(ep.validate().is_ok());
    }

    #[test]
    fn endpoint_rejects_status_min_greater_than_max() {
        let ep = UptimeEndpoint {
            name: "test".to_string(),
            url: "https://example.com".to_string(),
            expected_status_min: 500,
            expected_status_max: 200,
            ..default_endpoint()
        };
        assert!(ep.validate().is_err());
    }

    #[test]
    fn endpoint_rejects_timeout_too_small() {
        let ep = UptimeEndpoint {
            name: "test".to_string(),
            url: "https://example.com".to_string(),
            timeout_secs: 0,
            ..default_endpoint()
        };
        assert!(ep.validate().is_err());
    }

    #[test]
    fn endpoint_rejects_timeout_too_large() {
        let ep = UptimeEndpoint {
            name: "test".to_string(),
            url: "https://example.com".to_string(),
            timeout_secs: 121,
            ..default_endpoint()
        };
        assert!(ep.validate().is_err());
    }

    #[test]
    fn endpoint_rejects_invalid_interval() {
        let ep = UptimeEndpoint {
            name: "test".to_string(),
            url: "https://example.com".to_string(),
            interval_seconds: 45,
            ..default_endpoint()
        };
        assert!(ep.validate().is_err());
    }

    #[test]
    fn endpoint_accepts_30s_interval() {
        let ep = UptimeEndpoint {
            name: "test".to_string(),
            url: "https://example.com".to_string(),
            interval_seconds: 30,
            ..default_endpoint()
        };
        assert!(ep.validate().is_ok());
    }

    #[test]
    fn endpoint_accepts_300s_interval() {
        let ep = UptimeEndpoint {
            name: "test".to_string(),
            url: "https://example.com".to_string(),
            interval_seconds: 300,
            ..default_endpoint()
        };
        assert!(ep.validate().is_ok());
    }

    fn default_endpoint() -> UptimeEndpoint {
        UptimeEndpoint {
            name: "test".to_string(),
            url: "https://example.com".to_string(),
            method: "GET".to_string(),
            expected_status_min: 200,
            expected_status_max: 299,
            timeout_secs: 10,
            interval_seconds: 60,
        }
    }
}

#[cfg(test)]
mod monitoring_validation_tests {
    use super::*;
    use crate::config::{ModelWardenConfig, validate_config};

    #[test]
    fn global_config_validation_rejects_invalid_and_duplicate_endpoints() {
        let endpoint: UptimeEndpoint = serde_json::from_value(
            serde_json::json!({"name":"health","url":"https://example.com"}),
        )
        .unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.uptime_monitoring.endpoints = vec![endpoint.clone(), endpoint.clone()];
        assert!(validate_config(&config).is_err());
        config.uptime_monitoring.endpoints = vec![endpoint];
        assert!(validate_config(&config).is_ok());
        for status in [0, 99, 600, 999] {
            config.uptime_monitoring.endpoints[0].expected_status_max = status;
            assert!(validate_config(&config).is_err());
        }
        config.uptime_monitoring.endpoints[0].expected_status_min = 100;
        config.uptime_monitoring.endpoints[0].expected_status_max = 599;
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn debug_and_validation_errors_sanitize_uptime_url_credentials() {
        let ep = UptimeEndpoint {
            name: "secret-ep".into(),
            url: "https://alice:hunter2@api.example.test/health?token=TOPSECRET#frag".into(),
            method: "GET".into(),
            expected_status_min: 200,
            expected_status_max: 299,
            timeout_secs: 10,
            interval_seconds: 60,
        };
        let dbg = format!("{ep:?}");
        assert!(!dbg.contains("hunter2") && !dbg.contains("TOPSECRET") && !dbg.contains("frag"));
        assert!(dbg.contains("<redacted>@") && dbg.contains("?<redacted>"));

        let err = ep.validate().unwrap_err();
        assert!(!err.contains("hunter2") && !err.contains("TOPSECRET") && !err.contains("frag"));
    }
}
