use serde::{Deserialize, Serialize};

const VALID_INTERVALS: &[u64] = &[30, 60, 300];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UptimeMonitoringConfig {
    #[serde(default)]
    pub enabled: bool,

    #[serde(default)]
    pub endpoints: Vec<UptimeEndpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(format!(
                "uptime endpoint url must start with http:// or https://, got: {url}"
            ));
        }
        if url.len() > 2048 {
            return Err(format!("uptime endpoint url is not a valid URL: {url}"));
        }
        if let Err(err) = crate::egress_policy::validate_configured_http_url_syntax(url) {
            return Err(format!("uptime endpoint url is not allowed: {err}"));
        }
        crate::egress::validate_http_url(url, crate::egress::TrustZone::OperatorEndpoint, None)
            .map_err(|error| format!("uptime endpoint url is disallowed: {error}"))?;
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
}
