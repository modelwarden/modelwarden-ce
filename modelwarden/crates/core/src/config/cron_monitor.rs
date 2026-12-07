use serde::{Deserialize, Serialize};

pub const INTERNAL_CRON_JOB_NAMES: &[&str] =
    &["license-heartbeat", "health-probe", "uptime-monitor"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CronJobConfig {
    pub name: String,

    pub expected_cadence_secs: u64,

    pub grace_secs: u64,
}

impl CronJobConfig {
    pub fn validate(&self) -> Result<(), String> {
        let valid_name = !self.name.is_empty()
            && self.name.len() <= 64
            && self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        if !valid_name {
            return Err(format!(
                "cron job name must be 1-64 ASCII alphanumeric, '_' or '-' characters, got: {}",
                self.name
            ));
        }
        if self.expected_cadence_secs == 0 || self.expected_cadence_secs > 86_400 {
            return Err(format!(
                "cron job expected_cadence_secs must be between 1 and 86400, got: {}",
                self.expected_cadence_secs
            ));
        }
        if self.grace_secs == 0 || self.grace_secs > 86_400 {
            return Err(format!(
                "cron job grace_secs must be between 1 and 86400, got: {}",
                self.grace_secs
            ));
        }
        Ok(())
    }
}

pub fn default_cron_jobs() -> Vec<CronJobConfig> {
    vec![
        CronJobConfig {
            name: "license-heartbeat".to_string(),
            expected_cadence_secs: 60,
            grace_secs: 120,
        },
        CronJobConfig {
            name: "health-probe".to_string(),
            expected_cadence_secs: 30,
            grace_secs: 60,
        },
        CronJobConfig {
            name: "uptime-monitor".to_string(),
            expected_cadence_secs: 30,
            grace_secs: 60,
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronMonitoringConfig {
    #[serde(default)]
    pub enabled: bool,

    #[serde(default = "default_cron_jobs")]
    pub jobs: Vec<CronJobConfig>,
}

impl Default for CronMonitoringConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            jobs: default_cron_jobs(),
        }
    }
}

impl CronMonitoringConfig {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        let mut names = std::collections::HashSet::new();
        for (index, job) in self.jobs.iter().enumerate() {
            let prefix = format!("cron_monitoring.jobs[{index}]");
            if !names.insert(job.name.as_str()) {
                errors.push(format!("{prefix}.name '{}' is duplicated", job.name));
            }
            if let Err(error) = job.validate() {
                errors.push(format!("{prefix}: {error}"));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_cron_jobs_are_modelwarden_internal_jobs() {
        let jobs = default_cron_jobs();
        assert_eq!(jobs.len(), 3);
        assert!(jobs.iter().any(|job| job.name == "license-heartbeat"));
        assert!(jobs.iter().any(|job| job.name == "health-probe"));
        assert!(jobs.iter().any(|job| job.name == "uptime-monitor"));
        assert!(CronMonitoringConfig::default().validate().is_ok());
    }

    #[test]
    fn cron_jobs_accept_valid_custom_names_and_reject_invalid_or_duplicates() {
        let custom_ok = CronMonitoringConfig {
            enabled: true,
            jobs: vec![
                CronJobConfig {
                    name: "health-probe".to_string(),
                    expected_cadence_secs: 30,
                    grace_secs: 60,
                },
                CronJobConfig {
                    name: "nightly_backup-1".to_string(),
                    expected_cadence_secs: 3600,
                    grace_secs: 300,
                },
            ],
        };
        assert!(custom_ok.validate().is_ok());

        let config = CronMonitoringConfig {
            enabled: true,
            jobs: vec![
                CronJobConfig {
                    name: "health-probe".to_string(),
                    expected_cadence_secs: 30,
                    grace_secs: 60,
                },
                CronJobConfig {
                    name: "health-probe".to_string(),
                    expected_cadence_secs: 30,
                    grace_secs: 60,
                },
                CronJobConfig {
                    name: "../bad/cron".to_string(),
                    expected_cadence_secs: 30,
                    grace_secs: 60,
                },
            ],
        };

        let errors = config.validate().expect_err("invalid jobs should fail");
        assert!(errors.iter().any(|error| error.contains("duplicated")));
        assert!(errors.iter().any(|error| error.contains("../bad/cron")));
    }
}
