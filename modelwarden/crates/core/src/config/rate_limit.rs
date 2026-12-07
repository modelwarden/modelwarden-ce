use crate::rate_limit::RateLimitConfig;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, IgnoredAny, MapAccess, Visitor},
};
use std::fmt;

#[derive(Debug, Clone, Serialize)]
pub struct RateLimitSettings {
    pub requests_per_minute: u32,
    pub judge_calls_per_minute: u32,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self {
            requests_per_minute: default_requests_per_minute(),
            judge_calls_per_minute: default_judge_calls_per_minute(),
        }
    }
}

impl RateLimitSettings {
    pub fn limits(&self) -> RateLimitConfig {
        RateLimitConfig {
            requests_per_minute: self.requests_per_minute,
            judge_calls_per_minute: self.judge_calls_per_minute,
        }
    }

    pub fn limits_for_default_tier(&self) -> RateLimitConfig {
        self.limits()
    }

    pub fn limits_for_tier(&self, _tier: &str) -> RateLimitConfig {
        self.limits()
    }
}

// Read-only compatibility shape for old Free rate-limit objects. Its missing
// fields intentionally retain the old u32 default of zero (unlimited).
struct LegacyFreeRateLimitSettings {
    requests_per_minute: u32,
    judge_calls_per_minute: u32,
}

impl<'de> Deserialize<'de> for LegacyFreeRateLimitSettings {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct LegacyFreeRateLimitSettingsVisitor;

        impl<'de> Visitor<'de> for LegacyFreeRateLimitSettingsVisitor {
            type Value = LegacyFreeRateLimitSettings;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a Free rate-limit object")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut requests_per_minute = None;
                let mut judge_calls_per_minute = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "requests_per_minute" => {
                            if requests_per_minute.is_some() {
                                return Err(de::Error::duplicate_field("requests_per_minute"));
                            }
                            requests_per_minute = Some(map.next_value::<u32>()?);
                        }
                        "judge_calls_per_minute" => {
                            if judge_calls_per_minute.is_some() {
                                return Err(de::Error::duplicate_field("judge_calls_per_minute"));
                            }
                            judge_calls_per_minute = Some(map.next_value::<u32>()?);
                        }
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }

                Ok(LegacyFreeRateLimitSettings {
                    requests_per_minute: requests_per_minute.unwrap_or_default(),
                    judge_calls_per_minute: judge_calls_per_minute.unwrap_or_default(),
                })
            }
        }

        deserializer.deserialize_map(LegacyFreeRateLimitSettingsVisitor)
    }
}

impl<'de> Deserialize<'de> for RateLimitSettings {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RateLimitSettingsVisitor;

        impl<'de> Visitor<'de> for RateLimitSettingsVisitor {
            type Value = RateLimitSettings;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("flat rate limits or legacy Free rate limits")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut requests_per_minute = None;
                let mut judge_calls_per_minute = None;
                let mut default_tier = None;
                let mut legacy_free = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "requests_per_minute" => {
                            if requests_per_minute.is_some() {
                                return Err(de::Error::duplicate_field("requests_per_minute"));
                            }
                            requests_per_minute = Some(map.next_value::<u32>()?);
                        }
                        "judge_calls_per_minute" => {
                            if judge_calls_per_minute.is_some() {
                                return Err(de::Error::duplicate_field("judge_calls_per_minute"));
                            }
                            judge_calls_per_minute = Some(map.next_value::<u32>()?);
                        }
                        "default_tier" => {
                            if default_tier.is_some() {
                                return Err(de::Error::duplicate_field("default_tier"));
                            }
                            default_tier = Some(map.next_value::<String>()?);
                        }
                        "free" => {
                            if legacy_free.is_some() {
                                return Err(de::Error::duplicate_field("free"));
                            }
                            legacy_free = Some(map.next_value::<LegacyFreeRateLimitSettings>()?);
                        }
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }

                if default_tier
                    .as_deref()
                    .is_some_and(|tier| !tier.eq_ignore_ascii_case("free"))
                {
                    return Err(de::Error::custom("rate_limit.default_tier must be 'free'"));
                }
                if legacy_free.is_some()
                    && (requests_per_minute.is_some() || judge_calls_per_minute.is_some())
                {
                    return Err(de::Error::custom(
                        "rate_limit cannot combine flat fields with legacy free settings",
                    ));
                }

                let (requests_per_minute, judge_calls_per_minute) =
                    if let Some(legacy_free) = legacy_free {
                        (
                            legacy_free.requests_per_minute,
                            legacy_free.judge_calls_per_minute,
                        )
                    } else {
                        (
                            requests_per_minute.unwrap_or_else(default_requests_per_minute),
                            judge_calls_per_minute.unwrap_or_else(default_judge_calls_per_minute),
                        )
                    };

                Ok(RateLimitSettings {
                    requests_per_minute,
                    judge_calls_per_minute,
                })
            }
        }

        const FIELDS: &[&str] = &[
            "requests_per_minute",
            "judge_calls_per_minute",
            "default_tier",
            "free",
        ];
        deserializer.deserialize_struct("RateLimitSettings", FIELDS, RateLimitSettingsVisitor)
    }
}

fn default_requests_per_minute() -> u32 {
    30
}

fn default_judge_calls_per_minute() -> u32 {
    10
}
