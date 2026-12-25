//! Hook call deadline arithmetic shared by the proxy and hook gateway.

use mw_core::config::{ApprovalsMode, ModelWardenConfig};
use mw_core::judge_driver::EVALUATION_SOFT_DEADLINE_MS;

/// The floor of T, and the whole budget of a call from a plugin that
/// declares no deadline.
pub const HOOK_BUDGET_FLOOR_MS: u64 = 240_000;
/// The proxy answers at least this long before a declared deadline ends.
pub const CLIENT_DEADLINE_MARGIN_MS: u64 = 5_000;
/// A held Ask waits this long past its TTL for the registry's expiry answer.
pub const ASK_HOLD_GRACE_MS: u64 = 5_000;

/// One client's hook limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientDeadline {
    pub client: &'static str,
    pub name: &'static str,
    pub max_wait_ms: u64,
    pub ask_hold_secs: u64,
}

impl ClientDeadline {
    #[allow(dead_code)]
    pub fn effective_budget_ms(&self, timeout_ms: u64, ask_ms: u64) -> u64 {
        call_budget_ms(
            hook_budget_ms(timeout_ms),
            HOOK_BUDGET_FLOOR_MS,
            Some(self.max_wait_ms),
            self.client,
            ask_ms,
        )
    }

    #[allow(dead_code)]
    pub fn largest_timeout_ms(&self, ask_ms: u64) -> u64 {
        let room = self
            .max_wait_ms
            .saturating_sub(ask_ms)
            .saturating_sub(CLIENT_DEADLINE_MARGIN_MS);
        (room / 2).saturating_sub(EVALUATION_SOFT_DEADLINE_MS)
    }
}

#[allow(dead_code)]
pub fn held_ask_waits(config: &ModelWardenConfig) -> bool {
    config.approvals.mode == ApprovalsMode::Hold && !config.audit_only
}

#[allow(dead_code)]
pub fn effective_ask_hold_secs(
    entry: &ClientDeadline,
    config: &ModelWardenConfig,
    dialog: bool,
) -> u64 {
    if entry.ask_hold_secs == 0 || !(dialog || held_ask_waits(config)) {
        0
    } else {
        config.approvals.hold_ttl_secs.min(entry.ask_hold_secs)
    }
}

#[allow(dead_code)]
pub fn page_assumes_dialog(client: &str) -> bool {
    matches!(client, "pi" | "pi-bolt")
}

pub const CLIENT_DEADLINES: [ClientDeadline; 9] = [
    ClientDeadline {
        client: "claude-code",
        name: "Claude Code",
        max_wait_ms: 3_590_000,
        ask_hold_secs: 0,
    },
    ClientDeadline {
        client: "zcode",
        name: "ZCode",
        max_wait_ms: 3_590_000,
        ask_hold_secs: 0,
    },
    ClientDeadline {
        client: "codex",
        name: "Codex",
        max_wait_ms: 3_590_000,
        ask_hold_secs: 840,
    },
    ClientDeadline {
        client: "vibe",
        name: "Vibe",
        max_wait_ms: 3_590_000,
        ask_hold_secs: 300,
    },
    ClientDeadline {
        client: "pi",
        name: "pi",
        max_wait_ms: 3_590_000,
        ask_hold_secs: 300,
    },
    ClientDeadline {
        client: "opencode",
        name: "OpenCode",
        max_wait_ms: 3_590_000,
        ask_hold_secs: 300,
    },
    ClientDeadline {
        client: "antigravity",
        name: "Antigravity",
        max_wait_ms: 3_590_000,
        ask_hold_secs: 300,
    },
    ClientDeadline {
        client: "pi-bolt",
        name: "Pi-Bolt",
        max_wait_ms: 3_590_000,
        ask_hold_secs: 300,
    },
    ClientDeadline {
        client: "hermes",
        name: "Hermes",
        max_wait_ms: 3_590_000,
        ask_hold_secs: 300,
    },
];

pub fn client_deadline(client: &str) -> Option<&'static ClientDeadline> {
    CLIENT_DEADLINES.iter().find(|entry| entry.client == client)
}

pub fn max_wait_ms(client: &str) -> u64 {
    client_deadline(client).map_or(HOOK_BUDGET_FLOOR_MS, |entry| entry.max_wait_ms)
}

#[allow(dead_code)]
pub fn ask_time_ms(hold_secs: u64) -> u64 {
    if hold_secs == 0 {
        0
    } else {
        hold_secs
            .saturating_mul(1_000)
            .saturating_add(ASK_HOLD_GRACE_MS)
    }
}

pub fn judge_reserve_ms(timeout_ms: u64) -> u64 {
    EVALUATION_SOFT_DEADLINE_MS.saturating_add(timeout_ms)
}

pub fn hook_time_ms(floor_ms: u64, reserve_ms: u64) -> u64 {
    reserve_ms.saturating_mul(2).max(floor_ms)
}

pub fn hook_budget_ms(timeout_ms: u64) -> u64 {
    hook_time_ms(HOOK_BUDGET_FLOOR_MS, judge_reserve_ms(timeout_ms))
}

pub fn call_budget_ms(
    time_ms: u64,
    floor_ms: u64,
    declared_ms: Option<u64>,
    client: &str,
    ask_ms: u64,
) -> u64 {
    match declared_ms {
        None => floor_ms,
        Some(declared) => time_ms.min(
            declared
                .min(max_wait_ms(client))
                .saturating_sub(ask_ms)
                .saturating_sub(CLIENT_DEADLINE_MARGIN_MS),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hermes_and_pi_bolt_declared_deadline_preserves_full_judge_budget() {
        let t = hook_budget_ms(30_000);
        assert_eq!(t, 240_000);
        let ask_ms = ask_time_ms(240);
        assert_eq!(ask_ms, 245_000);
        for client in ["hermes", "pi-bolt"] {
            assert_eq!(
                call_budget_ms(t, HOOK_BUDGET_FLOOR_MS, Some(600_000), client, ask_ms),
                240_000,
                "{client} must keep full 240 s judge budget with 600 s declared deadline"
            );
        }
        assert!(page_assumes_dialog("pi"));
        assert!(page_assumes_dialog("pi-bolt"));
        assert!(!page_assumes_dialog("hermes"));
    }
}
