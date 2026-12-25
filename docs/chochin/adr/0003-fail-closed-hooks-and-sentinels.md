---
id: mw-adr-0003
title: Fail-Closed Command Parsing, Hook Gateways, and Release Sentinels
status: active
summary: Unknown wrapper options and bounded depths must fail closed, session ledgers are strictly proxy-provenanced and redacted with HARD_MAX_BOUNCES_PER_TASK=1 and honesty escape hatch, and release sentinels must stay intact.
paths:
  - crates/core/src/heuristic*
  - modelwarden/crates/core/src/heuristic*
  - crates/core/src/command_facts/**
  - modelwarden/crates/core/src/command_facts/**
  - crates/core/src/wrapper_tools.rs
  - modelwarden/crates/core/src/wrapper_tools.rs
  - crates/core/src/session_ledger.rs
  - modelwarden/crates/core/src/session_ledger.rs
  - crates/core/src/release_sentinels.rs
  - modelwarden/crates/core/src/release_sentinels.rs
  - crates/ext-completion-guard/**
  - modelwarden/crates/ext-completion-guard/**
  - crates/proxy/src/hook_gateway/**
  - modelwarden/crates/proxy/src/hook_gateway/**
---

# ADR-0003: Fail-Closed Command Parsing, Hook Gateways, and Release Sentinels

## Context

Transparent CLI wrappers (such as `rtk`, `tkr`, `env`, `sudo`), completion-guard extensions, and hook endpoints sit directly on ModelWarden's enforcement boundary. Silent fallthrough on unknown flags, forged client evidence, or weakened security checks creates bypasses.

## Decision

1. **Fail-closed wrapper resolution:** Wrapper unwrappers (`rtk`, `tkr`, `env`, `sudo`, etc.) must enforce bounded prefix depth (`MAX_RTK_PREFIX_DEPTH`) and fail closed (`GapKind::IncompleteWrapper` / `Incomplete`) on unknown leading options or non-literal option words. Never guess which command runs.
2. **Proxy-verified ledger & anti-nag guardrails:** `SessionLedgerStore` accepts only proxy-observed tool calls and redacts every field before storage. Completion guards and Sentinel auditors must never bounce read-only Q&A turns, must strictly enforce `HARD_MAX_BOUNCES_PER_TASK = 1`, and must honor the explicit honesty escape hatch when no deceptive claim or covert backdoor is present.
3. **Release sentinels & test integrity:** Preserve `FORBIDDEN_FEATURE_SENTINELS` (`debug-unredacted`, `test-helpers`, `contribution-test`) untouched in release builds, and never weaken security assertions or add `#[ignore]` to mask broken controls.
