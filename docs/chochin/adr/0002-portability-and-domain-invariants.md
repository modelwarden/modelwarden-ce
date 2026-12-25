---
id: mw-adr-0002
title: Portability, Domain, and Secret Hygiene Invariants
status: active
summary: Keep product code, defaults, plugins, and docs strictly portable (no personal workstation paths, internal orchestration tools, or harness-specific requirements), use modelwarden.ai and example.test only, keep configs JSON, and never leak secrets.
paths:
  - plugins/**
  - modelwarden/plugins/**
  - crates/core/src/config/**
  - modelwarden/crates/core/src/config/**
  - docs/**
  - modelwarden/docs/**
---

# ADR-0002: Portability, Domain, and Secret Hygiene Invariants

## Context

ModelWarden Community Edition ships to external users across Linux, macOS, and Windows and runs behind heterogeneous agent harnesses. Internal developer tooling, stale domains, or hardcoded local paths accidentally leaking into shipped code, plugins, or docs creates broken installs and brand/security defects.

## Decision

1. **Strict portability:** Product code, default configurations, host plugins, and user-facing docs must never reference internal orchestration tools, shared workspace helpers, personal home paths/usernames/hosts/ports, or harness-specific host dependencies.
2. **Canonical domains:** Use `modelwarden.ai` and its subdomains exclusively for product URLs; reject legacy or non-canonical domains. Use RFC 2606 `example.test` for placeholder/example hostnames.
3. **JSON configuration & doc mirrors:** Proxy configurations use JSON (`examples/config.example.json`), and mirrored docs (`docs/configuration.md` and `modelwarden/docs/configuration.md`) must stay byte-identical.
4. **Secret hygiene:** Never print, log, embed in audit/replay/sidecar payloads without redaction, or commit credentials, API keys, private keys, or secret environment files.
