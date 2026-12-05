# ModelWarden Community Edition — Configuration Reference

ModelWarden Community Edition (`0.2.0`) runs on **Linux and macOS (Apple Silicon & Intel)** from a single owner-protected JSON configuration file (`mw-proxy --config <PATH>`). Edits to the file are validated and hot-reloaded automatically when `config_watch.enabled` is `true` (the default); listener host, port, and `proxy.tls` changes require restarting `mw-proxy`.

Prebuilt native Windows x64 binaries and commercial editions with the embedded web dashboard, multi-provider failover, interactive approvals, and signed desktop installers are available at [modelwarden.ai](https://modelwarden.ai).

---

## Config paths and CLI

Default configuration file locations when `--config` is omitted:

- **Linux:** `${XDG_CONFIG_HOME:-~/.config}/modelwarden/config.json`
- **macOS:** `~/Library/Application Support/modelwarden/config.json`

```sh
mw-proxy
mw-proxy --config /path/to/config.json
mw-proxy --init --config /path/to/config.json
mw-proxy --tui [--config /path/to/config.json]
```

- `--init` creates a valid starter config when the target file does not yet exist.
- `--tui` runs the interactive terminal wizard for safety, judge, and audit settings.

---

## Runtime paths

Default audit log and kill-switch sentinel paths:

| Platform | Audit log directory | Kill-switch sentinel |
| --- | --- | --- |
| Linux | `.modelwarden/logs` | `/tmp/modelwarden.kill` |
| macOS | `~/Library/Logs/ModelWarden` | `$TMPDIR/modelwarden/modelwarden.kill` (validated private temp root) |

An explicit `audit.log_dir` overrides the platform default.

---

## Minimal Community Edition config

```json
{
  "version": "1",
  "enabled": true,
  "heuristics_only": true,
  "api_key": "replace-with-a-random-local-token",
  "proxy": {
    "host": "127.0.0.1",
    "port": 3758,
    "tls": {
      "enabled": false,
      "cert_path": "",
      "key_path": "",
      "post_quantum_key_exchange": true
    }
  },
  "route": {
    "gpt-*": [
      {
        "name": "primary-openai",
        "endpoint": "https://api.openai.com/v1",
        "api_key": "${OPENAI_API_KEY}",
        "format": "openai",
        "priority": 1
      }
    ]
  },
  "judge": {
    "provider_chain": [],
    "review_policy": "flagged_only"
  },
  "audit": {
    "enabled": true,
    "persist_enabled": false,
    "log_dir": ".modelwarden/logs",
    "retention_days": 90,
    "compress_after_days": 7,
    "log_allowed": false,
    "log_denied": true
  }
}
```

Top-level `"api_key"` is the **client bearer token** authenticating your local coding CLI or HTTP client to `mw-proxy`; each `"route"` entry's `"api_key"` is your upstream provider credential.

---

## TLS & Post-Quantum Key Exchange (`proxy.tls`)

ModelWarden builds exclusively on pure-Rust `rustls` (`ring` + `fips203`), with **zero OpenSSL** and **zero RSA key exchange**.

- `proxy.tls.enabled` (default `false`): Enable inbound HTTPS on the loopback listener using `cert_path` and `key_path` (PEM-encoded ECDSA P-256 or Ed25519 certificates recommended).
- `proxy.tls.post_quantum_key_exchange` (default `true`): Prefer **FIPS 203 ML-KEM-768** hybrid `X25519MLKEM768` (`0x11EC`) TLS 1.3 key exchange (with automatic classical `X25519` / `SECP256R1` / `SECP384R1` fallback for peers that do not yet support ML-KEM-768) across both inbound HTTPS and outbound provider/OAuth/catalog HTTPS connections (`reqwest`).
  - **Security warning:** Setting `proxy.tls.post_quantum_key_exchange` to `false` lowers transport security to classical ECDHE only and removes protection against harvest-now-decrypt-later attacks. Only disable it if a strict corporate network middlebox drops hybrid post-quantum TLS 1.3 ClientHellos. When `false`, `mw-proxy` logs an explicit startup warning (`WARNING: post-quantum TLS key exchange (FIPS 203 ML-KEM-768) is disabled...`).
  - Changes to `proxy.tls.*` take effect after restarting `mw-proxy` (detected by the config watcher as a `proxy.tls` listener-binding change).

---

## Community Edition runtime boundaries (`free_config.rs`)

- **Loopback only:** `proxy.host` (and `--host`) must be `127.0.0.1`, `::1`, or `localhost`.
- **Single upstream per route:** Only the first upstream binding per route key is active.
- **Single-slot BYO judge:** Uses the built-in default constitution, fixed default thresholds (`/thresholds` cannot be overridden), and 1 concurrent judge call.
- **Headless fail-closed:** `Ask` verdicts convert to `Deny`.
- **Built-in alerts:** Built-in alert rules only (`Email` / `Webhook` delivery channels may be toggled).

---

## Stopping traffic & repairing permissions

- **Kill switch:** Create the `kill_switch.sentinel_path` file, set `"kill_switch": { "active": true }`, call `POST /admin/json_api/killswitch`, or on Linux/macOS send `kill -USR1 <pid>` (`kill -USR2 <pid>` clears).
- **Repair historical permissions:** Stop `mw-proxy`, then run:

```sh
mw-proxy --config /path/to/config.json storage migrate --plan
mw-proxy --config /path/to/config.json storage migrate --apply
```
