---
name: modelwarden
description: "Show ModelWarden commands, check this Codex profile, and find session controls."
---
Show the session command menu. The owner types a command as a separate prompt in the main session. Never send or run a command for the owner. Selecting this skill does not change the mode.

| Command | Effect |
|---|---|
| `modelwarden: status` | Check the session and proxy. |
| `modelwarden: audit 30m` | Record decisions without ordinary blocking. |
| `modelwarden: heuristics-only 30m` | Keep hard rules and skip the judge. |
| `modelwarden: offline 30m` | Skip local ModelWarden checks temporarily. |
| `modelwarden: on` | Restore normal checks. |

The examples use a 30-minute duration. The prompt hook must be enabled and trusted for this home. For plugin discovery check /plugins in this CLI and restart after changes. For routing or read-only diagnostics use the modelwarden-routing skill.
