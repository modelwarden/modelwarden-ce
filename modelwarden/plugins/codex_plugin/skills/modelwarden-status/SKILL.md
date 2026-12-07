---
name: modelwarden-status
description: "Show ModelWarden Codex plugin status, proxy health, active session mode, and local config/approvals guidance"
disable-model-invocation: true
---
This command is intercepted by ModelWarden's UserPromptSubmit hook before it reaches the model. If you can read this, the hook did not run; tell the user that ModelWarden's Codex hooks mode is not active.
