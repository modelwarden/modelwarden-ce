---
name: modelwarden-on
description: "Restore normal ModelWarden checks for this Codex session (ends Audit, Heuristics-only, or Offline mode)"
disable-model-invocation: true
---
This command is intercepted by ModelWarden's UserPromptSubmit hook before it reaches the model. If you can read this, the hook did not run and nothing was changed; tell the user that ModelWarden's session mode could not be switched.
