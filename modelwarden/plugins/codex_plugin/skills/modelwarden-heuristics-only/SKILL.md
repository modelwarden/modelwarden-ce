---
name: modelwarden-heuristics-only
description: "ModelWarden Heuristics-only mode for this Codex session: hard rules still block, judge is skipped (optional duration e.g. 30m, 2h)"
disable-model-invocation: true
---
This command is intercepted by ModelWarden's UserPromptSubmit hook before it reaches the model. If you can read this, the hook did not run and nothing was changed; tell the user that ModelWarden's session mode could not be switched.
