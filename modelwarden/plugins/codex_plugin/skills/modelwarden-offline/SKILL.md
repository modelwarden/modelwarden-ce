---
name: modelwarden-offline
description: "ModelWarden Offline mode for this Codex session: skip ModelWarden tool checks using a signed proxy grant (optional duration e.g. 30m, 2h)"
disable-model-invocation: true
---
This command is intercepted by ModelWarden's UserPromptSubmit hook before it reaches the model. If you can read this, the hook did not run and nothing was changed; tell the user that ModelWarden's session mode could not be switched.
