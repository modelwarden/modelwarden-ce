---
description: "ModelWarden Offline mode for this ZCode session: skip ModelWarden checks (default 2h)"
argument-hint: "[30m|8h|7d|forever]"
disable-model-invocation: true
---
This command is handled by ModelWarden's UserPromptSubmit hook before it reaches you. If you can read this, the hook did not run and nothing was changed; tell the user that ModelWarden's session mode could not be switched.

Out-of-band operator tip: prefer `mw offline [duration]` (or `mw-proxy session offline [duration]`) from a separate host terminal tab for 100% agent-invisible mode switching.
