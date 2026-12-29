---
description: "ModelWarden Audit mode for this ZCode session: verdicts are recorded, nothing is blocked (default 2h)"
argument-hint: "[30m|8h|7d|forever]"
disable-model-invocation: true
---
This command is handled by ModelWarden's UserPromptSubmit hook before it reaches you. If you can read this, the hook did not run and nothing was changed; tell the user that ModelWarden's session mode could not be switched.

Out-of-band operator tip: prefer `mw audit [duration]` (or `mw-proxy session audit [duration]`) from a separate host terminal tab for 100% agent-invisible mode switching.
