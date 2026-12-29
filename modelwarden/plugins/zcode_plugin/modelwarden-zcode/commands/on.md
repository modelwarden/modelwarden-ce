---
description: "Restore normal ModelWarden checks for this ZCode session"
disable-model-invocation: true
---
This command is handled by ModelWarden's UserPromptSubmit hook before it reaches you. If you can read this, the hook did not run and nothing was changed; tell the user that ModelWarden's session mode could not be switched.

Out-of-band operator tip: prefer `mw on` (or `mw-proxy session on`) from a separate host terminal tab for 100% agent-invisible mode switching.
