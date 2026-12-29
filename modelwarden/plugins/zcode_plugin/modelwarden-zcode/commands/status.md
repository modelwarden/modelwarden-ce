---
description: "Show ModelWarden plugin status, proxy health, active session mode, and dashboard judge/approvals links"
disable-model-invocation: true
---
This command is handled by ModelWarden's UserPromptSubmit hook before it reaches you. If you can read this, the hook did not run; tell the user that ModelWarden's ZCode plugin hook is not active.

Out-of-band operator tip: prefer `mw status` (or `mw-proxy session status`) from a separate host terminal tab for 100% agent-invisible inspection.
