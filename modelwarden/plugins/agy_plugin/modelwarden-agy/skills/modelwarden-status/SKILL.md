---
name: modelwarden-status
description: "Show ModelWarden plugin status, proxy health, active session mode, and dashboard judge/approvals links"
---
This command is intercepted by ModelWarden's PreInvocation hook before it reaches the model. If you can read this, the hook did not run; tell the user that ModelWarden's Antigravity plugin hook is not active.

Out-of-band operator tip: prefer `mw status` (or `mw-proxy session status`) from a separate host terminal tab for 100% agent-invisible inspection.
