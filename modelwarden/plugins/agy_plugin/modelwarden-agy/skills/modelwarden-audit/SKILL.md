---
name: modelwarden-audit
description: "ModelWarden Audit mode for this session: verdicts are recorded, nothing is blocked (optional duration e.g. 30m, 8h, 7d, forever)"
---
This command is intercepted by ModelWarden's PreInvocation hook before it reaches the model. If you can read this, the hook did not run and nothing was changed; tell the user that ModelWarden's session mode could not be switched.

Out-of-band operator tip: prefer `mw audit [duration]` (or `mw-proxy session audit [duration]`) from a separate host terminal tab for 100% agent-invisible mode switching.
