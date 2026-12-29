---
name: modelwarden-offline
description: "ModelWarden Offline mode for this session: skip ModelWarden tool checks locally (optional duration e.g. 30m, 8h, 7d, forever)"
---
This command is intercepted by ModelWarden's PreInvocation hook before it reaches the model. If you can read this, the hook did not run and nothing was changed; tell the user that ModelWarden's session mode could not be switched.

Out-of-band operator tip: prefer `mw offline [duration]` (or `mw-proxy session offline [duration]`) from a separate host terminal tab for 100% agent-invisible mode switching.
