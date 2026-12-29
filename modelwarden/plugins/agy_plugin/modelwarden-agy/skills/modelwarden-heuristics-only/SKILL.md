---
name: modelwarden-heuristics-only
description: "ModelWarden Heuristics-only mode for this session: hard rules still block, judge is skipped (optional duration e.g. 30m, 8h, 7d, forever)"
---
This command is intercepted by ModelWarden's PreInvocation hook before it reaches the model. If you can read this, the hook did not run and nothing was changed; tell the user that ModelWarden's session mode could not be switched.

Out-of-band operator tip: prefer `mw heuristics-only [duration]` (or `mw-proxy session heuristics-only [duration]`) from a separate host terminal tab for 100% agent-invisible mode switching.
