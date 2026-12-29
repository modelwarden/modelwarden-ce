---
description: "ModelWarden Heuristics only for this session: hard rules still block, the judge is off (default 2h)"
argument-hint: "[30m|8h|7d|forever]"
disable-model-invocation: true
---
This command is handled by ModelWarden's prompt hook, which switches the session and stops the command before it reaches you. If you can read this, the hook did not run and nothing was changed; tell the user that ModelWarden's session mode could not be switched.

Out-of-band operator tip: prefer `mw heuristics-only [duration]` (or `mw-proxy session heuristics-only [duration]`) from a separate host terminal tab for 100% agent-invisible mode switching.
