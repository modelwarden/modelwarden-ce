---
name: modelwarden-append-extra-judge-instructions
description: "Set, append, view, or clear per-session terminal judge instructions for this session"
---
This command is intercepted by ModelWarden's PreInvocation hook before it reaches the model. If you can read this, the hook did not run and nothing was changed; tell the user that ModelWarden's session judge instructions could not be updated.

Out-of-band operator tip: prefer `mw instructions <set|append|show|clear> [text]` (or `mw-proxy session instructions ...`) from a separate host terminal tab so judge instructions never touch the agent transcript.
