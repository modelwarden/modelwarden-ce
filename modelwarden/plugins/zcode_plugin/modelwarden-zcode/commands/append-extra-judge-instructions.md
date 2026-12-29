---
description: "Set, append, view, or clear per-session terminal judge instructions for this ZCode session"
argument-hint: "[instructions | + more instructions | add more instructions | show | clear]"
disable-model-invocation: true
---
This command is handled by ModelWarden's UserPromptSubmit hook before it reaches you. If you can read this, the hook did not run and nothing was changed; tell the user that ModelWarden's session judge instructions could not be updated.

Out-of-band operator tip: prefer `mw instructions <set|append|show|clear> [text]` (or `mw-proxy session instructions ...`) from a separate host terminal tab so judge instructions never touch the agent transcript.
