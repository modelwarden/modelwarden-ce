---
name: modelwarden-append-extra-judge-instructions
description: "Type modelwarden: append-extra-judge-instructions to set, add, view, or clear per-session terminal judge instructions."
---
To set, append, view, or clear ModelWarden terminal judge instructions for this session, show the owner one of these lines to type as a separate prompt in the main Codex session:

```text
modelwarden: append-extra-judge-instructions <instructions>
modelwarden: append-extra-judge-instructions + <more instructions>
modelwarden: append-extra-judge-instructions show
modelwarden: append-extra-judge-instructions clear
```

The owner submits the line directly (or types `/modelwarden-append-extra-judge-instructions`, `$modelwarden-append-extra-judge-instructions`, or `/modelwarden append-extra-judge-instructions`). The trusted ModelWarden UserPromptSubmit hook handles it before inference. Tell the owner that choosing this skill opens these instructions. Never submit the line, send keystrokes, call the session-judge-instructions endpoint, or change configuration on the owner's behalf.

Out-of-band operator tip: prefer `mw instructions <set|append|show|clear> [text]` (or `mw-proxy session instructions ...`) from a separate host terminal tab so judge instructions never touch the agent transcript.
