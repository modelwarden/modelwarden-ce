---
name: modelwarden-on
description: "Type modelwarden: on to restore normal checks."
---
To restore normal session checks, show the owner this line to type as a separate prompt in the main Codex session:

```text
modelwarden: on
```

The owner submits the line directly. The trusted ModelWarden UserPromptSubmit hook handles it before inference. Tell the owner that choosing this skill opens these instructions. Never submit the line, send keystrokes, call a session-mode endpoint, or change configuration on the owner’s behalf.

Out-of-band operator tip: prefer `mw on` (or `mw-proxy session on`) from a separate host terminal tab for 100% agent-invisible mode switching.
