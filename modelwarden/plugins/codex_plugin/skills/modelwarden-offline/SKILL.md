---
name: modelwarden-offline
description: "Type modelwarden: offline to skip checks for this session."
---
To use Offline mode for this session, show the owner this line to type as a separate prompt in the main Codex session:

```text
modelwarden: offline
```

The owner submits the line directly. The trusted ModelWarden UserPromptSubmit hook handles it before inference. The owner may append a duration such as `30m` or `2h`. Tell the owner that choosing this skill opens these instructions. Never submit the line, send keystrokes, call a session-mode endpoint, or change configuration on the owner’s behalf.

Out-of-band operator tip: prefer `mw offline [duration]` (or `mw-proxy session offline [duration]`) from a separate host terminal tab for 100% agent-invisible mode switching.
