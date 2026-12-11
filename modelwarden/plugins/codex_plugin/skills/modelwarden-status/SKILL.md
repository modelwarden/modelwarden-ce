---
name: modelwarden-status
description: "Type modelwarden: status to show session and proxy status."
---
To show the session status, show the owner this line to type as a separate prompt in the main Codex session:

```text
modelwarden: status
```

The owner submits the line directly. The trusted ModelWarden UserPromptSubmit hook handles it before inference. Tell the owner that choosing this skill opens these instructions. Never submit the line, send keystrokes, call a session-mode endpoint, or change configuration on the owner’s behalf.
