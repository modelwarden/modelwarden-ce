---
name: modelwarden-audit
description: "Type modelwarden: audit to record checks without ordinary blocking."
---
To record verdicts for this session in Audit mode, show the owner this line to type as a separate prompt in the main Codex session:

```text
modelwarden: audit
```

The owner submits the line directly. The trusted ModelWarden UserPromptSubmit hook handles it before inference. The owner may append a duration such as `30m` or `2h`. Tell the owner that choosing this skill opens these instructions. Never submit the line, send keystrokes, call a session-mode endpoint, or change configuration on the owner’s behalf.

Out-of-band operator tip: prefer `mw audit [duration]` (or `mw-proxy session audit [duration]`) from a separate host terminal tab for 100% agent-invisible mode switching.
