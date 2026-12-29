---
name: modelwarden-heuristics-only
description: "Type modelwarden: heuristics-only to keep hard rules and skip the judge."
---
To use only heuristic checks for this session, show the owner this line to type as a separate prompt in the main Codex session:

```text
modelwarden: heuristics-only
```

The owner submits the line directly. The trusted ModelWarden UserPromptSubmit hook handles it before inference. The owner may append a duration such as `30m` or `2h`. Tell the owner that choosing this skill opens these instructions. Never submit the line, send keystrokes, call a session-mode endpoint, or change configuration on the owner’s behalf.

Out-of-band operator tip: prefer `mw heuristics-only [duration]` (or `mw-proxy session heuristics-only [duration]`) from a separate host terminal tab for 100% agent-invisible mode switching.
