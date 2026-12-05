---
description: "ModelWarden Offline mode for this session: the plugin skips ModelWarden entirely (default 2h)"
argument-hint: "[30m|2h|48h|minutes or hours]"
disable-model-invocation: true
---
This command is handled by ModelWarden's prompt hook, which switches the session and stops the command before it reaches you. If you can read this, the hook did not run and nothing was changed; tell the user that ModelWarden's session mode could not be switched.
