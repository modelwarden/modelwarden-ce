---
description: "Clear this session's local Offline mode and ask the proxy to return to normal checks"
disable-model-invocation: true
---
This command is handled by ModelWarden's prompt hook, which switches the session and stops the command before it reaches you. If you can read this, the hook did not run and nothing was changed; tell the user that ModelWarden's session mode could not be switched.

Out-of-band operator tip: prefer `mw on` (or `mw-proxy session on`) from a separate host terminal tab for 100% agent-invisible mode switching.
