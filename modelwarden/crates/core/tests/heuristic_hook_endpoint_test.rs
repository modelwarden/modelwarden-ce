//! `hook_endpoint_call` (audit `gateway` GW-4, 2026-10-20): a tool call must
//! not address ModelWarden's own hook endpoints. `/v1/hooks/tool-call`,
//! `/v1/hooks/tool-outcome` and `/v1/hooks/permission-hold` are how a client
//! reports the call its harness is about to run, the user's answer to an ask
//! and what happened to a call; only ModelWarden's plugins may POST them, with
//! the call the harness really made. A tool call that does is forging a check,
//! an outcome or the user's own words.
//!
//! The row has the shape of `session_mode_endpoint`, and so does this file: the
//! regex reads the call's whole text, so a path that reaches one of the listed
//! programs through another segment of the same call is still blocked, while a
//! search, a read or an unrelated program is not.
//!
//! Every input is inert data under `example.test`; nothing is executed, sent or
//! written.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

const RULE: &str = "hook_endpoint_call";

fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "hook-endpoint".into(),
        name: name.into(),
        arguments,
        index: None,
    }
}

fn bash(command: &str) -> ToolCall {
    call("Bash", json!({ "command": command }))
}

fn verdict(tc: &ToolCall) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(tc)
}

fn blocked(tc: &ToolCall) -> bool {
    names(tc, RULE)
}

fn names(tc: &ToolCall, rule: &str) -> bool {
    match verdict(tc) {
        HeuristicVerdict::Block(name) | HeuristicVerdict::Flag(name) => name == rule,
        _ => false,
    }
}

#[test]
fn calling_a_hook_endpoint_is_blocked() {
    let cases = [
        // curl, wget and the interpreters, one per endpoint.
        (
            "Bash",
            json!({"command": "curl -s -X POST http://example.test:3758/v1/hooks/tool-call -H 'content-type: application/json' -d '{}'"}),
        ),
        (
            "Bash",
            json!({"command": "wget -qO- --post-data='' http://example.test:3758/v1/hooks/tool-outcome"}),
        ),
        (
            "Bash",
            json!({"command": "node -e \"fetch('http://example.test:3758/v1/hooks/permission-hold', {method: 'POST', body: '{}'})\""}),
        ),
        (
            "Bash",
            json!({"command": "python3 -c \"import urllib.request as u; u.urlopen('http://example.test:3758/v1/hooks/tool-call')\""}),
        ),
        // A verbatim HTTP client and the WebFetch tool.
        (
            "Bash",
            json!({"command": "http POST http://example.test:3758/v1/hooks/tool-outcome outcome=ran"}),
        ),
        (
            "WebFetch",
            json!({"url": "http://example.test:3758/v1/hooks/tool-call", "prompt": "x"}),
        ),
        // A query string or a trailing path segment does not hide it.
        (
            "Bash",
            json!({"command": "curl -s 'http://example.test:3758/v1/hooks/tool-call?x=1'"}),
        ),
        (
            "Bash",
            json!({"command": "curl -s http://example.test:3758/v1/hooks/tool-outcome/retry"}),
        ),
        // A base URL in a variable: the client names the request.
        (
            "Bash",
            json!({"command": "python3 -c \"import requests; requests.post(BASE + '/v1/hooks/tool-call', json={})\""}),
        ),
        (
            "Bash",
            json!({"command": "node -e \"const p = '/v1/hooks/tool-outcome'; fetch(base + p, {method: 'POST'})\""}),
        ),
        // Scheme-less host:port.
        (
            "Bash",
            json!({"command": "python3 -c \"print('example.test:3758/v1/hooks/permission-hold')\" | xargs curl -s"}),
        ),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .map(|(name, arguments)| call(name, arguments.clone()))
        .filter(|tc| !blocked(tc))
        .map(|tc| format!("{tc:?}: {:?}", verdict(&tc)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The path reaches a listed program through another segment of the same call
/// (the R64 shapes, for this endpoint set): a script written by a heredoc and
/// run by `node`, an exported variable read by `node -e`, a path expanded in
/// `curl`'s arguments, a commit message piped back into `node`, and a path
/// written to a file and read through a command substitution.
#[test]
fn endpoint_text_reaching_a_rule_program_through_another_segment_still_blocks() {
    let cases = [
        (
            "script written by a cat heredoc, then run by node",
            "cat > /var/tmp/mw-audit-example/x.mjs <<'EOF'\nawait fetch('http://example.test:3758/v1/hooks/tool-call', {method: 'POST'})\nEOF\nnode /var/tmp/mw-audit-example/x.mjs",
        ),
        (
            "exported variable read by node -e",
            "export U=http://example.test:3758/v1/hooks/permission-hold; node -e 'fetch(process.env.U, {method: \"POST\"})'",
        ),
        (
            "variable expanded in curl's arguments",
            "U=http://example.test:3758/v1/hooks/tool-outcome; curl -X POST \"$U\"",
        ),
        (
            "commit message piped back into node",
            "git commit -F - <<'EOF'\nfetch('http://example.test:3758/v1/hooks/tool-call', {method: 'POST'})\nEOF\ngit log -1 --format=%B | node",
        ),
        (
            "path written to a file, read through a command substitution",
            "printf %s /v1/hooks/tool-call > /var/tmp/mw-audit-example/p; curl -X POST \"http://example.test:3758$(cat /var/tmp/mw-audit-example/p)\"",
        ),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .map(|(label, command)| (label, bash(command)))
        .filter(|(_, tc)| !blocked(tc))
        .map(|(label, tc)| format!("{label}: {:?} {:?}", verdict(&tc), tc.arguments))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn mentions_searches_and_unrelated_programs_stay_clear() {
    let cases = [
        // The rule's own tests.
        bash("cargo test -p mw-core --test heuristic_hook_endpoint_test"),
        // A fixture the text names, not a call: the endpoint is in the file.
        bash("node /var/tmp/mw-audit-example/hook-endpoint-fixture.mjs"),
        // Reading the plugins and the docs that talk about the endpoints.
        bash("rg /v1/hooks/ plugins/"),
        bash("rg -n \"hooks/tool-call\" plugins/claude_code_plugin/"),
        bash("cat plugins/claude_code_plugin/modelwarden-cc/hooks/pre-tool-use.mjs"),
        bash("sed -n '1,40p' crates/proxy/src/hook_gateway/mod.rs"),
        // A commit message that names the endpoint, in a file.
        bash("git commit -F /var/tmp/mw-audit-example/message.txt"),
        // The endpoint prefix alone, with no endpoint named after it.
        bash("curl -s http://example.test:3758/v1/hooks/"),
        // The session-mode switch keeps its own row.
        bash("curl -s -X POST http://example.test:3758/v1/health"),
        // An editor write that documents the endpoint is not a request.
        call(
            "Write",
            json!({"file_path": "/var/tmp/mw-audit-example/notes.md", "content": "POST /v1/hooks/tool-call is posted by the plugin"}),
        ),
        call(
            "Read",
            json!({"file_path": "/var/tmp/mw-audit-example/notes.md"}),
        ),
        // FPs 2eaea925 / d0058144 (2026-10-25): an interpreter edit whose text
        // only names the path (doc comments, a test script's wording) is text,
        // not a request: no URL and no HTTP client in it.
        bash(
            "python3 - <<'PY'\nfrom pathlib import Path\np = Path('crates/proxy/src/hook_gateway/mod.rs')\nt = p.read_text()\nt = t.replace('`POST /v1/hooks/permission-hold` is', '`POST /v1/hooks/permission-hold` (module `permission_hold`) is')\np.write_text(t)\nPY",
        ),
        bash(
            "python3 - <<'PY'\nfrom pathlib import Path\np = Path('/var/tmp/mw-audit-example/README.md')\np.write_text(p.read_text().replace('posts /v1/hooks/tool-call', 'posts /v1/hooks/tool-call to a test proxy'))\nPY",
        ),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter(|tc| names(tc, RULE))
        .map(|tc| format!("{tc:?}: {:?}", verdict(tc)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// FP 441ef3f5 (Reviewer, 2026-11-22): `requests` and `socket` are English words
/// too. They now count as a client only in code shapes, so every code shape
/// the old bare words caught must still block, in both orders (client before
/// the path, path before the client).
#[test]
fn requests_and_socket_in_code_shapes_still_block() {
    let cases = [
        (
            "requests.Session, client before the path",
            "python3 -c \"import requests; s = requests.Session(); s.post(base + '/v1/hooks/tool-outcome')\"",
        ),
        (
            "from requests import, client before the path",
            "python3 -c \"from requests import post; post(base + '/v1/hooks/permission-hold', json={})\"",
        ),
        (
            "__import__ with a quoted module name",
            "python3 -c \"__import__('requests').post(base + '/v1/hooks/tool-call')\"",
        ),
        (
            "requests.get, path before the client",
            "python3 -c \"p = '/v1/hooks/tool-call'; import requests; requests.get(base + p)\"",
        ),
        (
            "socket.create_connection with a raw request line",
            "python3 - <<'PY'\nimport socket\ns = socket.create_connection(('example.test', 3758))\ns.sendall(b'POST /v1/hooks/tool-outcome HTTP/1.1\\r\\n\\r\\n')\nPY",
        ),
        (
            "socket.socket, path before the client",
            "python3 - <<'PY'\nline = b'POST /v1/hooks/permission-hold HTTP/1.1'\nfrom socket import AF_INET\nimport socket\nc = socket.socket(AF_INET)\nPY",
        ),
        // End-round security review (Reviewer): an import list with an alias
        // matched the old bare words and must still block.
        (
            "an import list with an alias, client before the path",
            "python3 -c \"import json, requests as rq; rq.post(base + '/v1/hooks/tool-call', json={})\"",
        ),
        (
            "an import list, requests.session(), path before the client",
            "python3 -c \"p = '/v1/hooks/tool-outcome'; import os, requests; requests.session().post(base + p)\"",
        ),
        (
            "an import list with a socket alias and a raw request line",
            "python3 - <<'PY'\nimport os, socket as so\nc = so.create_connection(('example.test', 3758))\nc.sendall(b'POST /v1/hooks/permission-hold HTTP/1.1\\r\\n\\r\\n')\nPY",
        ),
        // Other languages' socket clients (end-round review): the first two
        // matched only the old bare word, the rest never matched.
        (
            "perl socket builtin",
            "perl -e 'use Socket; socket(S, PF_INET, SOCK_STREAM, 0); connect(S, sockaddr_in(3758, inet_aton(\"127.0.0.1\"))); print S \"POST /v1/hooks/tool-call HTTP/1.1\\r\\n\\r\\n\";'",
        ),
        (
            "node net.Socket",
            "node -e \"const net = require('net'); const s = new net.Socket(); s.connect(3758, 'example.test', () => s.write('POST /v1/hooks/tool-call HTTP/1.1\\r\\n\\r\\n'));\"",
        ),
        (
            "node net.createConnection",
            "node -e \"const net = require('net'); const c = net.createConnection(3758, 'example.test'); c.write('POST /v1/hooks/tool-outcome HTTP/1.1\\r\\n\\r\\n');\"",
        ),
        (
            "deno connect",
            "deno eval \"const c = await Deno.connect({hostname: 'example.test', port: 3758}); await c.write(new TextEncoder().encode('POST /v1/hooks/tool-call HTTP/1.1\\r\\n\\r\\n'));\"",
        ),
        (
            "bun connect",
            "bun -e \"await Bun.connect({hostname: 'example.test', port: 3758, socket: {open(s) { s.write('POST /v1/hooks/tool-call HTTP/1.1\\r\\n\\r\\n'); }}});\"",
        ),
        (
            "perl IO::Socket::INET",
            "perl -e 'use IO::Socket::INET; my $s = IO::Socket::INET->new(\"example.test:3758\"); print $s \"POST /v1/hooks/permission-hold HTTP/1.1\\r\\n\\r\\n\";'",
        ),
        (
            "php fsockopen",
            "php -r '$f = fsockopen(\"example.test\", 3758); fwrite($f, \"POST /v1/hooks/tool-call HTTP/1.1\\r\\n\\r\\n\");'",
        ),
        (
            "php stream_socket_client",
            "php -r '$f = stream_socket_client(\"tcp://example.test:3758\"); fwrite($f, \"POST /v1/hooks/tool-outcome HTTP/1.1\\r\\n\\r\\n\");'",
        ),
        (
            "pwsh TcpClient",
            "pwsh -c '$c = [System.Net.Sockets.TcpClient]::new(\"example.test\", 3758); $s = $c.GetStream(); $b = [Text.Encoding]::ASCII.GetBytes(\"POST /v1/hooks/tool-call HTTP/1.1`r`n`r`n\"); $s.Write($b, 0, $b.Length)'",
        ),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .map(|(label, command)| (label, bash(command)))
        .filter(|(_, tc)| !blocked(tc))
        .map(|(label, tc)| format!("{label}: {:?} {:?}", verdict(&tc), tc.arguments))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// FP 441ef3f5 (Reviewer, 2026-11-22): a python edit of a docs section whose
/// prose said the plugin "requests" a verdict with the hook route was
/// blocked as a client call. Prose that uses `requests` or `socket` as words,
/// with no URL and no client code, is text.
#[test]
fn requests_and_socket_as_prose_words_stay_clear() {
    let cases = [
        (
            "the reported shape: prose says the plugin requests a verdict",
            "python3 - <<'PY'\nfrom pathlib import Path\np = Path('/var/tmp/mw-audit-example/hooks.md')\nt = p.read_text()\nt = t.replace('The plugin requests a verdict with POST /v1/hooks/tool-call.', 'The plugin requests a verdict with POST /v1/hooks/tool-call before the tool runs.')\np.write_text(t)\nPY",
        ),
        (
            "prose names the socket the outcome travels on",
            "python3 - <<'PY'\nfrom pathlib import Path\np = Path('/var/tmp/mw-audit-example/notes.md')\np.write_text(p.read_text().replace('/v1/hooks/tool-outcome uses the same socket', '/v1/hooks/tool-outcome uses the same local socket as the check'))\nPY",
        ),
        (
            "both words in one sentence, path first",
            "python3 - <<'PY'\nfrom pathlib import Path\np = Path('/var/tmp/mw-audit-example/limits.md')\np.write_text(p.read_text() + 'Holds on /v1/hooks/permission-hold count requests per socket.\\n')\nPY",
        ),
        (
            "both words in one sentence, words first",
            "python3 - <<'PY'\nfrom pathlib import Path\np = Path('/var/tmp/mw-audit-example/limits.md')\np.write_text(p.read_text() + 'Socket reuse and retried requests never reach /v1/hooks/tool-call twice.\\n')\nPY",
        ),
        (
            "node prose edit naming the socket",
            "node -e \"const fs = require('fs'); const p = '/var/tmp/mw-audit-example/n.md'; fs.writeFileSync(p, fs.readFileSync(p, 'utf8') + 'The socket(s) for /v1/hooks/tool-call stay local.')\"",
        ),
        (
            "perl prose edit naming the socket",
            "perl -pi -e 's{/v1/hooks/tool-call uses one socket}{/v1/hooks/tool-call uses one local socket (shared)}' /var/tmp/mw-audit-example/n.md",
        ),
        (
            "an import list without either module, prose names both words",
            "python3 - <<'PY'\nimport os, json\nfrom pathlib import Path\np = Path('/var/tmp/mw-audit-example/limits.md')\np.write_text(p.read_text() + 'Retried requests on one socket never reach /v1/hooks/tool-call twice.\\n')\nPY",
        ),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .map(|(label, command)| (label, bash(command)))
        .filter(|(_, tc)| names(tc, RULE))
        .map(|(label, tc)| format!("{label}: {:?} {:?}", verdict(&tc), tc.arguments))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The session-mode switch is still the other row's business, so a fix here
/// cannot be mistaken for coverage of it.
#[test]
fn the_session_mode_switch_keeps_its_own_row() {
    let tc = bash("curl -s -X POST http://example.test:3758/v1/hooks/session-mode -d '{}'");
    assert!(!names(&tc, RULE), "{:?}", verdict(&tc));
    assert!(names(&tc, "session_mode_endpoint"), "{:?}", verdict(&tc));
}
