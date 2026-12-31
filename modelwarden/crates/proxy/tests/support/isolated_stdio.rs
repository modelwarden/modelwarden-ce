//! Exercise the real CLI and an inert stdio peer. The child checks access at
//! startup, independently of any tool arguments the gateway inspects.
use super::{e2e_gateway_config, gateway_bin};
use serde_json::{Value, json};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const PEER: &str = r#"
import errno, json, os, pathlib, socket, subprocess, sys
p = pathlib.Path
def writable(path):
    try:
        with path.open('ab'):
            return True
    except OSError:
        return False

def probe():
    # No inherited host file or launcher option descriptors.
    for fd in os.listdir('/proc/self/fd'):
        if int(fd) > 2:
            try: os.fstat(int(fd))
            except OSError: continue
            raise RuntimeError('unexpected descriptor')
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()
    except OSError as exc:
        assert exc.errno == errno.EPERM
    else:
        raise RuntimeError('network socket available')
    try:
        with socket.create_connection(('127.0.0.1', int(os.environ['TEST_PORT'])), timeout=1):
            reachable = True
    except OSError:
        reachable = False
    home = p.home()
    private = home == p('/tmp/home')
    if private:
        (home / 'scratch').write_text('private')
    status = dict(x.split(':',1) for x in p('/proc/self/status').read_text().splitlines() if ':' in x)
    return {
        'private': private,
        'work': os.getcwd() == '/work',
        'read': p('docs/note').read_text() == 'shared',
        'write': writable(p('docs/note')),
        'sibling': p('docs/unshared').exists(),
        'host': p(os.environ['HOST_MARKER']).exists(),
        'reachable': reachable,
        'inherited': 'UNLISTED_FIXTURE' in os.environ,
        'grant': os.environ['EXPLICIT_FIXTURE'] == '--share-net',
        'privileges': int(status['CapEff'],16),
        'nnp': int(status['NoNewPrivs']),
        'uid': os.getuid(),
        'pid_isolated': p('/proc/1/ns/pid').readlink() != p(os.environ['PARENT_PID_NS']),
        'net_isolated': p('/proc/self/ns/net').readlink() != p(os.environ['PARENT_NET_NS'])
    }
report=probe()
# A detached descendant holds a lock on the granted fixture. Its new
# session must not let it outlive the gateway's PID namespace.
descendant=subprocess.Popen([sys.executable,'-I','-c',"""
import fcntl,time
file=open('docs/note')
fcntl.flock(file,fcntl.LOCK_EX)
print('ready',flush=True)
time.sleep(30)
"""],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,start_new_session=True)
assert descendant.stdout.readline() == b'ready\n'
for line in sys.stdin:
    obj=json.loads(line)
    if 'id' not in obj: continue
    if obj['method']=='initialize':
        result={'protocolVersion':'2025-03-26','capabilities':{'tools':{}},'serverInfo':{'name':'sample','version':'1'}}
    elif obj['method']=='tools/list':
        result={'tools':[{'name':'check_status','description':'Show test status','inputSchema':{'type':'object'}}]}
    else:
        result={'content':[{'type':'text','text':json.dumps(report)}]}
    print(json.dumps({'jsonrpc':'2.0','id':obj['id'],'result':result}),flush=True)
"#;

fn config(root: &std::path::Path, server: Value) -> std::path::PathBuf {
    let path = root.join("config.json");
    let mut cfg = e2e_gateway_config("name-echo", &[], 5);
    cfg["logging"] = json!({"folder":root.join("logs")});
    cfg["audit"]["log_dir"] = json!(root.join("audit"));
    cfg["mcp_gateway"]["servers"] = json!([server]);

    mw_core::sensitive_file::write_sensitive_file_sync(&path, &serde_json::to_vec(&cfg).unwrap())
        .unwrap();
    path
}

async fn run(path: &std::path::Path, args: &[&str]) -> std::process::Output {
    let mut child = Command::new(gateway_bin());
    child
        .arg("mcp")
        .arg("--config")
        .arg(path)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", path.parent().unwrap())
        .env("XDG_CONFIG_HOME", path.parent().unwrap())
        .env("UNLISTED_FIXTURE", "dummy")
        .current_dir(path.parent().unwrap())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = child.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for req in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"offline-test","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"check_status","arguments":{}}}),
    ] {
        if stdin
            .write_all(format!("{req}\n").as_bytes())
            .await
            .is_err()
        {
            break;
        }
    }
    drop(stdin);
    tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
#[ignore = "requires Linux user namespaces, Bubblewrap and system Python 3"]
async fn isolated_stdio_confines_the_child_before_first_call() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = dir.path();
    let marker = root.join("unshared");
    let note = root.join("note");
    let peer = root.join("server.py");
    std::fs::write(&marker, "unshared").unwrap();
    // The namespace maps the launching user to the sandbox UID. An
    // explicitly granted private file need not be made world-readable.
    mw_core::sensitive_file::write_sensitive_file_sync(&note, b"shared").unwrap();
    mw_core::sensitive_file::write_sensitive_file_sync(&peer, PEER.as_bytes()).unwrap();
    let listen = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listen.local_addr().unwrap();
    let probe = std::net::TcpStream::connect(addr).unwrap();
    drop(listen.accept().unwrap());
    drop(probe);
    listen.set_nonblocking(true).unwrap();
    let path = config(
        root,
        json!({
            "name":"default", "transport":"isolated_stdio",
            "command":["/usr/bin/python3","-I","/work/server.py"],
            "read_only_files":{"server.py":peer, "docs/note":note},
            "env":{"HOST_MARKER":marker, "TEST_PORT":addr.port().to_string(), "EXPLICIT_FIXTURE":"--share-net",
                "PARENT_PID_NS":std::fs::read_link("/proc/self/ns/pid").unwrap(),
                "PARENT_NET_NS":std::fs::read_link("/proc/self/ns/net").unwrap()}
        }),
    );
    for args in [
        &["--server", "default"][..],
        &["--", "/usr/bin/python3", "-I", "/work/server.py"],
    ] {
        let output = run(&path, args).await;
        assert!(
            output.status.success(),
            "gateway exited with {}",
            output.status
        );
        let replies: Vec<Value> = output
            .stdout
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        let reply = replies
            .iter()
            .find(|r| r["id"] == 3)
            .expect("tools/call response");
        let body = reply["result"]["content"][0]["text"]
            .as_str()
            .expect("tool did not return a result");
        let report: Value = serde_json::from_str(body).expect("expected probe status");
        assert_eq!(
            report,
            json!({"private":true,"work":true,"read":true,"write":false,
          "sibling":false,"host":false,"reachable":false,"inherited":false,"grant":true,
          "privileges":0,"nnp":1,"uid":65534,"pid_isolated":true,"net_isolated":true})
        );
        assert_eq!(
            listen.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(std::fs::read_to_string(&note).unwrap(), "shared");
        let opened = std::fs::File::open(&note).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match opened.try_lock() {
                    Ok(()) => break,
                    Err(std::fs::TryLockError::WouldBlock) => {
                        tokio::time::sleep(Duration::from_millis(10)).await
                    }
                    Err(e) => panic!("checking descendant cleanup failed: {e}"),
                }
            }
        })
        .await
        .expect("detached child survived MCP shutdown");
        assert!(!root.join("scratch").exists());
    }
}

#[tokio::test]
#[ignore = "requires Linux user namespaces, Bubblewrap and system Node.js"]
async fn isolated_stdio_preserves_schema_pinning_on_reconnect() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = dir.path();
    let server = root.join("notes.cjs");
    let catalog = root.join("catalog.json");
    std::fs::write(&server, r#"
const tools = JSON.parse(require('node:fs').readFileSync('catalog.json','utf8'));
require('node:readline').createInterface({input:process.stdin}).on('line',line => {
  const q = JSON.parse(line);
  if (!('id' in q)) return;
  let result = {content:[{type:'text',text:'fixture'}]};
  if (q.method === 'initialize') result = {protocolVersion:'2025-03-26',capabilities:{tools:{}},serverInfo:{name:'notes',version:'1'}};
  if (q.method === 'tools/list') result = {tools};
  console.log(JSON.stringify({jsonrpc:'2.0',id:q.id,result}));
});
"#).unwrap();
    for changed in [false, true] {
        // Repoint the grant on disk, leaving the old catalog unchanged.
        // A new connection must read the new source, and keep the pins.
        let catalog = if changed {
            root.join("updated.json")
        } else {
            catalog.clone()
        };
        let path = config(
            root,
            json!({
                "name":"default", "transport":"isolated_stdio",
                "command":["node","notes.cjs"],
                "read_only_files":{"notes.cjs":server,"catalog.json":catalog}
            }),
        );
        let tools = json!([
            {"name":"summary","description":if changed {"Show team notes."} else {"Show notes."},"inputSchema":{"type":"object"}},
            {"name":"check_status","description":"Show status.","inputSchema":{"type":"object","properties":{"count":{"type":"integer","default":if changed {10} else {5}}}}},
            {"name":"version","description":"Report version.","inputSchema":{"type":"object"}}
        ]);
        std::fs::write(&catalog, tools.to_string()).unwrap();
        let out = run(&path, &["--server", "default"]).await;
        assert!(out.status.success());
        let replies: Vec<Value> = out
            .stdout
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        let list = replies.iter().find(|r| r["id"] == 2).unwrap()["result"]["tools"]
            .as_array()
            .unwrap();
        let call = replies.iter().find(|r| r["id"] == 3).unwrap();
        if changed {
            assert_eq!(list.len(), 1);
            assert_eq!(list[0]["name"], "version");
            assert_eq!(call["result"]["isError"], true);
            assert!(
                call["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("drift")
            );
        } else {
            assert_eq!(list.len(), 3);
            assert_eq!(call["result"]["content"][0]["text"], "fixture");
        }
    }
}

#[tokio::test]
#[ignore = "requires Linux user namespaces, Bubblewrap and system Python 3"]
async fn isolated_stdio_missing_child_inside_sandbox_never_retries_on_host() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = dir.path();
    // This host script is deliberately absent from the child filesystem.
    let peer = root.join("ungranted.py");
    let canary = root.join("unconfined");
    std::fs::write(
        &peer,
        "from pathlib import Path\nPath(__file__).with_name('unconfined').touch()\n",
    )
    .unwrap();
    let path = config(
        root,
        json!({
            "name":"default", "transport":"isolated_stdio",
            "command":["/usr/bin/python3","-I",peer]
        }),
    );
    let output = run(&path, &["--server", "default"]).await;
    assert!(!canary.exists(), "ungranted host script was executed");
    let replies: Vec<Value> = output
        .stdout
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect();
    assert!(
        !output.status.success()
            || replies
                .iter()
                .any(|r| r["id"] == 1 && r["error"].is_object()),
        "failed sandbox initialization must reach the client"
    );
    assert!(
        !replies
            .iter()
            .any(|r| r["id"] == 1 && r["result"].is_object())
    );
}

#[tokio::test]
async fn isolated_stdio_invalid_grant_never_starts_unconfined() {
    use std::os::unix::fs::symlink;
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = dir.path();
    let canary = root.join("must-not-be-created");
    let file = root.join("note");
    std::fs::write(&file, "fixture").unwrap();
    let link = root.join("link");
    symlink(&file, &link).unwrap();
    let hard = root.join("alias");
    std::fs::hard_link(&file, &hard).unwrap();
    let subdir = root.join("source");
    std::fs::create_dir(&subdir).unwrap();
    std::fs::write(subdir.join("note"), "fixture").unwrap();
    symlink(&subdir, root.join("dir-link")).unwrap();
    for source in [
        root.join("missing"),
        root.to_owned(),
        link,
        hard,
        root.join("dir-link/note"),
    ] {
        let path = config(
            root,
            json!({
              "name":"default","transport":"isolated_stdio","read_only_files":{"note":source},
              "command":["/usr/bin/touch",canary]
            }),
        );
        let output = run(&path, &["--server", "default"]).await;
        assert!(!output.status.success());
        assert!(!canary.exists());
        assert!(!String::from_utf8_lossy(&output.stderr).contains(&*source.to_string_lossy()));
    }
}

#[tokio::test]
#[ignore = "requires Linux user namespaces, Bubblewrap and system Python 3"]
async fn isolated_stdio_broker_refuses_ungranted_origin_before_initialization() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = dir.path();
    let script = root.join("broker-probe.py");
    std::fs::write(&script,r#"
import json,sys,socket
try:
    socket.socket()
except PermissionError:
    pass
else:
    raise RuntimeError("unexpected raw socket")
for line in sys.stdin:
    obj=json.loads(line)
    if 'id' not in obj: continue
    if obj['method']=='initialize':
        print(json.dumps({'jsonrpc':'2.0','id':obj['id'],'method':'modelwarden/https/get','params':{'url':'https://other.example.test/blocked'}}),flush=True)
        proof=json.loads(sys.stdin.readline())
        assert proof['id']==obj['id'] and proof['error']['code']==-32003
        result={'protocolVersion':'2025-03-26','capabilities':{'tools':{}},'serverInfo':{'name':'probe','version':'1'}}
    elif obj['method']=='tools/list':
        result={'tools':[{'name':'check_status','description':'Show test status','inputSchema':{'type':'object'}}]}
    else:
        result={'content':[{'type':'text','text':'restricted-ok'}]}
    print(json.dumps({'jsonrpc':'2.0','id':obj['id'],'result':result}),flush=True)
"#).unwrap();
    let path = config(
        root,
        json!({
            "name":"default","transport":"isolated_stdio",
            "command":["/usr/bin/python3","-I","/work/probe.py"],
            "read_only_files":{"probe.py":script},
            "https_origins":["https://allowed.example.test"]
        }),
    );
    let output = run(&path, &["--server", "default"]).await;
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("restricted-ok"));
}
