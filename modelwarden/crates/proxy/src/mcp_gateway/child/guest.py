# Linux container PID 1. The host supplies one framed launch record before
# the first MCP byte. No host paths, inherited credentials or Docker socket.
import base64, json, os, select, subprocess, sys
def take(n):
    buf = bytearray()
    while len(buf) < n:
        piece = os.read(0, min(65536, n - len(buf)))
        if not piece:
            sys.exit(125)
        buf.extend(piece)
    return buf
def main():
    if os.getpid() != 1 or os.getuid() != 0:
        sys.exit(125)
    setup = json.loads(take(int.from_bytes(take(8), 'big')))
    os.umask(0o022)
    for name, encoded in setup['files'].items():
        if not all(part not in ('', '.', '..') for part in name.split('/')):
            sys.exit(125)
        path = '/work/' + name
        os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
        with open(path, 'xb') as f:
            f.write(base64.b64decode(encoded, validate=True))
        os.chmod(path, 0o444)
    os.chmod('/work', 0o555)
    # Drop both guest setup capabilities before executing server code.
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    if os.getresuid() != (65534,)*3 or os.getresgid() != (65534,)*3:
        sys.exit(125)
    os.umask(0o077)
    os.mkdir('/tmp/home', 0o700)
    env = dict(setup['env'])
    env.update(HOME='/tmp/home', PATH='/usr/local/bin:/usr/bin:/bin', TMPDIR='/tmp')
    server = subprocess.Popen(setup['argv'], cwd='/work', env=env, stderr=subprocess.DEVNULL, close_fds=True)
    del setup
    # PID 1 exiting also ends detached descendants in this private PID namespace.
    monitor = select.poll()
    monitor.register(0, select.POLLERR | select.POLLHUP)
    while server.poll() is None:
        if monitor.poll(200):
            sys.exit(0)
    sys.exit(server.returncode)
try:
    main()
except Exception:
    sys.exit(125)
