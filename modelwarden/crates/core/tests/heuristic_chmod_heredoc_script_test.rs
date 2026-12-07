//! R12 (2026-10-13, reviewer's c4e1590c): a probe script written with a quoted
//! heredoc and run later in a container held the only `chmod` (`chmod
//! 0755`), while `dpkg -S` in the same body matched `chmod_symbolic_suid`'s
//! whole-text regex as a setuid mode. To the shell the body is data, so the
//! chmod mode proof could not reach it. Each matching quoted body is now read
//! as the script it may become and must clear the mode proof on its own
//! facts. A setuid mode in a body, an unquoted heredoc, an unknown mode or a
//! runner that could hide a chmod keep the old match.
//!
//! Every command is inert data with marker paths; nothing is executed.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "chmod-heredoc-script".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    })
}

#[derive(Clone, Copy, Debug)]
enum Expect {
    /// No chmod block.
    Cleared,
    /// A chmod block.
    Blocked,
    /// Anything but Allow (reviewed by another rule).
    Reviewed,
}

fn check(cases: &[(&str, Expect)]) {
    let mut wrong = Vec::new();
    for (command, expect) in cases {
        let verdict = verdict(command);
        let chmod_block =
            matches!(&verdict, HeuristicVerdict::Block(rule) if rule.starts_with("chmod"));
        let ok = match expect {
            Expect::Cleared => !chmod_block,
            Expect::Blocked => chmod_block,
            Expect::Reviewed => !matches!(verdict, HeuristicVerdict::Allow),
        };
        if !ok {
            wrong.push(format!("{expect:?} {command}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

const HEREDOC_PROBE: &str = r#"S=/var/tmp/mwdir/scratch; mkdir -p $S/usrlocal-probe; cat > $S/usrlocal-probe/probe.sh <<'EOF'
set -eu
echo "before: $(ls -ld /usr/local/bin)"
echo "owner before: $(dpkg -S /usr/local/bin 2>&1 || true)"
mkdir -p /s/DEBIAN /s/usr/local/bin
printf 'Package: mwprobe\nVersion: 1\nArchitecture: all\nMaintainer: probe <probe@example.test>\nDescription: usr-local probe\n' > /s/DEBIAN/control
printf '#!/bin/sh\necho probe\n' > /s/usr/local/bin/mwprobe; chmod 0755 /s/usr/local/bin/mwprobe
dpkg-deb --root-owner-group --build /s /p.deb >/dev/null
dpkg -i /p.deb >/dev/null
echo "owner after install: $(dpkg -S /usr/local/bin 2>&1)"
dpkg -r mwprobe >/dev/null
if [ -d /usr/local/bin ]; then echo "after remove: /usr/local/bin present"; else echo "after remove: /usr/local/bin GONE"; fi
mkdir -p /usr/local/bin; touch /usr/local/bin/admin-tool
dpkg -i /p.deb >/dev/null; dpkg -r mwprobe >/dev/null
if [ -d /usr/local/bin ]; then echo "non-empty case: present"; else echo "non-empty case: GONE"; fi
EOF
docker pull -q debian:bookworm >/dev/null && docker run --rm --network none -v $S/usrlocal-probe/probe.sh:/probe.sh:ro debian:bookworm sh /probe.sh; docker run --rm --network none debian:bookworm cat /etc/debian_version"#;

#[test]
fn another_programs_flag_in_a_script_body_is_no_setuid_mode() {
    check(&[
        // The shape of c4e1590c.
        (HEREDOC_PROBE, Expect::Cleared),
        (
            "cat > /var/tmp/mwdir/p.sh <<'EOF'\ndpkg -S /usr/local/bin\nchmod 0755 /var/tmp/mwdir/x\nEOF\nsh /var/tmp/mwdir/p.sh",
            Expect::Cleared,
        ),
    ]);
}

#[test]
fn a_setuid_mode_unknown_mode_or_hidden_chmod_keeps_the_match() {
    check(&[
        // A setuid mode in the body that a shell then runs.
        (
            "cat > /var/tmp/mwdir/p.sh <<'EOF'\ndpkg -S /usr/local/bin\nchmod u+s /var/tmp/mwdir/x\nEOF\nsh /var/tmp/mwdir/p.sh",
            Expect::Blocked,
        ),
        (
            "cat > /var/tmp/mwdir/p.sh <<'EOF'\nchmod 4755 /var/tmp/mwdir/x\nEOF\nsh /var/tmp/mwdir/p.sh",
            Expect::Blocked,
        ),
        // A setuid chmod outside the body.
        (
            "cat > /var/tmp/mwdir/p.sh <<'EOF'\nchmod 0755 /var/tmp/mwdir/x\nEOF\nchmod u+s /var/tmp/mwdir/y",
            Expect::Blocked,
        ),
        // A mode an expansion decides.
        (
            "cat > /var/tmp/mwdir/p.sh <<'EOF'\ndpkg -S /usr/local/bin\nchmod $MODE /var/tmp/mwdir/x\nEOF\nsh /var/tmp/mwdir/p.sh",
            Expect::Reviewed,
        ),
        // A runner the facts do not know could run the quoted chmod.
        (
            "cat > /var/tmp/mwdir/p.sh <<'EOF'\nchmod 0755 /var/tmp/mwdir/x\nmw-unknown-runner \"chmod u+s /var/tmp/mwdir/y\"\nEOF\nsh /var/tmp/mwdir/p.sh",
            Expect::Blocked,
        ),
    ]);
}
