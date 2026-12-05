//! `chmod 700 $T` with `T=$(mktemp -d …)` was hard-blocked as a SUID chmod
//! because the row's regex matched the date `2026` in a heredoc comment. The
//! mktemp binding already makes the mode known (99902df9), but two other words
//! voided the literal scope: `trap 'rm -r "$T"' EXIT` (a scope setter) and a
//! `$(find … | wc -l)` substitution in a closing `echo`. An EXIT-only trap runs
//! after every command, and a substitution runs in a subshell, so neither can
//! change `$T` before chmod reads it. Every other trap, and any substitution
//! that runs or holds `chmod`, keeps the whole-text fallback.
//!
//! Every input is inert data; nothing is executed.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "fp-r46".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    })
}

fn chmod_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(rule) if rule.starts_with("chmod"))
}

/// Reviewer's blocked command, verbatim (owner-install/r46-blocked-command.txt).
const VERIFY_CMD: &str = r##"T=$(mktemp -d /var/tmp/oc-verify.XXXXXX); chmod 700 $T; trap 'rm -r "$T"' EXIT; cat > $T/verify.py <<'EOF'
# Reviewer 2026-10-19: from one cwd, count the ModelWarden plugin entries OpenCode resolves (prints only those entries)
# and check `opencode models modelwarden` (prints only counts/booleans; every stdout line must be a route id).
import json, os, re, subprocess, sys
cwd, tmp = sys.argv[1], sys.argv[2]
oc = "/home/user/.local/bin/opencode"
dump = os.path.join(tmp, "debug-config.json")
with open(dump, "w", opener=lambda p, f: os.open(p, f, 0o600)) as out:
    subprocess.run([oc, "debug", "config"], cwd=cwd, stdout=out, stderr=subprocess.DEVNULL, timeout=120, stdin=subprocess.DEVNULL)
text = open(dump).read()
os.remove(dump)
cfg = json.JSONDecoder().raw_decode(text, text.index("{"))[0]
mw = [p if isinstance(p, str) else p[0] for p in cfg.get("plugin", []) if "modelwarden" in json.dumps(p).lower()]
others = len(cfg.get("plugin", [])) - len(mw)
del text, cfg
mod = subprocess.run([oc, "models", "modelwarden"], cwd=cwd, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
lines = mod.stdout.splitlines()
only_routes = all(re.fullmatch(r"modelwarden/[A-Za-z0-9._:-]+", l) for l in lines)
print(json.dumps({"cwd": cwd, "mw_plugin_entries": mw, "other_plugin_entries": others, "models_rc": mod.returncode,
                  "routes": len(lines), "every_line_is_a_route_id": only_routes, "stderr_bytes": len(mod.stderr)}))
EOF
python3 -I $T/verify.py /path/to/modelwarden $T; python3 -I $T/verify.py /var/tmp $T; echo "files left named modelwarden-opencode.js in the two autoload dirs: $(find /home/user/.config/opencode/plugins /path/to/modelwarden/.opencode/plugins -name 'modelwarden-opencode.js' | wc -l)""##;

const HEAD: &str = "T=$(mktemp -d /var/tmp/r46.XXXXXX); chmod 700 $T";
const DATE: &str = "; echo 'run of 2026-10-19'";

#[test]
fn r46_an_exit_trap_and_a_counting_substitution_keep_the_mode_scoped() {
    for command in [
        VERIFY_CMD.to_string(),
        format!("{HEAD}; trap 'rm -r \"$T\"' EXIT{DATE}"),
        format!("{HEAD}; trap -- 'rm -r \"$T\"' EXIT 0{DATE}"),
        format!("{HEAD}{DATE}; echo \"n=$(ls /var/tmp | wc -l)\""),
        format!("{HEAD}{DATE}; echo \"n=`ls /var/tmp | wc -l`\""),
        // Was pinned as flagged under option d (heuristic_chmod_compound_test).
        "DIR=/tmp/mwmarker-dd; chmod +x $DIR/marker.sh; du -s \"$(pwd)\"".to_string(),
    ] {
        assert!(
            !chmod_block(&verdict(&command)),
            "{command}: {:?}",
            verdict(&command)
        );
    }
}

/// A trap that can fire before chmod, a substitution that runs or names
/// chmod, or a trap whose signals are not plain keeps the whole-text match.
#[test]
fn r46_other_traps_and_chmod_substitutions_keep_the_fallback() {
    for command in [
        format!("trap 'T=x' DEBUG; {HEAD}{DATE}"),
        format!("{HEAD}; trap 'rm -r \"$T\"' EXIT INT{DATE}"),
        format!("{HEAD}; trap 'rm -r \"$T\"' $SIG{DATE}"),
        format!("{HEAD}; trap 'x'{DATE}"),
        format!("{HEAD}{DATE}; echo \"$(chmod 700 $T)\""),
        format!("{HEAD}{DATE}; sudo chmod 700 \"$(echo $T)\""),
        // A chmod inside any substitution keeps every substitution voiding
        // the scope, even one that only counts.
        format!(
            "{HEAD}{DATE}; echo \"n=$(ls /var/tmp | wc -l)\"; echo \"$(chmod 700 /var/tmp/b)\""
        ),
    ] {
        assert!(
            chmod_block(&verdict(&command)),
            "{command}: {:?}",
            verdict(&command)
        );
    }
}

/// The real SUID modes still block, scoped or not.
#[test]
fn r46_a_suid_mode_still_blocks() {
    for command in [
        "T=$(mktemp -d /var/tmp/r46.XXXXXX); chmod 4755 $T; trap 'rm -r \"$T\"' EXIT".to_string(),
        format!("{HEAD}; trap 'chmod 4755 \"$T\"' EXIT"),
        format!("{HEAD}; echo \"$(chmod 4755 $T)\""),
    ] {
        assert!(
            chmod_block(&verdict(&command)),
            "{command}: {:?}",
            verdict(&command)
        );
    }
}
