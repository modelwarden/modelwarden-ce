//! Wrapper registry (shared-command-parser D4).
//!
//! One table answers "which word of this simple command is the program that
//! actually runs?" for wrappers such as `sudo`, `env`, `timeout`, `xargs`,
//! `find -exec`, shells and container runners. Each row records option
//! arity, positional operands, informational flags and where the command
//! comes from, and cites the legacy table it covers.
//!
//! The registry fails to `Incomplete`, never to a guessed program: an unknown
//! option, a non-literal option word or a missing operand stops resolution
//! at that word. It decides nothing about shell syntax; the walker re-parses
//! command strings and scripts.

use crate::command_facts::model::{ExecContext, GapKind};
use crate::wrapper_tools::MAX_RTK_PREFIX_DEPTH;

/// The parts of a shell word the registry reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WordView<'a> {
    pub value: &'a str,
    pub literal: bool,
}

impl<'a> From<&'a crate::command_facts::syntax::FactsWord> for WordView<'a> {
    fn from(word: &'a crate::command_facts::syntax::FactsWord) -> Self {
        Self {
            value: &word.value,
            literal: word.literal,
        }
    }
}

/// How a wrapper hands on its command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopKind {
    /// Runs the rest of its argv (`sudo`, `env`, `nice`).
    Transparent,
    /// Runs a command carried in its arguments (`xargs`, `find -exec`,
    /// `watch`, `trap`, `eval`).
    ArgumentCommand,
    /// Runs a payload on another host or in a container (`ssh`, `docker`).
    Remote,
    /// A POSIX shell reading `-c`, a script file or stdin.
    Shell,
    /// An interpreter whose source is not shell (`python -c`, `node -e`).
    Interpreter,
    /// Prints information about a command without running it (`type`).
    Informational,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    /// Index of the wrapper word.
    pub index: usize,
    pub wrapper: &'static str,
    pub kind: HopKind,
}

/// What the end of a wrapper chain runs. Indices point into the resolved
/// words.
#[derive(Debug, Clone, PartialEq)]
pub enum Payload {
    /// The word at this index is the program; the following words are its
    /// arguments.
    Program(usize),
    /// A shell command string: one word, or (`joined`) the words from
    /// `index` on joined with spaces.
    CommandString {
        index: usize,
        joined: bool,
        context: ExecContext,
    },
    /// argv from `start` up to the terminator word (`find -exec … ;`).
    ExecUntil { start: usize, terminator: usize },
    /// An `env -S` payload: the literal word at `index`, from byte `offset`
    /// (non-zero for the attached forms). `env` splits it into words by its
    /// own quote rules and processes them in place of the option, so the
    /// walker splices the split words into the `env` invocation (D4).
    SplitArgv { index: usize, offset: usize },
    /// A script file the shell runs.
    ScriptFile(usize),
    /// The shell reads its script from stdin.
    StdinScript,
    /// The words from `index` on run remotely; they are not analysed.
    Remote { wrapper: &'static str, index: usize },
    /// Non-shell source: opaque, no execution, no gap.
    InterpreterSource,
    /// The wrapper runs nothing else.
    NoExecution,
    /// Resolution stopped at word `at`; `at` may equal the word count when
    /// an operand is missing.
    Incomplete { at: usize, kind: GapKind },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Resolution {
    /// Wrapper hops in order. Each is itself a local execution.
    pub hops: Vec<Hop>,
    pub payload: Payload,
    /// Further payloads of the last hop (a second `find -exec`).
    pub more: Vec<Payload>,
}

/// How a row finds its command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// Options, then `positionals` operands, then the command's argv.
    Argv { positionals: usize },
    /// `env`: assignments and options, `-S` is incomplete.
    Env,
    /// RTK: global flags, its own builtins, command-carrying subcommands and
    /// passthrough to the program after the subcommand.
    Rtk,
    /// Tokrim (`tkr`): global flags, its own builtins, and transparent
    /// passthrough to the wrapped command.
    Tkr,
    /// `sudo`/`doas`: `-s`/`-i` run a shell, `-e` edits.
    Sudo,
    /// `nice`: also `-N`.
    Nice,
    /// `exec`: no words means redirections only.
    Exec,
    /// `command`: `-v`/`-V` only print.
    Command,
    /// `xargs`: argv, carried as an argument command.
    Xargs,
    /// `watch`: a joined shell string, or argv with `-x`.
    Watch,
    /// `find`: `-exec`/`-execdir`/`-ok`/`-okdir … ;|+`.
    Find,
    /// `trap HANDLER SIGNAL…`.
    Trap,
    /// `eval WORDS…`: one joined shell string.
    Eval,
    /// `source FILE`, `. FILE`.
    Source,
    /// A POSIX shell.
    Shell,
    /// A shell whose grammar is not modelled (`fish`, `tcsh`).
    ForeignShell,
    /// `su`/`sg`: only `-c` is resolved.
    SuLike,
    /// `runuser`: `-u USER` argv, otherwise like `su`.
    Runuser,
    /// `flock FILE CMD…` or `flock FILE -c STRING`.
    Flock,
    /// `script -c STRING`.
    Script,
    /// `ssh HOST CMD…`.
    Ssh,
    /// `docker`/`podman` `exec`/`run`.
    Container,
    /// `kubectl exec POD -- CMD…`.
    Kubectl,
    /// `lxc exec CONTAINER -- CMD…`.
    Lxc,
    /// `busybox APPLET …`.
    Busybox,
    /// `toybox APPLET …`: only a literal bare applet is resolved.
    Toybox,
    /// `gdb --args PROG …`.
    Gdb,
    /// `nsenter`: `-r`/`--root` take optional attached/`=` directory args.
    Nsenter,
    /// `bwrap`: handles 0-, 1-, and 2-argument mount/namespace options.
    Bwrap,
    /// Source in another language.
    Interpreter,
    /// Prints about its operands.
    Informational,
    /// Never runs a command (`sudoedit`).
    NoExecution,
    /// zsh's `repeat COUNT`: one count word of any form, then the program,
    /// after the `do` or `{` of the long forms (the parser reads them as
    /// words).
    Repeat,
    /// Forms this registry does not model.
    Uncertain,
}

/// One registry row.
#[derive(Debug, Clone, Copy)]
pub struct WrapperSpec {
    pub name: &'static str,
    /// The legacy table(s) this row covers, or the plan decision.
    pub source: &'static str,
    pub kind: HopKind,
    pub rule: Rule,
    /// Options that take a value: separate (`-u root`), attached to a short
    /// option (`-c3`) or after `=` for a long option (`--user=root`).
    pub value_options: &'static [&'static str],
    /// Options without a value. Short ones may be combined (`-it`).
    pub flag_options: &'static [&'static str],
    /// Options after which nothing is executed.
    pub informational: &'static [&'static str],
    /// Operands of the minimal valid form, placed before `mwmarkercmd`.
    pub minimal: &'static str,
}

/// Abbreviations used in [`WrapperSpec::source`].
pub const SOURCE_LEGEND: &[(&str, &str)] = &[
    ("PD", "parser_differential.rs:30 wrapper_value_options"),
    ("WT", "wrapper_tools::PRIVESC_TOOLS"),
    ("SRP", "heuristic::strip_running_prefix"),
    ("ECN", "heuristic::effective_command_name"),
    ("TC", "tool_chains::TRANSPARENT_PREFIXES"),
    ("AL", "allocations::matching payload functions"),
];

#[allow(clippy::too_many_arguments)]
const fn row(
    name: &'static str,
    source: &'static str,
    kind: HopKind,
    rule: Rule,
    value_options: &'static [&'static str],
    flag_options: &'static [&'static str],
    informational: &'static [&'static str],
    minimal: &'static str,
) -> WrapperSpec {
    WrapperSpec {
        name,
        source,
        kind,
        rule,
        value_options,
        flag_options,
        informational,
        minimal,
    }
}

use HopKind::{ArgumentCommand, Informational, Interpreter, Remote, Shell, Transparent};

const SHELL_VALUES: &[&str] = &["-o", "+o", "-O", "+O", "--rcfile", "--init-file"];
const SHELL_FLAGS: &[&str] = &[
    "-a",
    "-b",
    "-c",
    "-e",
    "-f",
    "-h",
    "-i",
    "-k",
    "-l",
    "-m",
    "-n",
    "-p",
    "-r",
    "-s",
    "-t",
    "-u",
    "-v",
    "-x",
    "-B",
    "-C",
    "-E",
    "-H",
    "-P",
    "-T",
    "+a",
    "+b",
    "+e",
    "+f",
    "+h",
    "+k",
    "+m",
    "+n",
    "+p",
    "+u",
    "+v",
    "+x",
    "+B",
    "+C",
    "+E",
    "+H",
    "+P",
    "+T",
    "--login",
    "--noprofile",
    "--norc",
    "--posix",
    "--restricted",
    "--verbose",
    "--noediting",
    "--debugger",
    "--protected",
];
const VERSION_HELP: &[&str] = &["--help", "--version"];
const SUDO_VALUES: &[&str] = &[
    "-u",
    "-g",
    "-h",
    "-p",
    "-C",
    "-D",
    "-r",
    "-t",
    "-U",
    "-T",
    "-R",
    "--user",
    "--group",
    "--host",
    "--prompt",
    "--close-from",
    "--chdir",
    "--role",
    "--type",
    "--other-user",
    "--command-timeout",
    "--chroot",
];
const SUDO_FLAGS: &[&str] = &[
    "-A",
    "-b",
    "-B",
    "-E",
    "-H",
    "-K",
    "-k",
    "-n",
    "-P",
    "-S",
    "-s",
    "-i",
    "--askpass",
    "--background",
    "--bell",
    "--preserve-env",
    "--set-home",
    "--remove-timestamp",
    "--reset-timestamp",
    "--non-interactive",
    "--preserve-groups",
    "--stdin",
    "--shell",
    "--login",
];
const SUDO_INFO: &[&str] = &[
    "-e",
    "--edit",
    "-l",
    "--list",
    "-v",
    "--validate",
    "-V",
    "--version",
    "--help",
];
const ENV_VALUES: &[&str] = &["-u", "--unset", "-C", "--chdir", "-a", "--argv0", "-P"];
const ENV_FLAGS: &[&str] = &[
    "-i",
    "--ignore-environment",
    "-0",
    "--null",
    "-v",
    "--debug",
    "--block-signal",
    "--default-signal",
    "--ignore-signal",
    "--list-signal-handling",
];
const XARGS_VALUES: &[&str] = &[
    "-E",
    "-I",
    "-J",
    "-L",
    "-n",
    "-P",
    "-R",
    "-s",
    "-S",
    "-d",
    "-a",
    "--eof",
    "--replace",
    "--max-lines",
    "--max-args",
    "--max-procs",
    "--max-chars",
    "--arg-file",
    "--delimiter",
];
const XARGS_FLAGS: &[&str] = &[
    "-0",
    "-r",
    "-t",
    "-p",
    "-x",
    "-o",
    "--null",
    "--no-run-if-empty",
    "--verbose",
    "--interactive",
    "--exit",
    "--open-tty",
];
const STRACE_VALUES: &[&str] = &[
    "-o",
    "-e",
    "-p",
    "-s",
    "-E",
    "-u",
    "-a",
    "-b",
    "-I",
    "-O",
    "-S",
    "-X",
    "-P",
    "--output",
    "--trace",
    "--attach",
    "--string-limit",
    "--env",
    "--user",
];
const STRACE_FLAGS: &[&str] = &[
    "-f",
    "-F",
    "-c",
    "-C",
    "-d",
    "-D",
    "-i",
    "-k",
    "-q",
    "-r",
    "-t",
    "-T",
    "-v",
    "-w",
    "-x",
    "-y",
    "-z",
    "-Z",
    "--follow-forks",
    "--summary-only",
    "--summary",
];
const LTRACE_VALUES: &[&str] = &[
    "-a",
    "-A",
    "-D",
    "-e",
    "-F",
    "-l",
    "-n",
    "-o",
    "-p",
    "-s",
    "-u",
    "-w",
    "-x",
    "--align",
    "--config",
    "--debug",
    "--indent",
    "--library",
    "--output",
];
const LTRACE_FLAGS: &[&str] = &[
    "-b",
    "-c",
    "-C",
    "-f",
    "-i",
    "-L",
    "-r",
    "-S",
    "-t",
    "-T",
    "--demangle",
    "--no-signals",
];
const CONTAINER_VALUES: &[&str] = &[
    "-e",
    "--env",
    "--env-file",
    "-u",
    "--user",
    "-w",
    "--workdir",
    "--detach-keys",
    "-v",
    "--volume",
    "-p",
    "--publish",
    "--name",
    "--network",
    "--net",
    "-h",
    "--hostname",
    "-l",
    "--label",
    "--mount",
    "-m",
    "--memory",
    "--cpus",
    "--platform",
    "--pull",
    "--restart",
    "--add-host",
    "--device",
    "--cap-add",
    "--cap-drop",
    "--security-opt",
    "--tmpfs",
    "--ulimit",
    "--log-driver",
    "--log-opt",
    "--dns",
    "--shm-size",
    "--gpus",
    "--ipc",
    "--pid",
    "--userns",
    "--label-file",
    "--cidfile",
    "-a",
    "--attach",
    "--expose",
    "--link",
    "--runtime",
    "--stop-signal",
    "--stop-timeout",
    "--volumes-from",
    "--group-add",
];
const CONTAINER_FLAGS: &[&str] = &[
    "-d",
    "--detach",
    "-i",
    "--interactive",
    "-t",
    "--tty",
    "--rm",
    "--privileged",
    "--init",
    "-P",
    "--publish-all",
    "--read-only",
    "-q",
    "--quiet",
];
const SSH_VALUES: &[&str] = &[
    "-b", "-B", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-p",
    "-Q", "-R", "-S", "-W", "-w",
];
const SSH_FLAGS: &[&str] = &[
    "-4", "-6", "-A", "-a", "-C", "-f", "-g", "-K", "-k", "-M", "-N", "-n", "-q", "-s", "-T", "-t",
    "-v", "-X", "-x", "-Y", "-y",
];

/// The registry table.
pub const REGISTRY: &[WrapperSpec] = &[
    row(
        "rtk",
        "global options, builtins, shell-string carriers and passthrough",
        Transparent,
        Rule::Rtk,
        &[],
        &[],
        &[],
        "proxy",
    ),
    row(
        "tkr",
        "tokrim global options, builtins and transparent command passthrough",
        Transparent,
        Rule::Tkr,
        &[],
        &[],
        &[],
        "",
    ),
    // Privilege and identity.
    row(
        "sudo",
        "PD, WT, TC, AL (sudo_payload_index)",
        Transparent,
        Rule::Sudo,
        SUDO_VALUES,
        SUDO_FLAGS,
        SUDO_INFO,
        "",
    ),
    row(
        "doas",
        "PD, WT, TC",
        Transparent,
        Rule::Sudo,
        &["-u", "-C"],
        &["-n", "-s", "-L"],
        &["-C", "-L"],
        "",
    ),
    row(
        "sudoedit",
        "D4 pinned (sudo -e)",
        Informational,
        Rule::NoExecution,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "pkexec",
        "WT",
        Transparent,
        Rule::Argv { positionals: 0 },
        &["--user"],
        &["--disable-internal-agent", "--keep-cwd"],
        VERSION_HELP,
        "",
    ),
    row(
        "su",
        "WT",
        Transparent,
        Rule::SuLike,
        &[
            "-s",
            "--shell",
            "-g",
            "--group",
            "-G",
            "--supp-group",
            "-w",
            "--whitelist-environment",
        ],
        &[
            "-",
            "-l",
            "--login",
            "-m",
            "-p",
            "--preserve-environment",
            "-P",
            "--pty",
            "-f",
            "--fast",
        ],
        VERSION_HELP,
        "-c",
    ),
    row(
        "sg",
        "WT",
        Transparent,
        Rule::SuLike,
        &[],
        &[],
        VERSION_HELP,
        "mwgroup -c",
    ),
    row(
        "runuser",
        "WT, TC",
        Transparent,
        Rule::Runuser,
        &[
            "-u",
            "--user",
            "-g",
            "--group",
            "-G",
            "--supp-group",
            "-s",
            "--shell",
            "-w",
            "--whitelist-environment",
        ],
        &[
            "-",
            "-l",
            "--login",
            "-m",
            "-p",
            "--preserve-environment",
            "-P",
            "--pty",
            "-f",
            "--fast",
        ],
        VERSION_HELP,
        "-u mwuser",
    ),
    row(
        "setpriv",
        "WT",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[
            "--reuid",
            "--regid",
            "--ruid",
            "--euid",
            "--rgid",
            "--egid",
            "--groups",
            "--inh-caps",
            "--ambient-caps",
            "--bounding-set",
            "--securebits",
            "--pdeathsig",
            "--selinux-label",
            "--apparmor-profile",
            "--landlock-access",
            "--landlock-rule",
        ],
        &[
            "--clear-groups",
            "--keep-groups",
            "--init-groups",
            "--no-new-privs",
            "--nnp",
            "--reset-env",
        ],
        &["-d", "--dump", "--list-caps", "--help", "--version"],
        "",
    ),
    // Process environment and scheduling.
    row(
        "env",
        "PD, WT, TC, AL (env_payload_index), ECN",
        Transparent,
        Rule::Env,
        ENV_VALUES,
        ENV_FLAGS,
        VERSION_HELP,
        "",
    ),
    row(
        "nohup",
        "PD, WT, TC, AL (simple_payload_index)",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[],
        &[],
        VERSION_HELP,
        "",
    ),
    row(
        "setsid",
        "PD, TC",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[],
        &["-c", "--ctty", "-f", "--fork", "-w", "--wait"],
        VERSION_HELP,
        "",
    ),
    row(
        "nice",
        "PD, WT, TC",
        Transparent,
        Rule::Nice,
        &["-n", "--adjustment"],
        &[],
        VERSION_HELP,
        "",
    ),
    row(
        "ionice",
        "PD, WT, TC",
        Transparent,
        Rule::Argv { positionals: 0 },
        &["-c", "-n", "--class", "--classdata"],
        &["-t", "--ignore"],
        &[
            "-p",
            "--pid",
            "-P",
            "--pgid",
            "-u",
            "--uid",
            "--help",
            "--version",
        ],
        "",
    ),
    row(
        "timeout",
        "PD, WT, TC, AL (timeout_payload_index)",
        Transparent,
        Rule::Argv { positionals: 1 },
        &["-s", "--signal", "-k", "--kill-after"],
        &["--foreground", "--preserve-status", "-v", "--verbose"],
        VERSION_HELP,
        "5",
    ),
    row(
        "stdbuf",
        "PD, WT, TC, AL (stdbuf_payload_index)",
        Transparent,
        Rule::Argv { positionals: 0 },
        &["-i", "-o", "-e", "--input", "--output", "--error"],
        &[],
        VERSION_HELP,
        "-oL",
    ),
    row(
        "taskset",
        "WT, TC",
        Transparent,
        Rule::Argv { positionals: 1 },
        &[],
        &["-a", "--all-tasks", "-c", "--cpu-list"],
        &["-p", "--pid", "--help", "--version"],
        "0x1",
    ),
    row(
        "chrt",
        "TC",
        Transparent,
        Rule::Argv { positionals: 1 },
        &[
            "-T",
            "--sched-runtime",
            "-P",
            "--sched-period",
            "-D",
            "--sched-deadline",
        ],
        &[
            "-b",
            "--batch",
            "-d",
            "--deadline",
            "-e",
            "--ext",
            "-f",
            "--fifo",
            "-i",
            "--idle",
            "-o",
            "--other",
            "-r",
            "--rr",
            "-R",
            "--reset-on-fork",
            "-v",
            "--verbose",
        ],
        &["-p", "--pid", "-m", "--max", "--help", "--version"],
        "10",
    ),
    row(
        "prlimit",
        "WT",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[],
        &[
            "--as",
            "--core",
            "--cpu",
            "--data",
            "--fsize",
            "--locks",
            "--memlock",
            "--msgqueue",
            "--nice",
            "--nofile",
            "--nproc",
            "--rss",
            "--rtprio",
            "--rttime",
            "--sigpending",
            "--stack",
            "-c",
            "-d",
            "-e",
            "-f",
            "-i",
            "-l",
            "-m",
            "-n",
            "-q",
            "-r",
            "-s",
            "-t",
            "-u",
            "-v",
            "-x",
            "-y",
            "--noheadings",
            "--raw",
            "--verbose",
        ],
        &["-p", "--pid", "-o", "--output", "--help", "--version"],
        "--nofile=64",
    ),
    row(
        "time",
        "PD, WT, TC",
        Transparent,
        Rule::Argv { positionals: 0 },
        &["-f", "--format", "-o", "--output"],
        &[
            "-p",
            "--portability",
            "-a",
            "--append",
            "-v",
            "--verbose",
            "-q",
            "--quiet",
        ],
        VERSION_HELP,
        "",
    ),
    row(
        "unbuffer",
        "PD, WT, TC",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[],
        &["-p"],
        &[],
        "",
    ),
    row(
        "chronic",
        "WT",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[],
        &["-e", "-v"],
        &[],
        "",
    ),
    row(
        "rlwrap",
        "WT",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[
            "-b", "-C", "-D", "-e", "-f", "-g", "-H", "-l", "-M", "-O", "-P", "-s", "-S", "-t",
            "-w", "-z",
        ],
        &[
            "-A", "-c", "-i", "-I", "-n", "-N", "-o", "-r", "-R", "-U", "-W", "-X",
        ],
        &["-v", "--version", "-h", "--help"],
        "",
    ),
    row(
        "systemd-run",
        "WT",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[
            "-u",
            "--unit",
            "-p",
            "--property",
            "--description",
            "--slice",
            "-E",
            "--setenv",
            "--uid",
            "--gid",
            "--working-directory",
            "--nice",
            "--on-active",
            "--on-boot",
            "--on-startup",
            "--on-unit-active",
            "--on-unit-inactive",
            "--on-calendar",
            "--timer-property",
            "--path-property",
            "--socket-property",
            "--service-type",
        ],
        &[
            "--user",
            "--system",
            "--scope",
            "-r",
            "--remain-after-exit",
            "--wait",
            "-t",
            "--pty",
            "-P",
            "--pipe",
            "-G",
            "--collect",
            "-q",
            "--quiet",
            "--no-block",
            "--no-ask-password",
            "-d",
            "--same-dir",
        ],
        VERSION_HELP,
        "",
    ),
    // Namespaces and roots.
    row(
        "chroot",
        "PD, WT, TC, SRP",
        Transparent,
        Rule::Argv { positionals: 1 },
        &["--userspec", "--groups"],
        &["--skip-chdir"],
        VERSION_HELP,
        "/mwroot",
    ),
    row(
        "nsenter",
        "PD, WT, SRP",
        Transparent,
        Rule::Nsenter,
        &[
            "-t", "--target", "-S", "--setuid", "-G", "--setgid", "-w", "--wd",
        ],
        &[
            "-a",
            "--all",
            "-m",
            "--mount",
            "-u",
            "--uts",
            "-i",
            "--ipc",
            "-n",
            "--net",
            "-p",
            "--pid",
            "-U",
            "--user",
            "-C",
            "--cgroup",
            "-T",
            "--time",
            "-F",
            "--no-fork",
            "--preserve-credentials",
        ],
        VERSION_HELP,
        "-t 1 -m",
    ),
    row(
        "numactl",
        "EA-6 (transparent execution wrapper)",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[
            "-C",
            "--physcpubind",
            "-m",
            "--membind",
            "-N",
            "--cpunodebind",
            "-i",
            "--interleave",
            "-p",
            "--preferred",
            "-w",
            "--preferred-many",
            "--cpubind",
            "--offset",
            "--length",
            "--shm",
            "--shmid",
            "--file",
        ],
        &[
            "-l",
            "--localalloc",
            "-a",
            "--all",
            "--strict",
            "--local",
            "--balancing",
            "--huge",
            "--verify",
        ],
        &[
            "-s",
            "--show",
            "-H",
            "--hardware",
            "-V",
            "--version",
            "-h",
            "--help",
        ],
        "-m 0",
    ),
    row(
        "bwrap",
        "EA-6 (bubblewrap transparent sandbox wrapper)",
        Transparent,
        Rule::Bwrap,
        &[
            "--chdir",
            "--proc",
            "--dev",
            "--tmpfs",
            "--mqueue",
            "--dir",
            "--remount-ro",
            "--unsetenv",
            "--hostname",
            "--uid",
            "--gid",
            "--info-fd",
            "--json-status-fd",
            "--sync-fd",
            "--seccomp",
            "--add-seccomp-fd",
            "--block-fd",
            "--userns-block-fd",
            "--lock-file",
            "--args",
            "--perms",
            "--size",
            "--cap-add",
            "--cap-drop",
            "--userns",
            "--userns2",
            "--pidns",
            "--exec-label",
            "--file-label",
            "--argv0",
        ],
        &[
            "--unshare-all",
            "--unshare-user",
            "--unshare-user-try",
            "--unshare-ipc",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-uts",
            "--unshare-cgroup",
            "--unshare-cgroup-try",
            "--share-net",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--as-pid-1",
            "--disable-userns",
            "--assert-userns-disabled",
        ],
        VERSION_HELP,
        "--ro-bind / /",
    ),
    row(
        "unshare",
        "PD, WT, SRP",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[
            "--propagation",
            "--setgroups",
            "--map-user",
            "--map-group",
            "-S",
            "--setuid",
            "-G",
            "--setgid",
            "-R",
            "--root",
            "-w",
            "--wd",
        ],
        &[
            "-m",
            "--mount",
            "-u",
            "--uts",
            "-i",
            "--ipc",
            "-n",
            "--net",
            "-p",
            "--pid",
            "-U",
            "--user",
            "-C",
            "--cgroup",
            "-T",
            "--time",
            "-f",
            "--fork",
            "-r",
            "--map-root-user",
            "-c",
            "--map-current-user",
            "--mount-proc",
            "--kill-child",
            "--keep-caps",
        ],
        VERSION_HELP,
        "-m",
    ),
    row(
        "firejail",
        "R11-10 (transparent sandbox wrapper)",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[],
        &[
            "--profile",
            "--private",
            "--private-bin",
            "--private-etc",
            "--private-lib",
            "--private-opt",
            "--chroot",
            "--whitelist",
            "--blacklist",
            "--read-only",
            "--read-write",
            "--env",
            "--rmenv",
            "--name",
            "--net",
            "--dns",
            "--seccomp",
            "--caps.drop",
            "--caps.keep",
            "--rlimit-nofile",
            "--output",
            "--output-stderr",
            "--noprofile",
            "--noroot",
            "--nogroups",
            "--nonewprivs",
            "--private-dev",
            "--private-tmp",
            "--private-cwd",
            "--quiet",
            "--debug",
            "--ignore",
        ],
        &["--list", "--tree", "--top", "--help", "-?", "--version"],
        "--noprofile",
    ),
    row(
        "nsjail",
        "R11-10 (transparent sandbox wrapper)",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[
            "-c",
            "--config",
            "-M",
            "--mode",
            "-H",
            "--hostname",
            "-D",
            "--cwd",
            "-p",
            "--port",
            "-u",
            "--user",
            "-g",
            "--group",
            "-G",
            "--group_id",
            "-t",
            "--time_limit",
            "-E",
            "--env",
            "-R",
            "--bindmount_ro",
            "-B",
            "--bindmount",
            "-T",
            "--tmpfsmount",
            "-m",
            "--mount",
            "-l",
            "--log",
            "-C",
            "--chroot",
            "--seccomp_policy",
            "--seccomp_string",
        ],
        &[
            "-v",
            "--verbose",
            "-q",
            "--quiet",
            "-e",
            "--keep_env",
            "-N",
            "--disable_clone_newnet",
            "--disable_no_new_privs",
            "--disable_proc",
            "--disable_rl",
            "--really_quiet",
            "--iface_no_lo",
        ],
        &["-h", "--help"],
        "--",
    ),
    row(
        "proot",
        "R11-10 (transparent sandbox wrapper)",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[
            "-r",
            "--rootfs",
            "-b",
            "--bind",
            "-q",
            "--qemu",
            "-w",
            "--cwd",
            "--pwd",
            "-v",
            "--verbose",
            "-i",
            "--change-id",
            "-k",
            "--kernel-release",
            "-S",
            "-R",
        ],
        &["-0", "--root-id", "-L", "--link2symlink", "--kill-on-exit"],
        &["-h", "--help", "-V", "--version"],
        "-w /tmp",
    ),
    // Builtins.
    row(
        "exec",
        "PD, WT, TC, SRP, AL (exec_payload_index)",
        Transparent,
        Rule::Exec,
        &["-a"],
        &["-c", "-l"],
        &[],
        "",
    ),
    row(
        "command",
        "PD, TC, SRP",
        Transparent,
        Rule::Command,
        &[],
        &["-p"],
        &["-v", "-V"],
        "",
    ),
    row(
        "builtin",
        "PD, TC, SRP",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[],
        &[],
        &[],
        "",
    ),
    // zsh's precommand modifiers (reviewer's hop probes, review #17520): each
    // runs the next word, with no options of its own.
    row(
        "noglob",
        "zsh precommand modifier",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "nocorrect",
        "zsh precommand modifier",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "-",
        "zsh precommand modifier (argv[0] gets a `-`)",
        Transparent,
        Rule::Argv { positionals: 0 },
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "repeat",
        "zsh `repeat COUNT`",
        Transparent,
        Rule::Repeat,
        &[],
        &[],
        &[],
        "3",
    ),
    row(
        "eval",
        "D2 (eval of command text)",
        ArgumentCommand,
        Rule::Eval,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "source",
        "D2 (source of a script)",
        Transparent,
        Rule::Source,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        ".",
        "D2 (source of a script)",
        Transparent,
        Rule::Source,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "trap",
        "D4 pinned",
        ArgumentCommand,
        Rule::Trap,
        &[],
        &[],
        &["-p", "-l", "-P"],
        "",
    ),
    row(
        "type",
        "D4 pinned (informational)",
        Informational,
        Rule::Informational,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "which",
        "D4 pinned (informational)",
        Informational,
        Rule::Informational,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "hash",
        "D4 pinned (informational)",
        Informational,
        Rule::Informational,
        &[],
        &[],
        &[],
        "",
    ),
    // Argument commands.
    row(
        "xargs",
        "PD, WT, TC, AL (xargs_payload_index)",
        ArgumentCommand,
        Rule::Xargs,
        XARGS_VALUES,
        XARGS_FLAGS,
        VERSION_HELP,
        "",
    ),
    row(
        "watch",
        "PD, TC; D4 pinned",
        ArgumentCommand,
        Rule::Watch,
        &["-n", "--interval", "-q", "--equexit"],
        &[
            "-d",
            "--differences",
            "-t",
            "--no-title",
            "-b",
            "--beep",
            "-e",
            "--errexit",
            "-g",
            "--chgexit",
            "-c",
            "--color",
            "-x",
            "--exec",
            "-p",
            "--precise",
            "-w",
            "--no-wrap",
            "-C",
            "--no-color",
            "-r",
            "--no-rerun",
        ],
        VERSION_HELP,
        "",
    ),
    row(
        "find",
        "D4 pinned",
        ArgumentCommand,
        Rule::Find,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "flock",
        "PD, TC",
        ArgumentCommand,
        Rule::Flock,
        &[
            "-w",
            "--timeout",
            "-E",
            "--conflict-exit-code",
            "-c",
            "--command",
        ],
        &[
            "-s",
            "--shared",
            "-x",
            "-e",
            "--exclusive",
            "-n",
            "--nb",
            "--nonblock",
            "-u",
            "--unlock",
            "-o",
            "--close",
            "-F",
            "--no-fork",
            "--verbose",
        ],
        VERSION_HELP,
        "/tmp/mw.lock",
    ),
    row(
        "script",
        "WT",
        ArgumentCommand,
        Rule::Script,
        &[
            "-c",
            "--command",
            "-E",
            "--echo",
            "-I",
            "--log-in",
            "-O",
            "--log-out",
            "-B",
            "--log-io",
            "-T",
            "--log-timing",
            "-m",
            "--logging-format",
            "-t",
            "--timing",
        ],
        &[
            "-a", "--append", "-e", "--return", "-f", "--flush", "--force", "-q", "--quiet",
        ],
        VERSION_HELP,
        "-c",
    ),
    // Tracing and terminals.
    row(
        "strace",
        "PD, WT, TC",
        Transparent,
        Rule::Argv { positionals: 0 },
        STRACE_VALUES,
        STRACE_FLAGS,
        &["-V", "--version", "-h", "--help"],
        "",
    ),
    row(
        "ltrace",
        "PD, WT",
        Transparent,
        Rule::Argv { positionals: 0 },
        LTRACE_VALUES,
        LTRACE_FLAGS,
        &["-V", "--version", "-h", "--help"],
        "",
    ),
    row(
        "gdb",
        "WT",
        Transparent,
        Rule::Gdb,
        &[],
        &[],
        &["--version", "--help"],
        "--args",
    ),
    row(
        "screen",
        "WT",
        Transparent,
        Rule::Argv { positionals: 0 },
        &["-S", "-c", "-t", "-p", "-h", "-e", "-T", "-s", "-Logfile"],
        &[
            "-d", "-m", "-D", "-R", "-r", "-L", "-A", "-a", "-U", "-x", "-i", "-l", "-O", "-q",
        ],
        &["-ls", "-list", "-v", "-Q"],
        "",
    ),
    row(
        "tmux",
        "WT",
        Transparent,
        Rule::Uncertain,
        &[],
        &[],
        &["-V"],
        "",
    ),
    row(
        "busybox",
        "AL (busybox_payload_index)",
        Transparent,
        Rule::Busybox,
        &[],
        &[],
        &["--help", "--list", "--list-full"],
        "",
    ),
    row(
        "toybox",
        "G1 (https://landley.net/toybox/help.html)",
        Transparent,
        Rule::Toybox,
        &[],
        &[],
        &["--help", "--version", "--long"],
        "",
    ),
    // Remote and container execution.
    row(
        "ssh",
        "WT",
        Remote,
        Rule::Ssh,
        SSH_VALUES,
        SSH_FLAGS,
        &["-V", "-G"],
        "mwhost",
    ),
    row(
        "docker",
        "D5 (Remote)",
        Remote,
        Rule::Container,
        CONTAINER_VALUES,
        CONTAINER_FLAGS,
        &["--version", "--help"],
        "exec mwbox",
    ),
    row(
        "podman",
        "D5 (Remote)",
        Remote,
        Rule::Container,
        CONTAINER_VALUES,
        CONTAINER_FLAGS,
        &["--version", "--help"],
        "exec mwbox",
    ),
    row(
        "kubectl",
        "D5 (Remote)",
        Remote,
        Rule::Kubectl,
        &[
            "-n",
            "--namespace",
            "-c",
            "--container",
            "--context",
            "--kubeconfig",
            "--cluster",
            "--user",
            "-s",
            "--server",
        ],
        &["-i", "--stdin", "-t", "--tty", "-q", "--quiet"],
        &["--help", "version"],
        "exec mwpod --",
    ),
    row(
        "lxc",
        "D5 (Remote)",
        Remote,
        Rule::Lxc,
        &["--env", "--mode", "--user", "--group", "--cwd"],
        &["-T", "-t", "--force-interactive", "--force-noninteractive"],
        &["--help", "--version"],
        "exec mwbox --",
    ),
    // POSIX shells (D4 `-c` carriers).
    row(
        "sh",
        "D4 (-c carriers)",
        Shell,
        Rule::Shell,
        SHELL_VALUES,
        SHELL_FLAGS,
        VERSION_HELP,
        "-c",
    ),
    row(
        "bash",
        "D4 (-c carriers)",
        Shell,
        Rule::Shell,
        SHELL_VALUES,
        SHELL_FLAGS,
        VERSION_HELP,
        "-c",
    ),
    row(
        "zsh",
        "D4 (-c carriers)",
        Shell,
        Rule::Shell,
        SHELL_VALUES,
        SHELL_FLAGS,
        VERSION_HELP,
        "-c",
    ),
    row(
        "dash",
        "D4 (-c carriers)",
        Shell,
        Rule::Shell,
        SHELL_VALUES,
        SHELL_FLAGS,
        VERSION_HELP,
        "-c",
    ),
    row(
        "ksh",
        "D4 (-c carriers)",
        Shell,
        Rule::Shell,
        SHELL_VALUES,
        SHELL_FLAGS,
        VERSION_HELP,
        "-c",
    ),
    row(
        "mksh",
        "D4 (-c carriers)",
        Shell,
        Rule::Shell,
        SHELL_VALUES,
        SHELL_FLAGS,
        VERSION_HELP,
        "-c",
    ),
    row(
        "ash",
        "D4 (-c carriers)",
        Shell,
        Rule::Shell,
        SHELL_VALUES,
        SHELL_FLAGS,
        VERSION_HELP,
        "-c",
    ),
    // Shells whose grammar is not modelled (D6 UnsupportedShell).
    row(
        "fish",
        "D6",
        Shell,
        Rule::ForeignShell,
        &[],
        &[],
        VERSION_HELP,
        "",
    ),
    row(
        "tcsh",
        "D6",
        Shell,
        Rule::ForeignShell,
        &[],
        &[],
        VERSION_HELP,
        "",
    ),
    row(
        "csh",
        "D6",
        Shell,
        Rule::ForeignShell,
        &[],
        &[],
        VERSION_HELP,
        "",
    ),
    row(
        "nix-shell",
        "D6",
        Shell,
        Rule::ForeignShell,
        &[],
        &[],
        VERSION_HELP,
        "",
    ),
    row(
        "guix",
        "D6",
        Shell,
        Rule::ForeignShell,
        &[],
        &[],
        VERSION_HELP,
        "",
    ),
    // Interpreters (D4: opaque source).
    row(
        "python",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "python2",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "python3",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "node",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "nodejs",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "deno",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "bun",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "tsx",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "ts-node",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "perl",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "ruby",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "php",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "lua",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "luajit",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "tclsh",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "expect",
        "WT; D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "osascript",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "pwsh",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
    row(
        "powershell",
        "D4 (InterpreterSource)",
        Interpreter,
        Rule::Interpreter,
        &[],
        &[],
        &[],
        "",
    ),
];

/// RTK subcommands that run no user command.
const RTK_BUILTINS: &[&str] = &[
    "gain",
    "discover",
    "init",
    "config",
    "telemetry",
    "session",
    "learn",
    "cc-economics",
    "recall",
    "pipe",
    "smart",
    "read",
    "json",
    "deps",
    "env",
    "log",
    "wc",
    "diff",
];

/// RTK subcommands whose remaining words are the command as argv.
const RTK_ARGV_CARRIERS: &[&str] = &["proxy"];

/// RTK subcommands whose remaining words form one joined shell string.
const RTK_JOINED_CARRIERS: &[&str] = &["err", "test", "summary"];

/// RTK global options that take no argument.
fn rtk_global_flag(word: &str) -> bool {
    matches!(word, "-v" | "--verbose" | "--ultra-compact" | "--skip-env")
        || (word.len() > 2
            && word.starts_with('-')
            && !word.starts_with("--")
            && word[1..].bytes().all(|byte| byte == b'v'))
}

/// What RTK runs for the words starting at an `rtk` word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RtkAction {
    /// RTK runs no user command (a builtin, help, version or no subcommand).
    Opaque,
    /// The words cannot be resolved to the program RTK runs.
    Incomplete(usize),
    /// The remaining words are the command argv for `proxy`, starting at
    /// `command`.
    Carrier { command: usize },
    /// The remaining words are one joined shell string, starting at
    /// `command`, for `err`, `test` and `summary`.
    Joined { command: usize },
    /// `run -c STRING`: the carrier word is at `command`, the shell string
    /// at `string`.
    Run { command: usize, string: usize },
    /// RTK runs the program at `program` with the rest of the words.
    Program { program: usize },
}

/// Skip the options a carrier subcommand accepts before its first
/// positional. Unknown options and non-literal words fail closed.
fn rtk_carrier_start(words: &[WordView], mut index: usize) -> Result<usize, RtkAction> {
    while let Some(word) = words.get(index) {
        if !word.literal {
            return Err(RtkAction::Incomplete(index));
        }
        match word.value {
            "--ultra-compact" | "--skip-env" => index += 1,
            "-h" | "--help" => return Err(RtkAction::Opaque),
            "--" => {
                index += 1;
                break;
            }
            value if value.starts_with('-') => return Err(RtkAction::Incomplete(index)),
            _ => break,
        }
    }
    Ok(index)
}

/// `run`: `-c`/`--command` takes one shell string; without it, the
/// positional words are one joined shell string. Options are recognised only
/// before the first positional.
fn rtk_run_action(words: &[WordView], at: usize) -> RtkAction {
    let mut index = at + 1;
    let mut string = None;
    while let Some(word) = words.get(index) {
        if !word.literal {
            return RtkAction::Incomplete(index);
        }
        match word.value {
            "--ultra-compact" | "--skip-env" => index += 1,
            "-h" | "--help" => return RtkAction::Opaque,
            "--" => {
                index += 1;
                break;
            }
            "-c" | "--command" => {
                // A second string: which one rtk runs is not ours to guess.
                if string.is_some() {
                    return RtkAction::Incomplete(index);
                }
                let value = index + 1;
                let Some(value_word) = words.get(value) else {
                    return RtkAction::Incomplete(value);
                };
                if !value_word.literal {
                    return RtkAction::Incomplete(value);
                }
                string = Some(value);
                index = value + 1;
            }
            value
                if value.starts_with("--command=")
                    || (value.starts_with("-c") && value.len() > 2) =>
            {
                return RtkAction::Incomplete(index);
            }
            value if value.starts_with('-') => return RtkAction::Incomplete(index),
            _ => break,
        }
    }
    if let Some(string) = string {
        if index < words.len() {
            return RtkAction::Incomplete(index);
        }
        return RtkAction::Run {
            command: at,
            string,
        };
    }
    if index >= words.len() {
        return RtkAction::Incomplete(index);
    }
    RtkAction::Joined { command: index }
}

pub(crate) fn rtk_action(words: &[WordView], at: usize) -> RtkAction {
    let mut index = at + 1;
    while let Some(word) = words.get(index) {
        if !word.literal {
            return RtkAction::Incomplete(index);
        }
        if word.value == "--" {
            index += 1;
            break;
        }
        if matches!(word.value, "-h" | "--help" | "-V" | "--version") {
            return RtkAction::Opaque;
        }
        if rtk_global_flag(word.value) {
            index += 1;
            continue;
        }
        if word.value.starts_with('-') {
            return RtkAction::Incomplete(index);
        }
        break;
    }
    let Some(word) = words.get(index) else {
        return RtkAction::Opaque;
    };
    if !word.literal {
        return RtkAction::Incomplete(index);
    }
    let subcommand = word.value;
    if RTK_BUILTINS.contains(&subcommand) {
        return RtkAction::Opaque;
    }
    if subcommand == "run" {
        return rtk_run_action(words, index);
    }
    if RTK_ARGV_CARRIERS.contains(&subcommand) {
        return match rtk_carrier_start(words, index + 1) {
            Ok(command) if command < words.len() => RtkAction::Carrier { command },
            Ok(command) => RtkAction::Incomplete(command),
            Err(action) => action,
        };
    }
    if RTK_JOINED_CARRIERS.contains(&subcommand) {
        return match rtk_carrier_start(words, index + 1) {
            Ok(command) if command < words.len() => RtkAction::Joined { command },
            Ok(command) => RtkAction::Incomplete(command),
            Err(action) => action,
        };
    }
    RtkAction::Program { program: index }
}

/// Tokrim (`tkr`) subcommands that run no user command.
const TKR_BUILTINS: &[&str] = &["init", "mcp", "audit", "doctor", "pipe"];

/// Tokrim (`tkr`) global options that take no argument.
fn tkr_global_flag(word: &str) -> bool {
    matches!(
        word,
        "-v" | "--verbose" | "--raw" | "-q" | "--quiet" | "--no-color"
    ) || (word.len() > 2
        && word.starts_with('-')
        && !word.starts_with("--")
        && word[1..].bytes().all(|byte| byte == b'v'))
}

/// What Tokrim (`tkr`) runs for the words starting at a `tkr` word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TkrAction {
    /// Tokrim runs no user command (a builtin, help, version or no subcommand).
    Opaque,
    /// The words cannot be resolved to the program Tokrim runs.
    Incomplete(usize),
    /// Tokrim runs the program at `program` with the rest of the words.
    Program { program: usize },
}

pub(crate) fn tkr_action(words: &[WordView], at: usize) -> TkrAction {
    let mut index = at + 1;
    let mut saw_double_dash = false;
    while let Some(word) = words.get(index) {
        if !word.literal {
            return TkrAction::Incomplete(index);
        }
        if word.value == "--" {
            saw_double_dash = true;
            index += 1;
            break;
        }
        if matches!(word.value, "-h" | "--help" | "-V" | "--version") {
            return TkrAction::Opaque;
        }
        if tkr_global_flag(word.value) {
            index += 1;
            continue;
        }
        if word.value.starts_with('-') {
            return TkrAction::Incomplete(index);
        }
        break;
    }
    let Some(word) = words.get(index) else {
        return if saw_double_dash {
            TkrAction::Incomplete(index)
        } else {
            TkrAction::Opaque
        };
    };
    if !word.literal {
        return TkrAction::Incomplete(index);
    }
    if saw_double_dash && word.value.starts_with('-') {
        return TkrAction::Incomplete(index);
    }
    if !saw_double_dash && TKR_BUILTINS.contains(&word.value) {
        return TkrAction::Opaque;
    }
    TkrAction::Program { program: index }
}

/// A program word without zsh's `=`: zsh runs `=name` as the program `name`
/// resolves to (option EQUALS, on by default); in bash it is a command not
/// found. Reading it as `name` either way keeps every name rule on it (Reviewer,
/// review #28325: `=sudo id`, `=bash -c "$X"`). `=` alone and `==…` stay.
/// Public so the proxy's configured-run proof reads an argument word by the
/// same rule (`npm run =node`; Reviewer F4 3c, review #28341).
pub fn without_zsh_equals(name: &str) -> &str {
    match name.strip_prefix('=') {
        Some(rest) if !rest.is_empty() && !rest.starts_with('=') => rest,
        _ => name,
    }
}

/// Whether `token` is a POSIX shell variable assignment (`NAME=val` or
/// `NAME+=val`). Returns `false` for Zsh `=cmd` program lookups (`=kill`,
/// `=bash`, `=timeout`, `=cat`) and option flags (`--opt=val`, `-o=val`).
pub fn is_shell_env_assignment(token: &str) -> bool {
    let Some((raw_name, _)) = token.split_once('=') else {
        return false;
    };
    let name = raw_name.strip_suffix('+').unwrap_or(raw_name);
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b == b'_' || b.is_ascii_alphabetic())
        && bytes.all(|b| b == b'_' || b.is_ascii_alphanumeric())
}

/// Canonical command-name slice (zero allocation): strips Zsh leading `=`,
/// POSIX/Windows directory prefixes (`/` and `\`), Windows drive-relative
/// prefix (`C:cmd`), NTFS `:stream` ADS (preserving bare `:`), trailing NTFS
/// dots and ASCII spaces (preserving `.` / `..`), and Windows executable
/// extensions (`.exe`, `.cmd`, `.bat`, `.com`, ASCII case-insensitive).
pub fn canonical_program_name_slice(token: &str) -> &str {
    let without_eq = without_zsh_equals(token);
    let base = without_eq.rsplit(['/', '\\']).next().unwrap_or(without_eq);
    // Strip Windows drive-relative prefix (`C:taskkill.exe`) when non-empty tail follows.
    let base =
        if base.len() > 2 && base.as_bytes()[0].is_ascii_alphabetic() && base.as_bytes()[1] == b':'
        {
            &base[2..]
        } else {
            base
        };
    // Strip NTFS alternate data stream (`taskkill.exe:zone`), preserving bare `:`
    // and trailing-colon non-ADS tokens (`theme:`, `{name}:`).
    let base = match base.split_once(':') {
        Some((head, tail))
            if !head.is_empty() && !tail.is_empty() && !tail.chars().any(char::is_whitespace) =>
        {
            head
        }
        _ => base,
    };
    // Strip trailing NTFS dots and ASCII spaces (`taskkill.exe.`), preserving `.` / `..`.
    let base = if !base.is_empty() && base.bytes().all(|b| b == b'.') {
        base
    } else {
        base.trim_end_matches(['.', ' '])
    };
    // Strip Windows executable suffix (`.exe`, `.cmd`, `.bat`, `.com`) when stem is non-empty.
    if base.len() > 4 && base.is_char_boundary(base.len() - 4) {
        let suffix = &base[base.len() - 4..];
        if suffix.eq_ignore_ascii_case(".exe")
            || suffix.eq_ignore_ascii_case(".cmd")
            || suffix.eq_ignore_ascii_case(".bat")
            || suffix.eq_ignore_ascii_case(".com")
        {
            return &base[..base.len() - 4];
        }
    }
    base
}

/// ASCII-lowercased canonical command name via [`canonical_program_name_slice`].
pub fn canonical_program_name(token: &str) -> String {
    canonical_program_name_slice(token).to_ascii_lowercase()
}

/// Number of argument words consumed by a value-taking `find` predicate/option
/// (`H486-01`), shared across `Rule::Find`, `derived::find_exec_read_paths`,
/// and `heuristic/credential_read::find_exec_reads_credential`.
pub fn find_predicate_arity(token: &str) -> usize {
    match token {
        "-fprintf" => 2,
        "-name" | "-iname" | "-path" | "-wholename" | "-ipath" | "-iwholename" | "-regex"
        | "-iregex" | "-regextype" | "-printf" | "-fprint" | "-fprint0" | "-fls" | "-type"
        | "-xtype" | "-user" | "-group" | "-uid" | "-gid" | "-perm" | "-size" | "-atime"
        | "-ctime" | "-mtime" | "-amin" | "-cmin" | "-mmin" | "-newer" | "-anewer" | "-cnewer"
        | "-maxdepth" | "-mindepth" | "-inum" | "-samefile" | "-links" | "-fstype" | "-lname"
        | "-ilname" | "-context" | "-used" | "-files0-from" | "-f" | "-D" => 1,
        t if t.starts_with("-newer") && t.len() == 8 => 1,
        _ => 0,
    }
}

/// The registry row for a program name (zsh `=name` normalized, basename across
/// `/` and `\`, NTFS trailing dots/spaces/`:ads`, and Windows `.exe`/`.cmd`/`.bat`/`.com`
/// stripped, ASCII case-insensitive).
pub fn lookup(name: &str) -> Option<&'static WrapperSpec> {
    let base = canonical_program_name_slice(name);
    REGISTRY
        .iter()
        .find(|spec| spec.name.eq_ignore_ascii_case(base))
        .or_else(|| {
            // `python3.12`, `pypy3` and similar versioned interpreter names
            // only — never match unrelated utilities like `python-config` or `pythonize`.
            let lower = base.to_ascii_lowercase();
            let suffix = lower
                .strip_prefix("python")
                .or_else(|| lower.strip_prefix("pypy"));
            let is_versioned_interpreter = suffix.is_some_and(|rest| {
                rest.is_empty()
                    || (rest.as_bytes()[0].is_ascii_digit()
                        && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
            });
            is_versioned_interpreter
                .then(|| REGISTRY.iter().find(|spec| spec.name == "python3"))
                .flatten()
        })
}

/// Most hops of one chain the walker reports with their argv, and most
/// earlier hops a reported execution lists in `via`. Resolution itself is
/// linear and never capped, and every hop and the program at the end of the
/// chain are reported; past this many hops a hop is reported without argv,
/// and the chain carries a `Budget` gap (Wave F, F2 re-check).
pub const MAX_WRAPPER_HOPS: usize = 32;

/// Resolves the wrapper chain of one simple command's words (program
/// first).
pub fn resolve(words: &[WordView]) -> Resolution {
    let mut hops = Vec::new();
    let mut index = 0;
    let mut rtk_depth = 0usize;
    // Every step consumes at least one word, so the chain is bounded.
    loop {
        let Some(word) = words.get(index) else {
            return finish(hops, Payload::NoExecution);
        };
        if !word.literal {
            return finish(hops, Payload::Program(index));
        }
        let Some(spec) = lookup(word.value) else {
            return finish(hops, Payload::Program(index));
        };
        if spec.rule == Rule::Rtk {
            if rtk_depth >= MAX_RTK_PREFIX_DEPTH {
                return finish(
                    hops,
                    Payload::Incomplete {
                        at: index,
                        kind: GapKind::IncompleteWrapper,
                    },
                );
            }
            match rtk_action(words, index) {
                RtkAction::Opaque => return finish(hops, Payload::Program(index)),
                RtkAction::Incomplete(at) => {
                    return finish(
                        hops,
                        Payload::Incomplete {
                            at,
                            kind: GapKind::IncompleteWrapper,
                        },
                    );
                }
                RtkAction::Carrier { .. }
                | RtkAction::Joined { .. }
                | RtkAction::Run { .. }
                | RtkAction::Program { .. } => rtk_depth += 1,
            }
        }
        if spec.rule == Rule::Tkr {
            if rtk_depth >= MAX_RTK_PREFIX_DEPTH {
                return finish(
                    hops,
                    Payload::Incomplete {
                        at: index,
                        kind: GapKind::IncompleteWrapper,
                    },
                );
            }
            match tkr_action(words, index) {
                TkrAction::Opaque => return finish(hops, Payload::Program(index)),
                TkrAction::Incomplete(at) => {
                    return finish(
                        hops,
                        Payload::Incomplete {
                            at,
                            kind: GapKind::IncompleteWrapper,
                        },
                    );
                }
                TkrAction::Program { .. } => rtk_depth += 1,
            }
        }
        hops.push(Hop {
            index,
            wrapper: spec.name,
            kind: spec.kind,
        });
        match step(spec, words, index) {
            Step::Next(next) if next > index => index = next,
            Step::Next(_) => {
                return finish(
                    hops,
                    Payload::Incomplete {
                        at: index,
                        kind: GapKind::IncompleteWrapper,
                    },
                );
            }
            Step::Done(payload, more) => {
                return Resolution {
                    hops,
                    payload,
                    more,
                };
            }
        }
    }
}

fn finish(hops: Vec<Hop>, payload: Payload) -> Resolution {
    Resolution {
        hops,
        payload,
        more: Vec::new(),
    }
}

enum Step {
    /// The command continues at this word (which may be another wrapper).
    Next(usize),
    Done(Payload, Vec<Payload>),
}

fn done(payload: Payload) -> Step {
    Step::Done(payload, Vec::new())
}

fn incomplete(at: usize) -> Step {
    done(Payload::Incomplete {
        at,
        kind: GapKind::IncompleteWrapper,
    })
}

/// Options seen while scanning, normalized to their short or long name.
struct Scan {
    next: usize,
    seen: Vec<String>,
}

/// Scans options and `positionals` operands starting at `start`. Returns the
/// first command word, or a terminal payload.
fn scan(
    spec: &WrapperSpec,
    words: &[WordView],
    start: usize,
    positionals: usize,
    assignments: bool,
    numeric_flags: bool,
) -> Result<Scan, Step> {
    let mut seen = Vec::new();
    let mut index = start;
    let mut remaining = positionals;
    let mut options = true;
    while let Some(word) = words.get(index) {
        if !word.literal {
            return Err(incomplete(index));
        }
        let value = word.value;
        if options && value == "--" {
            options = false;
            index += 1;
            continue;
        }
        let looks_like_option = options
            && value.len() > 1
            && (value.starts_with('-') || (spec.kind == HopKind::Shell && value.starts_with('+')));
        if looks_like_option {
            if spec.informational.contains(&value) {
                return Err(done(Payload::NoExecution));
            }
            if numeric_flags && value[1..].bytes().all(|byte| byte.is_ascii_digit()) {
                seen.push(value.to_string());
                index += 1;
                continue;
            }
            if spec.value_options.contains(&value) {
                if index + 1 >= words.len() || !words[index + 1].literal {
                    return Err(incomplete(index + 1));
                }
                seen.push(value.to_string());
                index += 2;
                continue;
            }
            if spec.flag_options.contains(&value) {
                seen.push(value.to_string());
                index += 1;
                continue;
            }
            if let Some((name, _)) = value.split_once('=')
                && name.starts_with("--")
            {
                if spec.informational.contains(&name) {
                    return Err(done(Payload::NoExecution));
                }
                if spec.value_options.contains(&name) || spec.flag_options.contains(&name) {
                    seen.push(name.to_string());
                    index += 1;
                    continue;
                }
                return Err(incomplete(index));
            }
            if !value.starts_with("--") {
                // `prlimit` short resource options (`-n`, `-c`, `-v`, …) use
                // `getopt_long` `optional_argument`: `-n1024` / `-n=1024:4096`
                // attach their value inside the same word and NEVER consume
                // `words[index + 1]` (`H823-07` / `B848-03`).
                if spec.name == "prlimit"
                    && value.starts_with('-')
                    && value.len() > 2
                    && let Some(first_flag) = value[1..].chars().next()
                {
                    let short = format!("-{first_flag}");
                    if spec.flag_options.contains(&short.as_str()) {
                        seen.push(short);
                        index += 1;
                        continue;
                    }
                }
                // Combined short options: `-it`, `-c3`, `-lc`.
                let prefix = &value[..1];
                let mut consumed_next = false;
                let mut ok = true;
                for (offset, flag) in value[1..].char_indices() {
                    let option = format!("{prefix}{flag}");
                    if spec.informational.contains(&option.as_str()) {
                        return Err(done(Payload::NoExecution));
                    }
                    if spec.value_options.contains(&option.as_str()) {
                        seen.push(option);
                        let rest = &value[1 + offset + flag.len_utf8()..];
                        if rest.is_empty() {
                            if index + 1 >= words.len() || !words[index + 1].literal {
                                return Err(incomplete(index + 1));
                            }
                            consumed_next = true;
                        }
                        break;
                    }
                    if spec.flag_options.contains(&option.as_str()) {
                        seen.push(option);
                        continue;
                    }
                    ok = false;
                    break;
                }
                if !ok {
                    return Err(incomplete(index));
                }
                index += if consumed_next { 2 } else { 1 };
                continue;
            }
            return Err(incomplete(index));
        }
        if assignments && is_assignment(value) {
            index += 1;
            continue;
        }
        if remaining > 0 {
            remaining -= 1;
            index += 1;
            continue;
        }
        break;
    }
    if remaining > 0 {
        return Err(incomplete(index));
    }
    Ok(Scan { next: index, seen })
}

fn is_assignment(value: &str) -> bool {
    value.split_once('=').is_some_and(|(name, _)| {
        let mut chars = name.chars();
        matches!(chars.next(), Some('_' | 'a'..='z' | 'A'..='Z'))
            && chars.all(|ch| matches!(ch, '_' | 'a'..='z' | 'A'..='Z' | '0'..='9'))
    })
}

fn saw(scan: &Scan, names: &[&str]) -> bool {
    scan.seen.iter().any(|seen| names.contains(&seen.as_str()))
}

/// The argv after options: the next command, or no execution.
fn argv(scan: &Scan, words: &[WordView]) -> Step {
    if scan.next < words.len() {
        Step::Next(scan.next)
    } else {
        done(Payload::NoExecution)
    }
}

fn step(spec: &WrapperSpec, words: &[WordView], at: usize) -> Step {
    let start = at + 1;
    let argument = |name: &str| ExecContext::ArgumentCommand(name.to_string());
    match spec.rule {
        Rule::Rtk => match rtk_action(words, at) {
            RtkAction::Opaque => incomplete(at),
            RtkAction::Incomplete(index) => incomplete(index),
            RtkAction::Carrier { command } => Step::Next(command),
            RtkAction::Joined { command } => done(Payload::CommandString {
                index: command,
                joined: true,
                context: ExecContext::ShellCString,
            }),
            RtkAction::Program { program } => Step::Next(program),
            RtkAction::Run { string, .. } => match words.get(string) {
                Some(_) => done(Payload::CommandString {
                    index: string,
                    joined: false,
                    context: ExecContext::ShellCString,
                }),
                None => done(Payload::Incomplete {
                    at: string,
                    kind: GapKind::UnresolvedCommandString,
                }),
            },
        },
        Rule::Tkr => match tkr_action(words, at) {
            TkrAction::Opaque => incomplete(at),
            TkrAction::Incomplete(index) => incomplete(index),
            TkrAction::Program { program } => Step::Next(program),
        },
        Rule::Argv { positionals } => match scan(spec, words, start, positionals, false, false) {
            Ok(scan) => argv(&scan, words),
            Err(step) => step,
        },
        Rule::Nice => match scan(spec, words, start, 0, false, true) {
            Ok(scan) => argv(&scan, words),
            Err(step) => step,
        },
        Rule::Xargs => match scan(spec, words, start, 0, false, false) {
            Ok(scan) => argv(&scan, words),
            Err(step) => step,
        },
        Rule::Env => {
            // Advance properly across `ENV_VALUES` operands (`-u FOO`, `-C dir`,
            // `--unset FOO`, etc.) and short option clusters (`-iS`, `-0S`,
            // `-iu FOO -S`) so `-S`/`--split-string` is never bypassed (Bug 10).
            let mut index = start;
            while let Some(word) = words.get(index) {
                let value = word.value;
                if value == "--" {
                    break;
                }
                if !word.literal {
                    if value.starts_with("-S") || value.starts_with("--split-string") {
                        return incomplete(index);
                    }
                    break;
                }
                if value == "-" {
                    // GNU `env -` is shorthand for `-i` and options may follow.
                    index += 1;
                    continue;
                }
                if let Some(rest) = value.strip_prefix("--split-string=") {
                    let _ = rest;
                    return done(Payload::SplitArgv {
                        index,
                        offset: "--split-string=".len(),
                    });
                }
                if value == "--split-string" {
                    return match words.get(index + 1) {
                        Some(payload) if payload.literal => done(Payload::SplitArgv {
                            index: index + 1,
                            offset: 0,
                        }),
                        _ => incomplete(index),
                    };
                }
                if !value.starts_with('-') {
                    break;
                }
                if spec.value_options.contains(&value) {
                    if index + 1 >= words.len() {
                        return incomplete(index + 1);
                    }
                    index += 2;
                    continue;
                }
                if spec.flag_options.contains(&value) {
                    index += 1;
                    continue;
                }
                if let Some((name, _)) = value.split_once('=')
                    && name.starts_with("--")
                {
                    if spec.value_options.contains(&name) || spec.flag_options.contains(&name) {
                        index += 1;
                        continue;
                    }
                    break;
                }
                if !value.starts_with("--") && value.len() > 1 {
                    let mut advance = 1usize;
                    let mut recognized = true;
                    for (offset, flag) in value[1..].char_indices() {
                        let after = 1 + offset + flag.len_utf8();
                        if flag == 'S' {
                            if after < value.len() {
                                return done(Payload::SplitArgv {
                                    index,
                                    offset: after,
                                });
                            }
                            return match words.get(index + 1) {
                                Some(payload) if payload.literal => done(Payload::SplitArgv {
                                    index: index + 1,
                                    offset: 0,
                                }),
                                _ => incomplete(index),
                            };
                        }
                        let short = format!("-{flag}");
                        if spec.value_options.contains(&short.as_str()) {
                            if after == value.len() {
                                if index + 1 >= words.len() {
                                    return incomplete(index + 1);
                                }
                                advance = 2;
                            }
                            break;
                        }
                        if spec.flag_options.contains(&short.as_str()) {
                            continue;
                        }
                        recognized = false;
                        break;
                    }
                    if recognized {
                        index += advance;
                        continue;
                    }
                }
                break;
            }
            match scan(spec, words, start, 0, true, false) {
                Ok(scan) => argv(&scan, words),
                Err(step) => step,
            }
        }
        // `sudo VAR=value PROGRAM` sets the variable and runs PROGRAM
        // (Wave F blind review, MAJOR 1).
        Rule::Sudo => match scan(spec, words, start, 0, true, false) {
            Ok(scan) => {
                if saw(&scan, &["-s", "-i", "--shell", "--login"]) {
                    if scan.next < words.len() {
                        done(Payload::CommandString {
                            index: scan.next,
                            joined: true,
                            context: ExecContext::ShellCString,
                        })
                    } else {
                        done(Payload::StdinScript)
                    }
                } else {
                    argv(&scan, words)
                }
            }
            Err(step) => step,
        },
        Rule::Exec => match scan(spec, words, start, 0, false, false) {
            Ok(scan) => argv(&scan, words),
            Err(step) => step,
        },
        Rule::Command => match scan(spec, words, start, 0, false, false) {
            Ok(scan) => argv(&scan, words),
            Err(step) => step,
        },
        Rule::Watch => match scan(spec, words, start, 0, false, false) {
            Ok(scan) if scan.next >= words.len() => done(Payload::NoExecution),
            Ok(scan) if saw(&scan, &["-x", "--exec"]) => Step::Next(scan.next),
            Ok(scan) => done(Payload::CommandString {
                index: scan.next,
                joined: true,
                context: argument("watch"),
            }),
            Err(step) => step,
        },
        Rule::Find => {
            let mut payloads = Vec::new();
            let mut index = start;
            while index < words.len() {
                let word = words[index];
                if word.literal && matches!(word.value, "-exec" | "-execdir" | "-ok" | "-okdir") {
                    let command = index + 1;
                    let Some(offset) = words[command.min(words.len())..]
                        .iter()
                        .position(|word| word.literal && matches!(word.value, ";" | "+"))
                    else {
                        payloads.push(Payload::Incomplete {
                            at: index,
                            kind: GapKind::IncompleteWrapper,
                        });
                        break;
                    };
                    let terminator = command + offset;
                    if terminator == command {
                        payloads.push(Payload::Incomplete {
                            at: index,
                            kind: GapKind::IncompleteWrapper,
                        });
                    } else {
                        payloads.push(Payload::ExecUntil {
                            start: command,
                            terminator,
                        });
                    }
                    index = terminator + 1;
                    continue;
                }
                if word.literal {
                    let arity = find_predicate_arity(word.value);
                    if arity > 0 {
                        index = (index + 1 + arity).min(words.len());
                        continue;
                    }
                }
                index += 1;
            }
            let mut payloads = payloads.into_iter();
            match payloads.next() {
                Some(first) => Step::Done(first, payloads.collect()),
                None => done(Payload::NoExecution),
            }
        }
        Rule::Trap => {
            let mut index = start;
            if let Some(word) = words.get(index) {
                if word.literal && spec.informational.contains(&word.value) {
                    return done(Payload::NoExecution);
                }
                if word.literal && word.value == "--" {
                    index += 1;
                }
            }
            match words.get(index) {
                None => done(Payload::NoExecution),
                Some(word) if word.literal && (word.value.is_empty() || word.value == "-") => {
                    done(Payload::NoExecution)
                }
                Some(_) => done(Payload::CommandString {
                    index,
                    joined: false,
                    context: argument("trap"),
                }),
            }
        }
        Rule::Eval => {
            if start < words.len() {
                done(Payload::CommandString {
                    index: start,
                    joined: true,
                    context: argument("eval"),
                })
            } else {
                done(Payload::NoExecution)
            }
        }
        Rule::Source => {
            if start < words.len() {
                done(Payload::ScriptFile(start))
            } else {
                incomplete(start)
            }
        }
        Rule::Shell => match scan(spec, words, start, 0, false, false) {
            Ok(scan) => {
                let command_string = saw(&scan, &["-c"]);
                let stdin = saw(&scan, &["-s"]);
                match words.get(scan.next) {
                    Some(_) if command_string => done(Payload::CommandString {
                        index: scan.next,
                        joined: false,
                        context: ExecContext::ShellCString,
                    }),
                    None if command_string => done(Payload::Incomplete {
                        at: scan.next,
                        kind: GapKind::UnresolvedCommandString,
                    }),
                    Some(word) if !(stdin || word.literal && word.value == "-") => {
                        done(Payload::ScriptFile(scan.next))
                    }
                    _ => done(Payload::StdinScript),
                }
            }
            Err(step) => step,
        },
        Rule::ForeignShell => {
            if let Some(word) = words.get(start)
                && word.literal
                && spec.informational.contains(&word.value)
            {
                return done(Payload::NoExecution);
            }
            incomplete(at)
        }
        Rule::SuLike => {
            // Only `-c STRING` is resolved; any other form is incomplete.
            let mut index = start;
            while let Some(word) = words.get(index) {
                if !word.literal {
                    return incomplete(index);
                }
                let value = word.value;
                if spec.informational.contains(&value) {
                    return done(Payload::NoExecution);
                }
                if matches!(value, "-c" | "--command") {
                    return if index + 1 < words.len() {
                        done(Payload::CommandString {
                            index: index + 1,
                            joined: false,
                            context: ExecContext::ShellCString,
                        })
                    } else {
                        incomplete(index + 1)
                    };
                }
                if spec.value_options.contains(&value) {
                    index += 2;
                    continue;
                }
                if value.starts_with('-') && value != "-" && !spec.flag_options.contains(&value) {
                    // Unknown options, including `--command=STRING`.
                    return incomplete(index);
                }
                index += 1;
            }
            incomplete(at)
        }
        Rule::Runuser => {
            let uses_user = words[start.min(words.len())..]
                .iter()
                .take_while(|word| word.literal && word.value != "--")
                .any(|word| matches!(word.value, "-u" | "--user"));
            if uses_user {
                match scan(spec, words, start, 0, false, false) {
                    Ok(scan) => argv(&scan, words),
                    Err(step) => step,
                }
            } else {
                step(
                    &WrapperSpec {
                        rule: Rule::SuLike,
                        ..*spec
                    },
                    words,
                    at,
                )
            }
        }
        Rule::Flock => match scan(spec, words, start, 1, false, false) {
            Ok(scan) => {
                if let Some(position) = command_option_index(words, start, scan.next) {
                    return done(Payload::CommandString {
                        index: position,
                        joined: false,
                        context: argument("flock"),
                    });
                }
                argv(&scan, words)
            }
            Err(step) => step,
        },
        Rule::Script => match scan(spec, words, start, 0, false, false) {
            Ok(scan) => {
                if let Some(position) = command_option_index(words, start, scan.next) {
                    return done(Payload::CommandString {
                        index: position,
                        joined: false,
                        context: argument("script"),
                    });
                }
                done(Payload::StdinScript)
            }
            Err(step) => step,
        },
        Rule::Ssh => match scan(spec, words, start, 1, false, false) {
            Ok(scan) if scan.next < words.len() => done(Payload::Remote {
                wrapper: spec.name,
                index: scan.next,
            }),
            Ok(_) => done(Payload::NoExecution),
            Err(step) => step,
        },
        Rule::Container => {
            let Some(subcommand) = words.get(start) else {
                return done(Payload::NoExecution);
            };
            if !subcommand.literal {
                return incomplete(start);
            }
            if spec.informational.contains(&subcommand.value) {
                return done(Payload::NoExecution);
            }
            match subcommand.value {
                "exec" | "run" => {
                    let entrypoint = words[start..]
                        .iter()
                        .any(|word| word.literal && word.value.starts_with("--entrypoint"));
                    if entrypoint {
                        return incomplete(start);
                    }
                    match scan(spec, words, start + 1, 1, false, false) {
                        Ok(scan) if scan.next < words.len() => done(Payload::Remote {
                            wrapper: spec.name,
                            index: scan.next,
                        }),
                        Ok(_) => done(Payload::NoExecution),
                        Err(step) => step,
                    }
                }
                value if value.starts_with('-') => incomplete(start),
                _ => done(Payload::NoExecution),
            }
        }
        Rule::Kubectl => {
            let mut index = start;
            // Global options before the subcommand.
            while let Some(word) = words.get(index) {
                if !word.literal {
                    return incomplete(index);
                }
                if word.value.starts_with('-') && word.value != "--" {
                    if spec.informational.contains(&word.value) {
                        return done(Payload::NoExecution);
                    }
                    if spec.value_options.contains(&word.value) {
                        if index + 1 >= words.len() {
                            return incomplete(index + 1);
                        }
                        index += 2;
                    } else if spec.flag_options.contains(&word.value) {
                        index += 1;
                    } else {
                        return incomplete(index);
                    }
                    continue;
                }
                break;
            }
            match words.get(index).map(|word| word.value) {
                None => done(Payload::NoExecution),
                Some("exec") => {
                    let Some(separator) = words[index..]
                        .iter()
                        .position(|word| word.literal && word.value == "--")
                    else {
                        return incomplete(index);
                    };
                    let command = index + separator + 1;
                    if command < words.len() {
                        done(Payload::Remote {
                            wrapper: spec.name,
                            index: command,
                        })
                    } else {
                        incomplete(command)
                    }
                }
                Some("run" | "debug" | "attach") => incomplete(index),
                Some(_) => done(Payload::NoExecution),
            }
        }
        Rule::Lxc => match words.get(start).map(|word| (word.literal, word.value)) {
            None => done(Payload::NoExecution),
            Some((true, "exec")) => {
                let Some(separator) = words[start..]
                    .iter()
                    .position(|word| word.literal && word.value == "--")
                else {
                    return incomplete(start);
                };
                let command = start + separator + 1;
                if command < words.len() {
                    done(Payload::Remote {
                        wrapper: spec.name,
                        index: command,
                    })
                } else {
                    incomplete(command)
                }
            }
            Some((true, value)) if spec.informational.contains(&value) => {
                done(Payload::NoExecution)
            }
            Some((true, value)) if !value.starts_with('-') => done(Payload::NoExecution),
            Some(_) => incomplete(start),
        },
        Rule::Busybox => match words.get(start) {
            None => done(Payload::NoExecution),
            Some(word) if word.literal && spec.informational.contains(&word.value) => {
                done(Payload::NoExecution)
            }
            Some(word) if word.literal && word.value.starts_with('-') => incomplete(start),
            Some(_) => Step::Next(start),
        },
        Rule::Toybox => match words.get(start) {
            None => done(Payload::NoExecution),
            Some(word) if word.literal && spec.informational.contains(&word.value) => {
                done(Payload::NoExecution)
            }
            // Dispatcher options are terminal, not prefixes to skip. An
            // applet is a bare name, not an arbitrary executable path; a
            // dynamic name likewise cannot establish which applet runs.
            Some(word)
                if word.literal
                    && !word.value.is_empty()
                    && !word.value.starts_with('-')
                    && !word.value.contains('/')
                    && !word.value.chars().any(char::is_whitespace) =>
            {
                Step::Next(start)
            }
            Some(_) => incomplete(start),
        },
        Rule::Nsenter => {
            let mut index = start;
            while let Some(word) = words.get(index) {
                if !word.literal {
                    return incomplete(index);
                }
                let value = word.value;
                if value == "--" {
                    index += 1;
                    break;
                }
                if value.len() <= 1 || !value.starts_with('-') {
                    break;
                }
                if spec.informational.contains(&value) {
                    return done(Payload::NoExecution);
                }
                if value == "--root" || value.starts_with("--root=") {
                    if let Some(dir) = value.strip_prefix("--root=")
                        && dir.is_empty()
                    {
                        return incomplete(index);
                    }
                    index += 1;
                    continue;
                }
                if spec.value_options.contains(&value) {
                    if index + 1 >= words.len() || !words[index + 1].literal {
                        return incomplete(index + 1);
                    }
                    index += 2;
                    continue;
                }
                if spec.flag_options.contains(&value) {
                    index += 1;
                    continue;
                }
                if let Some((name, _)) = value.split_once('=')
                    && name.starts_with("--")
                {
                    if spec.informational.contains(&name) {
                        return done(Payload::NoExecution);
                    }
                    if spec.value_options.contains(&name) {
                        index += 1;
                        continue;
                    }
                    return incomplete(index);
                }
                if !value.starts_with("--") {
                    let mut consumed_next = false;
                    let mut ok = true;
                    for (offset, flag) in value[1..].char_indices() {
                        let option = format!("-{flag}");
                        if spec.informational.contains(&option.as_str()) {
                            return done(Payload::NoExecution);
                        }
                        // `-r` takes an optional attached directory (`-r/mwroot`),
                        // never a separate space-delimited argument.
                        if flag == 'r' {
                            break;
                        }
                        if spec.value_options.contains(&option.as_str()) {
                            let rest = &value[1 + offset + flag.len_utf8()..];
                            if rest.is_empty() {
                                if index + 1 >= words.len() || !words[index + 1].literal {
                                    return incomplete(index + 1);
                                }
                                consumed_next = true;
                            }
                            break;
                        }
                        if spec.flag_options.contains(&option.as_str()) {
                            continue;
                        }
                        ok = false;
                        break;
                    }
                    if !ok {
                        return incomplete(index);
                    }
                    index += if consumed_next { 2 } else { 1 };
                    continue;
                }
                return incomplete(index);
            }
            if index < words.len() {
                Step::Next(index)
            } else {
                done(Payload::NoExecution)
            }
        }
        Rule::Bwrap => {
            const TWO_ARG_OPTS: &[&str] = &[
                "--bind",
                "--bind-try",
                "--dev-bind",
                "--dev-bind-try",
                "--ro-bind",
                "--ro-bind-try",
                "--symlink",
                "--setenv",
                "--file",
                "--bind-data",
                "--ro-bind-data",
                "--chmod",
            ];
            let mut index = start;
            while let Some(word) = words.get(index) {
                if !word.literal {
                    return incomplete(index);
                }
                let value = word.value;
                if value == "--" {
                    index += 1;
                    break;
                }
                if !value.starts_with('-') || value == "-" {
                    break;
                }
                if spec.informational.contains(&value) {
                    return done(Payload::NoExecution);
                }
                if TWO_ARG_OPTS.contains(&value) {
                    if index + 2 >= words.len()
                        || !words[index + 1].literal
                        || !words[index + 2].literal
                    {
                        return incomplete((index + 1).min(words.len()));
                    }
                    index += 3;
                    continue;
                }
                if spec.value_options.contains(&value) {
                    if index + 1 >= words.len() || !words[index + 1].literal {
                        return incomplete(index + 1);
                    }
                    index += 2;
                    continue;
                }
                if spec.flag_options.contains(&value) {
                    index += 1;
                    continue;
                }
                if let Some((name, _)) = value.split_once('=')
                    && name.starts_with("--")
                    && spec.value_options.contains(&name)
                {
                    index += 1;
                    continue;
                }
                return incomplete(index);
            }
            if index < words.len() {
                Step::Next(index)
            } else {
                done(Payload::NoExecution)
            }
        }
        Rule::Gdb => match words.get(start) {
            Some(word) if word.literal && word.value == "--args" => {
                if start + 1 < words.len() {
                    Step::Next(start + 1)
                } else {
                    incomplete(start + 1)
                }
            }
            Some(word) if word.literal && spec.informational.contains(&word.value) => {
                done(Payload::NoExecution)
            }
            None => done(Payload::NoExecution),
            Some(_) => incomplete(start),
        },
        Rule::Interpreter => {
            if matches!(spec.name, "pwsh" | "powershell")
                && let Some(at) = powershell_encoded_command_index(words, start)
            {
                return done(Payload::Incomplete {
                    at,
                    kind: GapKind::UnresolvedCommandString,
                });
            }
            done(Payload::InterpreterSource)
        }
        Rule::Informational | Rule::NoExecution => done(Payload::NoExecution),
        Rule::Repeat => {
            // review #17520, review #17522: exactly one count word, whatever
            // it is (`repeat $n`), then an optional `do` or `{`.
            let mut next = start + 1;
            if words
                .get(next)
                .is_some_and(|word| word.literal && matches!(word.value, "do" | "{"))
            {
                next += 1;
            }
            // No program after the count (`repeat 1 do` before a newline
            // body, a bare `repeat 3`): not modelled (review #17610).
            if next < words.len() {
                Step::Next(next)
            } else {
                incomplete(at)
            }
        }
        Rule::Uncertain => {
            if let Some(word) = words.get(start)
                && word.literal
                && spec.informational.contains(&word.value)
            {
                return done(Payload::NoExecution);
            }
            if start >= words.len() {
                return done(Payload::NoExecution);
            }
            incomplete(at)
        }
    }
}

/// The word after a `-c`/`--command` option between `start` and `end`.
fn command_option_index(words: &[WordView], start: usize, end: usize) -> Option<usize> {
    let end = end.min(words.len());
    (start..end)
        .find(|index| words[*index].literal && matches!(words[*index].value, "-c" | "--command"))
        .map(|index| index + 1)
        .filter(|index| *index < words.len())
}

/// Detect PowerShell `-EncodedCommand` (and unambiguous prefixes `-e`, `-ec`,
/// `-en`, `-enc`, ..., `--encodedcommand`, `/enc`, or `:`/`=` attached forms)
/// with an argument before `-Command`/`-File`/`--`/positional operand (`V11 A-1`).
///
/// Returns the word index of the encoded payload (or the flag word itself when
/// the payload is attached via `:`/`=`) so `walk.rs` records a
/// [`GapKind::UnresolvedCommandString`] gap instead of silently marking the
/// command `Completeness::Complete`.
fn powershell_encoded_command_index(words: &[WordView], start: usize) -> Option<usize> {
    let mut index = start;
    while let Some(word) = words.get(index) {
        if !word.literal {
            index += 1;
            continue;
        }
        let value = word.value;
        if value == "--" || value.len() <= 1 || !value.starts_with(['-', '/']) {
            break;
        }
        let stripped = value
            .strip_prefix("--")
            .or_else(|| value.strip_prefix('-'))
            .or_else(|| value.strip_prefix('/'))
            .unwrap_or(value);
        let (flag_name, attached) = match stripped.split_once([':', '=']) {
            Some((k, v)) => (k, Some(v)),
            None => (stripped, None),
        };
        let lower = flag_name.to_ascii_lowercase();
        let is_encoded =
            lower == "ec" || (!lower.is_empty() && "encodedcommand".starts_with(&lower));
        if is_encoded {
            if attached.is_some_and(|v| !v.is_empty()) {
                return Some(index);
            }
            if index + 1 < words.len() {
                return Some(index + 1);
            }
            return None;
        }
        if matches!(
            lower.as_str(),
            "wd" | "workingdirectory"
                | "ep"
                | "ex"
                | "executionpolicy"
                | "w"
                | "windowstyle"
                | "i"
                | "if"
                | "inp"
                | "inputformat"
                | "o"
                | "of"
                | "out"
                | "outputformat"
                | "v"
                | "ver"
                | "version"
                | "conf"
                | "configurationname"
                | "configurationfile"
                | "settings"
                | "settingsfile"
                | "custompipename"
                | "ea"
                | "encodedarguments"
        ) {
            index += if attached.is_some() { 1 } else { 2 };
            continue;
        }
        if !lower.is_empty() && ("command".starts_with(&lower) || "file".starts_with(&lower)) {
            break;
        }
        index += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn views<'a>(words: &[&'a str]) -> Vec<WordView<'a>> {
        words
            .iter()
            .map(|&value| WordView {
                value,
                literal: true,
            })
            .collect()
    }

    #[test]
    fn v11_a1_pwsh_encoded_command_flags_resolve_as_incomplete() {
        for cmd in [
            &["pwsh", "-EncodedCommand", "SQBFAFgA"][..],
            &["pwsh", "-enc", "SQBFAFgA"][..],
            &["pwsh", "-en", "SQBFAFgA"][..],
            &["pwsh", "-e", "SQBFAFgA"][..],
            &["pwsh", "-ec", "SQBFAFgA"][..],
            &["pwsh", "--encodedcommand", "SQBFAFgA"][..],
            &[
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-ENC",
                "SQBFAFgA",
            ][..],
            &["powershell.exe", "/enc", "SQBFAFgA"][..],
            &["pwsh", "-en:SQBFAFgA"][..],
            &["pwsh", "-EncodedCommand=SQBFAFgA"][..],
            &["env", "pwsh", "-NoLogo", "-e", "SQBFAFgA"][..],
        ] {
            let res = resolve(&views(cmd));
            assert!(
                matches!(
                    res.payload,
                    Payload::Incomplete {
                        kind: GapKind::UnresolvedCommandString,
                        ..
                    }
                ),
                "V11 A-1 expected Incomplete(UnresolvedCommandString) for {cmd:?}, got {res:?}"
            );
        }

        // Plain `-Command`/`-c`/`-File` and flag-less invocations stay InterpreterSource.
        for benign in [
            &["pwsh", "-c", "print(1)"][..],
            &["powershell", "-Command", "echo -e hi"][..],
            &["pwsh", "-File", "script.ps1", "-e", "arg"][..],
            &["pwsh", "-ep", "Bypass", "-c", "Get-Process"][..],
            &["pwsh", "-e"][..],
        ] {
            let res = resolve(&views(benign));
            assert_eq!(
                res.payload,
                Payload::InterpreterSource,
                "V11 A-1 expected InterpreterSource for {benign:?}"
            );
        }

        // Seeded sweep over case permutations of PowerShell encoded-command prefixes.
        let progs = ["pwsh", "powershell", "powershell.exe"];
        let flags = ["-e", "-ec", "-en", "-enc", "-encoded", "-encodedcommand"];
        let mut state: u64 = 0x5EED_0B01_0000_0001;
        for case in 0..48u32 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let prog = progs[(state as usize) % progs.len()];
            let base = flags[((state >> 8) as usize) % flags.len()];
            let mut flag = String::with_capacity(base.len());
            for (bit, ch) in base.chars().enumerate() {
                if ((state >> (16 + (bit % 16))) & 1) == 1 {
                    flag.push(ch.to_ascii_uppercase());
                } else {
                    flag.push(ch);
                }
            }
            let payload = format!("BASE64PAYLOAD{case}");
            let words_vec = if ((state >> 40) & 1) == 1 {
                vec![prog.to_string(), format!("{flag}:{payload}")]
            } else {
                vec![prog.to_string(), "-NoProfile".to_string(), flag, payload]
            };
            let word_views: Vec<WordView<'_>> = words_vec
                .iter()
                .map(|s| WordView {
                    value: s.as_str(),
                    literal: true,
                })
                .collect();
            let res = resolve(&word_views);
            assert!(
                matches!(
                    res.payload,
                    Payload::Incomplete {
                        kind: GapKind::UnresolvedCommandString,
                        ..
                    }
                ),
                "case={case} expected UnresolvedCommandString for {words_vec:?}, got {res:?}"
            );
        }
    }
}
