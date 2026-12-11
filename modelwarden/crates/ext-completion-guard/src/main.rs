//! Binary entrypoint for the official `mw-ext-completion-guard` ModelWarden
//! server-side extension (`mw.extension.stop_evaluate.v1`).

use std::io::{self, BufReader, BufWriter};

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());
    if let Err(err) = mw_ext_completion_guard::run_stdio_loop(reader, writer) {
        eprintln!("mw-ext-completion-guard I/O error: {err}");
        std::process::exit(1);
    }
}
