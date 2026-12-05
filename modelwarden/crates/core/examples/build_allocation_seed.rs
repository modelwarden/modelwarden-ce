//! Offline maintainer utility. It reads explicit private inputs and creates new
//! checked seed/receipt files; it never loads proxy config or starts a service.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use mw_core::allocations::seed::{
    MAX_ALLOCATION_CANDIDATE_BYTES, MAX_ALLOCATION_CANDIDATE_RECEIPT_BYTES, build_allocation_seed,
    verify_candidate_receipt,
};
use mw_core::sensitive_file::read_sensitive_file_sync;
use serde_json::json;

fn main() {
    if let Err(error) = run(std::env::args_os().skip(1)) {
        eprintln!("error:{error}");
        std::process::exit(2);
    }
}

#[derive(Default)]
struct Args {
    candidate: Option<PathBuf>,
    candidate_receipt: Option<PathBuf>,
    output: Option<PathBuf>,
    receipt: Option<PathBuf>,
}

fn run(args: impl Iterator<Item = std::ffi::OsString>) -> Result<(), &'static str> {
    let mut parsed = Args::default();
    let mut args = args.peekable();
    if args.peek().is_some_and(|arg| arg == "--help") {
        args.next();
        if args.next().is_some() {
            return Err("invalid_arguments");
        }
        println!(
            "build_allocation_seed --candidate PATH --candidate-receipt PATH --output PATH --receipt PATH\nInputs must be private regular files. Outputs must not exist. Import remains pending human approval."
        );
        return Ok(());
    }
    while let Some(arg) = args.next() {
        let slot = match arg.to_str() {
            Some("--candidate") => &mut parsed.candidate,
            Some("--candidate-receipt") => &mut parsed.candidate_receipt,
            Some("--output") => &mut parsed.output,
            Some("--receipt") => &mut parsed.receipt,
            _ => return Err("invalid_arguments"),
        };
        if slot.is_some() {
            return Err("invalid_arguments");
        }
        *slot = Some(PathBuf::from(args.next().ok_or("invalid_arguments")?));
    }
    let candidate = parsed.candidate.ok_or("invalid_arguments")?;
    let candidate_receipt = parsed.candidate_receipt.ok_or("invalid_arguments")?;
    let output = parsed.output.ok_or("invalid_arguments")?;
    let receipt = parsed.receipt.ok_or("invalid_arguments")?;
    if output == receipt {
        return Err("output_paths_conflict");
    }
    check_destination(&output)?;
    check_destination(&receipt)?;
    let input = read_sensitive_file_sync(&candidate, MAX_ALLOCATION_CANDIDATE_BYTES)
        .map_err(|_| "candidate_read_failed")?;
    let input_receipt =
        read_sensitive_file_sync(&candidate_receipt, MAX_ALLOCATION_CANDIDATE_RECEIPT_BYTES)
            .map_err(|_| "candidate_receipt_read_failed")?;
    let built =
        build_allocation_seed(input.as_slice()).map_err(|_| "candidate_validation_failed")?;
    verify_candidate_receipt(input_receipt.as_slice(), &built)
        .map_err(|_| "candidate_receipt_mismatch")?;
    if built.document.entries.is_empty() {
        return Err("no_distributable_entries");
    }
    let report = serde_json::to_vec(&json!({
        "seed_build_receipt_schema_version":1,
        "generated_at":built.document.generated_at,
        "validated_by_rust":true,
        "human_approval_required":true,
        "report":built.report,
    }))
    .map_err(|_| "serialization_failed")?;
    publish(&output, &built.bytes, &receipt, &report)?;
    println!(
        "{}",
        json!({"selected_entries":built.report.selected_entries,"rejected_candidates":built.report.rejected_candidates,"collisions":built.report.collisions,"human_approval_required":true})
    );
    Ok(())
}

fn check_destination(path: &Path) -> Result<(), &'static str> {
    match fs::symlink_metadata(path) {
        Ok(_) => return Err("output_exists"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("output_unavailable"),
    }
    if !parent(path).is_dir() {
        return Err("output_parent_invalid");
    }
    Ok(())
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn stage(path: &Path, bytes: &[u8]) -> Result<tempfile::NamedTempFile, &'static str> {
    let mut file =
        tempfile::NamedTempFile::new_in(parent(path)).map_err(|_| "publication_failed")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| "publication_failed")?;
    }
    file.write_all(bytes).map_err(|_| "publication_failed")?;
    file.as_file()
        .sync_all()
        .map_err(|_| "publication_failed")?;
    Ok(file)
}

/// Each create is atomic and does not replace a destination. Ordinary failures
/// roll back only files still owned by this call. A crash may leave one output;
/// consumers must check both files and their hashes.
fn publish(output: &Path, bytes: &[u8], receipt: &Path, report: &[u8]) -> Result<(), &'static str> {
    let staged_output = stage(output, bytes)?;
    let staged_receipt = stage(receipt, report)?;
    let first = staged_output.persist_noclobber(output).map_err(|error| {
        if error.error.kind() == std::io::ErrorKind::AlreadyExists {
            "output_exists"
        } else {
            "publication_failed"
        }
    })?;
    let second = match staged_receipt.persist_noclobber(receipt) {
        Ok(file) => file,
        Err(error) => {
            remove_owned(output, &first);
            return Err(if error.error.kind() == std::io::ErrorKind::AlreadyExists {
                "output_exists"
            } else {
                "publication_failed"
            });
        }
    };
    for directory in [parent(output), parent(receipt)] {
        if File::open(directory)
            .and_then(|directory| directory.sync_all())
            .is_err()
        {
            remove_owned(receipt, &second);
            remove_owned(output, &first);
            return Err("publication_failed");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn remove_owned(path: &Path, file: &File) {
    use std::os::unix::fs::MetadataExt;
    if let (Ok(current), Ok(owned)) = (fs::symlink_metadata(path), file.metadata())
        && current.is_file()
        && current.dev() == owned.dev()
        && current.ino() == owned.ino()
    {
        let _ = fs::remove_file(path);
    }
}

#[cfg(not(unix))]
fn remove_owned(_path: &Path, _file: &File) {
    // Retain partial owner-created outputs if stable identity cannot be proved.
}
