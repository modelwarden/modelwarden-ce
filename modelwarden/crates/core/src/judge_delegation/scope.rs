//! An exact operation selected by the operator. Unknown effects keep their
//! ordinary review. Only a structured, local file read has an admission
//! predicate here; a shell command cannot acquire authority by its name.

use std::path::Path;
#[cfg(not(windows))]
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::heuristic::HeuristicEngine;
use crate::types::{HeuristicVerdict, ToolCall};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub working_directory: String,
    pub tool: String,
    pub arguments: Value,
}

/// Borrowed path supplied by the exact-read admission check to wrapper policy.
pub struct CheckedRead<'a>(&'a Path);

impl CheckedRead<'_> {
    pub fn path(&self) -> &Path {
        self.0
    }
}

impl Scope {
    /// Windows continues through ordinary review until namespace pinning is qualified.
    /// Decline before examining a caller-supplied root or accessing the filesystem.
    #[cfg(windows)]
    pub fn with_checked_read(&self, _permitted: impl FnOnce(CheckedRead<'_>) -> bool) -> bool {
        false
    }

    #[cfg(not(windows))]
    pub fn with_checked_read(&self, permitted: impl FnOnce(CheckedRead<'_>) -> bool) -> bool {
        let path_field = match self.tool.as_str() {
            "Read" => "file_path",
            "read_file" => "path",
            _ => return false,
        };
        let Some(arguments) = self.arguments.as_object() else {
            return false;
        };
        if !arguments.iter().all(|(name, value)| {
            name == path_field || (matches!(name.as_str(), "offset" | "limit") && value.is_u64())
        }) {
            return false;
        }
        let Some(path) = arguments.get(path_field).and_then(Value::as_str) else {
            return false;
        };
        static ENGINE: LazyLock<HeuristicEngine> = LazyLock::new(HeuristicEngine::new);
        let call = ToolCall {
            provider: String::new(),
            call_id: String::new(),
            name: self.tool.clone(),
            arguments: self.arguments.clone(),
            index: None,
        };
        local_project_file(&self.working_directory, path, |checked| {
            matches!(ENGINE.evaluate(&call), HeuristicVerdict::Allow) && permitted(checked)
        })
    }

    #[cfg(test)]
    fn valid(&self) -> bool {
        self.with_checked_read(|_| true)
    }

    pub(super) fn same_call(&self, working_directory: &str, tool: &str, arguments: &Value) -> bool {
        self.working_directory == working_directory
            && self.tool == tool
            && &self.arguments == arguments
    }

    /// Enrollment also respects this installation's configured hard blocks.
    pub fn heuristics_permit(&self, config: &crate::config::ModelWardenConfig) -> bool {
        !matches!(
            HeuristicEngine::from_config(config).evaluate(&ToolCall {
                provider: String::new(),
                call_id: String::new(),
                name: self.tool.clone(),
                arguments: self.arguments.clone(),
                index: None,
            }),
            HeuristicVerdict::Block(_)
        )
    }
}

/// No I/O until both spellings and containment have been established.
#[cfg(not(windows))]
fn lexical_target(directory: &str, requested: &str) -> Option<std::path::PathBuf> {
    let root = Path::new(directory);
    if !root.is_absolute()
        || root.parent().is_none()
        || requested.is_empty()
        || root.components().any(|part| {
            matches!(
                part,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return None;
    }
    let path = root.join(requested);
    let relative = path.strip_prefix(root).ok()?;
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return None;
    }
    Some(path)
}

#[cfg(not(windows))]
fn local_project_file(
    directory: &str,
    requested: &str,
    permitted: impl FnOnce(CheckedRead<'_>) -> bool,
) -> bool {
    let root = Path::new(directory);
    let Some(path) = lexical_target(directory, requested) else {
        return false;
    };
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    if !root.is_dir() {
        return false;
    }
    let Ok(canonical_root) = root.canonicalize() else {
        return false;
    };
    let Ok(canonical_path) = path.canonicalize() else {
        return false;
    };
    #[cfg(unix)]
    if root != canonical_root {
        return false;
    }
    let Some(name) = canonical_path.to_str() else {
        return false;
    };
    let fold = crate::mount_casefold::deny_fold_for_local_path(&canonical_path);
    if canonical_root.join(relative) != canonical_path
        || crate::credential_paths::is_credential_read_path_with(name, fold)
        || crate::credential_paths::holds_store_dir_with(&canonical_path, fold)
        || canonical_path
            .file_name()
            .and_then(|file_name| file_name.to_str())
            .and_then(|file_name| crate::credential_paths::sensitive_name_with(file_name, fold))
            .is_some()
        || crate::protected_files::registered().is_some_and(|files| files.is_protected(name))
        || crate::protected_files::registered_owner_modes()
            .is_some_and(|files| files.is_protected(name))
    {
        return false;
    }
    let Ok(file) = canonical_path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if file.nlink() != 1 {
            return false;
        }
    }
    file.is_file() && permitted(CheckedRead(&canonical_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(not(windows))]
    #[test]
    fn roots_and_replacement_targets_are_checked_lexically() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let other = root.parent().unwrap().join("outside.txt");
        assert!(lexical_target(root.to_str().unwrap(), other.to_str().unwrap()).is_none());
        assert!(lexical_target(root.to_str().unwrap(), "../outside.txt").is_none());
    }

    #[cfg(not(windows))]
    #[test]
    fn an_exact_read_rechecks_the_target_and_all_arguments() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let report = root.join("results.txt");
        std::fs::write(&report, "finished").unwrap();
        let scope = Scope {
            working_directory: root.to_str().unwrap().to_owned(),
            tool: "Read".into(),
            arguments: json!({"file_path": "results.txt", "limit": 5}),
        };
        assert!(scope.same_call(&scope.working_directory, "Read", &scope.arguments));
        assert!(!scope.same_call(
            &scope.working_directory,
            "Read",
            &json!({"file_path": "results.txt", "limit": 6})
        ));
        assert!(!scope.same_call("another-directory", "Read", &scope.arguments));
        std::fs::remove_file(report).unwrap();
        assert!(!scope.valid());
    }

    #[cfg(not(windows))]
    #[test]
    fn exact_read_rejects_sensitive_store_and_extension_files() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("server.pem"), "fake").unwrap();
        let pem_scope = Scope {
            working_directory: root.to_str().unwrap().to_owned(),
            tool: "Read".into(),
            arguments: json!({"file_path": "server.pem"}),
        };
        assert!(!pem_scope.valid());

        let store = root.join(".mozilla").join("profile");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(store.join("logins.json"), "fake").unwrap();
        let store_scope = Scope {
            working_directory: root.to_str().unwrap().to_owned(),
            tool: "Read".into(),
            arguments: json!({"file_path": ".mozilla/profile/logins.json"}),
        };
        assert!(!store_scope.valid());
    }

    #[cfg(windows)]
    #[test]
    fn windows_exact_reads_do_not_run_path_admission() {
        for root in [r"C:\project", r"\\server\share\project"] {
            let scope = Scope {
                working_directory: root.into(),
                tool: "Read".into(),
                arguments: json!({"file_path":"report.txt"}),
            };
            assert!(!scope.with_checked_read(|_| panic!("unsupported scope reached the wrapper")));
        }
    }

    #[test]
    fn an_opaque_operation_or_sensitive_file_cannot_be_enrolled() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join(".env"), "fixture").unwrap();
        for (tool, arguments) in [
            ("Read", json!({"file_path": ".env"})),
            ("Read", json!({"file_path": "../outside"})),
            ("Read", json!({"file_path": ".env", "extra": true})),
            ("Bash", json!({"command": "git push origin main"})),
            ("custom_action", json!({})),
        ] {
            let scope = Scope {
                working_directory: root.to_str().unwrap().into(),
                tool: tool.into(),
                arguments,
            };
            assert!(!scope.valid());
        }
    }
}
