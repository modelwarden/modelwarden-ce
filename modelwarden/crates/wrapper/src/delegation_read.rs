use mw_core::config::{ClientOs, ModelWardenConfig, WrapperMode};
use mw_core::judge_delegation::scope::CheckedRead;
use mw_core::judge_paths::{self, AdminLayer};

/// An exact read may contribute delegated evidence only outside the system,
/// administrator and operator block lists. Ordinary reads retain their normal
/// allow/block precedence. The read grant never creates a path exception.
pub fn delegation_read_allowed(
    checked: CheckedRead<'_>,
    config: &ModelWardenConfig,
    client: ClientOs,
) -> bool {
    if !matches!(config.wrapper_runtime.mode, WrapperMode::Loopback) {
        return false;
    }
    let Some(real) = checked.path().to_str() else {
        return false;
    };
    let admin = judge_paths::admin_layer();
    if matches!(
        &admin,
        AdminLayer::Untrusted {
            blocks_known: false,
            ..
        }
    ) {
        return false;
    }
    let fold = mw_core::mount_casefold::deny_fold_for_local_path(checked.path());
    if mw_core::credential_paths::holds_store_dir_with(checked.path(), fold)
        || checked
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| mw_core::credential_paths::sensitive_name_with(name, fold))
            .is_some()
    {
        return false;
    }
    let mut blocked = crate::default_blocked_prefixes();
    blocked.extend(config.judge.read_lists_for(client).text_blocked());
    blocked.extend_from_slice(admin.blocked());
    crate::blocked_prefix_match(real, &blocked).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_operator_block_or_a_remote_filesystem_keeps_the_read_on_ordinary_review() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("report.txt"), "ok").unwrap();
        let scope = mw_core::judge_delegation::scope::Scope {
            working_directory: root.to_str().unwrap().into(),
            tool: "Read".into(),
            arguments: serde_json::json!({"file_path":"report.txt"}),
        };
        let mut config = ModelWardenConfig::default_valid();
        config
            .judge
            .read_lists
            .host_mut()
            .blocked_prefixes
            .push(scope.working_directory.clone());
        assert!(!scope.with_checked_read(|checked| delegation_read_allowed(
            checked,
            &config,
            ClientOs::host()
        )));
        config.judge.read_lists.host_mut().blocked_prefixes.clear();
        config.wrapper_runtime.mode = WrapperMode::Remote;
        assert!(!scope.with_checked_read(|checked| delegation_read_allowed(
            checked,
            &config,
            ClientOs::host()
        )));
    }

    #[test]
    fn delegation_read_rejects_sensitive_names_and_store_dirs() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let pem = root.join("client.pem");
        std::fs::write(&pem, "fake").unwrap();
        let scope = mw_core::judge_delegation::scope::Scope {
            working_directory: root.to_str().unwrap().into(),
            tool: "Read".into(),
            arguments: serde_json::json!({"file_path": "client.pem"}),
        };
        let config = ModelWardenConfig::default_valid();
        assert!(!scope.with_checked_read(|checked| delegation_read_allowed(
            checked,
            &config,
            ClientOs::host()
        )));
    }
}
