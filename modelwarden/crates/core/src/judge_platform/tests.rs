//! Platform classifier tests. Every row runs on any host: the functions take
//! spellings, attribute words and error kinds, never the host platform.

use super::*;

#[test]
fn windows_root_form_accepts_plain_drive_absolute_forms() {
    for accepted in [
        "\\\\?\\C:\\src\\proj",
        "\\\\?\\d:\\work",
        "c:\\src",
        "D:/work",
        "//?/C:/src/proj",
        "\\\\?\\E:/",
    ] {
        assert_eq!(
            windows_root_form(accepted),
            Ok(()),
            "accepted root form row {accepted}"
        );
    }
}

#[test]
fn windows_root_form_refusals_carry_their_kind() {
    let rows: &[(&str, RootFormRefusal)] = &[
        ("\\\\?\\unc\\srv\\s", RootFormRefusal::Unc),
        ("//?/UNC/srv/share", RootFormRefusal::Unc),
        ("\\\\srv\\share\\x", RootFormRefusal::MappedOrNetwork),
        ("//SRV/Share/X", RootFormRefusal::MappedOrNetwork),
        ("\\\\?\\Volume{1234}\\x", RootFormRefusal::Volume),
        ("//?/volume{1234}/x", RootFormRefusal::Volume),
        (
            "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3\\Users",
            RootFormRefusal::GlobalRoot,
        ),
        ("//?/globalroot/Device/C:", RootFormRefusal::GlobalRoot),
        ("\\\\.\\pipe\\x", RootFormRefusal::DeviceNamespace),
        ("//./C:/x", RootFormRefusal::DeviceNamespace),
        ("\\\\wsl$\\Ubuntu\\home", RootFormRefusal::Wsl),
        ("\\\\WSL.LOCALHOST\\x", RootFormRefusal::Wsl),
        ("//wsl$/Ubuntu/home", RootFormRefusal::Wsl),
        ("relative\\path", RootFormRefusal::NotDriveAbsolute),
        ("C:relative", RootFormRefusal::NotDriveAbsolute),
        ("\\\\?\\relative\\path", RootFormRefusal::NotDriveAbsolute),
        ("C:", RootFormRefusal::NotDriveAbsolute),
    ];
    for (input, expected) in rows {
        assert_eq!(
            windows_root_form(input),
            Err(*expected),
            "root refusal row {input}"
        );
    }
}

#[test]
fn windows_component_refusals_carry_their_kind() {
    let refused: &[(&str, NameRefusal)] = &[
        ("x.txt:hidden", NameRefusal::AlternateStream),
        ("x::$DATA", NameRefusal::AlternateStream),
        ("secrets.json.", NameRefusal::TrailingDotOrSpace),
        ("secrets.json ", NameRefusal::TrailingDotOrSpace),
        ("CON", NameRefusal::DeviceName),
        ("nul.txt", NameRefusal::DeviceName),
        ("Com1.log", NameRefusal::DeviceName),
        ("LPT\u{00b3}", NameRefusal::DeviceName),
        ("CONIN$", NameRefusal::DeviceName),
        ("COM\u{00b9}.log", NameRefusal::DeviceName),
    ];
    for (input, expected) in refused {
        assert_eq!(
            windows_component_refusal(input),
            Some(*expected),
            "component refusal row {input}"
        );
    }
    for accepted in [
        ".",
        "..",
        "console.txt",
        "com10",
        "nullable",
        "normal.txt",
        "com1x",
        "con-artist",
    ] {
        assert_eq!(
            windows_component_refusal(accepted),
            None,
            "accepted component row {accepted}"
        );
    }
}

#[test]
fn placeholder_bit_constants_match_the_platform_names() {
    assert_eq!(
        FILE_ATTRIBUTE_OFFLINE, 0x0000_1000,
        "FILE_ATTRIBUTE_OFFLINE"
    );
    assert_eq!(
        FILE_ATTRIBUTE_RECALL_ON_OPEN, 0x0004_0000,
        "FILE_ATTRIBUTE_RECALL_ON_OPEN"
    );
    assert_eq!(
        FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, 0x0040_0000,
        "FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS"
    );
    assert_eq!(SF_DATALESS, 0x4000_0000, "SF_DATALESS");
}

#[test]
fn windows_placeholder_bits_are_not_local() {
    let placeholder_bits = [
        FILE_ATTRIBUTE_OFFLINE,
        FILE_ATTRIBUTE_RECALL_ON_OPEN,
        FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
    ];
    for bit in placeholder_bits {
        assert!(
            windows_attributes_not_local(bit),
            "placeholder bit alone {bit:#010x}"
        );
    }
    assert!(
        windows_attributes_not_local(
            FILE_ATTRIBUTE_OFFLINE
                | FILE_ATTRIBUTE_RECALL_ON_OPEN
                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        ),
        "all placeholder bits combined 0x00441000"
    );
    assert!(
        !windows_attributes_not_local(0),
        "no attributes 0x00000000 is local"
    );
    assert!(
        !windows_attributes_not_local(0x20),
        "archive bit 0x00000020 is local"
    );
    assert!(
        windows_attributes_not_local(FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | 0x20),
        "RECALL_ON_DATA_ACCESS with archive 0x00400020"
    );
}

#[test]
fn macos_dataless_flag_is_not_local() {
    assert!(macos_flags_not_local(SF_DATALESS), "SF_DATALESS alone");
    assert!(!macos_flags_not_local(0), "st_flags 0 is local");
    assert!(!macos_flags_not_local(0x20), "st_flags 0x00000020 is local");
    assert!(
        macos_flags_not_local(SF_DATALESS | 0x20),
        "SF_DATALESS with 0x20"
    );
}

#[test]
fn reparse_tags_resolved_by_final_path() {
    for allowed in [
        0xA000_000C, // IO_REPARSE_TAG_SYMLINK
        0xA000_0003, // IO_REPARSE_TAG_MOUNT_POINT
        0x9000_001A, // IO_REPARSE_TAG_CLOUD
        0x9000_101A, // cloud variant with flag bits
    ] {
        assert!(
            windows_reparse_tag_resolved_by_final_path(allowed),
            "allowed reparse tag {allowed:#010x}"
        );
    }
    for (refused, name) in [
        (0x8000_0013, "IO_REPARSE_TAG_DEDUP"),
        (0x8000_0017, "IO_REPARSE_TAG_WOF"),
        (0x8000_001B, "IO_REPARSE_TAG_APPEXECLINK"),
        (0, "no tag"),
        (0x9000_001B, "cloud-shaped but not IO_REPARSE_TAG_CLOUD"),
    ] {
        assert!(
            !windows_reparse_tag_resolved_by_final_path(refused),
            "refused reparse tag {refused:#010x} ({name})"
        );
    }
}

#[test]
fn hard_links_outside_the_root_are_refused() {
    for (link_count, refused) in [(0u64, false), (1, false), (2, true), (9, true)] {
        assert_eq!(
            extra_root_hard_link_refused(link_count),
            refused,
            "hard link count row {link_count}"
        );
    }
}

#[test]
fn project_root_hard_link_refuses_only_sensitive_names() {
    // The name rows are asserted against the real list first, so a refused row
    // never depends on a guess about `sensitive_name`.
    for (link_count, file_name) in [(2u64, "id_ed25519"), (2, ".env"), (3, "credentials.json")] {
        assert!(
            crate::credential_paths::sensitive_name(file_name).is_some(),
            "sensitive name row {file_name}"
        );
        assert!(
            project_root_hard_link_refused(link_count, file_name),
            "project root hard link refused row link_count={link_count} file={file_name}"
        );
    }
    for (link_count, file_name) in [
        (1u64, "id_ed25519"),
        (2, "index.js"),
        (2, "Cargo.toml"),
        (0, ".env"),
    ] {
        assert!(
            !project_root_hard_link_refused(link_count, file_name),
            "project root hard link accepted row link_count={link_count} file={file_name}"
        );
    }
}

#[test]
fn world_writable_modes_and_foreign_owners() {
    for (mode, world_writable) in [
        (0o1777u32, true),
        (0o777, true),
        (0o755, false),
        (0o644, false),
    ] {
        assert_eq!(
            world_writable_unix(mode),
            world_writable,
            "unix mode row {mode:#o}"
        );
    }
    let owner_rows = [
        (true, 1000u32, 1000u32, false),
        (true, 1000, 0, true),
        (true, 0, 1000, true),
        (false, 1000, 0, false),
        (false, 1000, 1000, false),
    ];
    for (in_world_writable_root, file_uid, proxy_uid, refused) in owner_rows {
        assert_eq!(
            foreign_owner_refused(in_world_writable_root, file_uid, proxy_uid),
            refused,
            "foreign owner row world_writable={in_world_writable_root} file_uid={file_uid} proxy_uid={proxy_uid}"
        );
    }
}

#[test]
fn read_errors_classify_by_kind() {
    for (kind, expected) in [
        (
            std::io::ErrorKind::PermissionDenied,
            ReadErrorClass::OsDenied,
        ),
        (std::io::ErrorKind::NotFound, ReadErrorClass::NotFound),
        (std::io::ErrorKind::Other, ReadErrorClass::Other),
        (std::io::ErrorKind::InvalidData, ReadErrorClass::Other),
    ] {
        assert_eq!(
            classify_read_error(&std::io::Error::from(kind)),
            expected,
            "read error kind row {kind:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn unix_raw_denial_codes_are_os_denied() {
    for (code, name) in [(1, "EPERM"), (13, "EACCES")] {
        assert_eq!(
            classify_read_error(&std::io::Error::from_raw_os_error(code)),
            ReadErrorClass::OsDenied,
            "raw unix denial row {name} ({code})"
        );
    }
}

#[test]
fn added_deny_entries_are_forward_slash_and_unique() {
    for (platform, entries) in [
        ("macos", added_deny_entries_macos()),
        ("windows", added_deny_entries_windows()),
    ] {
        assert!(!entries.is_empty(), "{platform} deny list is not empty");
        for (index, entry) in entries.iter().enumerate() {
            assert!(
                !entry.is_empty(),
                "{platform} deny entry {} is not empty",
                index
            );
            assert!(
                !entry.contains('\\'),
                "{platform} deny entry {entry} uses forward slashes"
            );
            assert!(
                !entries[..index].contains(entry),
                "{platform} deny entry {entry} appears once"
            );
        }
    }
}

#[test]
fn added_deny_entries_hold_the_item_8_rows() {
    assert!(
        added_deny_entries_macos().contains(&"Library/Keychains"),
        "macOS deny list contains Library/Keychains"
    );
    assert!(
        added_deny_entries_macos().contains(&"/private/var/db"),
        "macOS deny list contains /private/var/db"
    );
    assert!(
        added_deny_entries_windows().contains(
            &"AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"
        ),
        "windows deny list contains the PSReadLine history path"
    );
    assert!(
        added_deny_entries_windows().contains(&"C:/Windows/System32/config"),
        "windows deny list contains C:/Windows/System32/config"
    );
    for entry in [
        "Library/Application Support/Chromium",
        "Library/Application Support/Vivaldi",
        "Library/Application Support/com.operasoftware.Opera",
        "Library/Application Support/Arc",
    ] {
        assert!(
            added_deny_entries_macos().contains(&entry),
            "macOS deny list contains {entry}"
        );
    }
    for entry in [
        "AppData/Local/Chromium/User Data",
        "AppData/Local/Vivaldi/User Data",
        "AppData/Roaming/Opera Software/Opera Stable",
    ] {
        assert!(
            added_deny_entries_windows().contains(&entry),
            "windows deny list contains {entry}"
        );
    }
}
