//! A group-writable ancestor whose group is the current user's private group.
//!
//! Debian/Ubuntu and Fedora/RHEL give each user a group of their own and a
//! umask of 002, so folders such as `~/.local` and `~/.local/share` are 0775.
//! Such a group holds only the user, so its write access is the user's own
//! (Reviewer/Home-restart-notice #2718, rule by review #2721 with reviewer's #2723).
//! Every condition below must hold; any lookup error refuses.

use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Read};

const PASSWD_PATH: &str = "/etc/passwd";
const MAX_PASSWD_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LOOKUP_BUFFER: usize = 1024 * 1024;

pub(super) struct Account {
    pub(super) name: Vec<u8>,
    pub(super) primary_gid: u32,
}

pub(super) struct Group {
    pub(super) name: Vec<u8>,
    pub(super) members: Vec<Vec<u8>>,
}

pub(super) trait Accounts {
    fn account(&self, uid: u32) -> io::Result<Option<Account>>;
    fn group(&self, gid: u32) -> io::Result<Option<Group>>;
    /// The uids of the local accounts whose primary group is `gid`.
    fn primary_group_accounts(&self, gid: u32) -> io::Result<Vec<u32>>;
}

/// True only when the ancestor is the current user's own, writable by its
/// group but not by others, and that group is the user's private group.
pub(super) fn is_private_group_ancestor(
    owner: u32,
    gid: u32,
    mode: u32,
    effective_uid: u32,
) -> bool {
    #[cfg(test)]
    if let Some(accepted) =
        test_accounts::with(|accounts| accepts(owner, gid, mode, effective_uid, accounts))
    {
        return accepted;
    }
    accepts(owner, gid, mode, effective_uid, &SystemAccounts)
}

fn accepts(owner: u32, gid: u32, mode: u32, effective_uid: u32, accounts: &dyn Accounts) -> bool {
    // Only group write is excused; a foreign owner or world write never is.
    if owner != effective_uid || mode & 0o002 != 0 || mode & 0o020 == 0 {
        return false;
    }
    let Ok(Some(account)) = accounts.account(effective_uid) else {
        return false;
    };
    if account.primary_gid != gid {
        return false;
    }
    let Ok(Some(group)) = accounts.group(gid) else {
        return false;
    };
    if group.name != account.name || group.members.iter().any(|member| *member != account.name) {
        return false;
    }
    // The per-user-group shape above is the proof. This scan of the local
    // account file is only an extra refusal: with SSSD or LDAP it cannot see
    // every user (review #2723, review #2734), so it never counts as proof.
    matches!(
        accounts.primary_group_accounts(gid),
        Ok(uids) if uids.iter().all(|uid| *uid == effective_uid)
    )
}

struct SystemAccounts;

impl Accounts for SystemAccounts {
    fn account(&self, uid: u32) -> io::Result<Option<Account>> {
        lookup(libc::_SC_GETPW_R_SIZE_MAX, |buffer| {
            let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
            let mut result = std::ptr::null_mut();
            // SAFETY: the entry, buffer and result pointers are valid for the
            // call, and the length is the buffer's real length.
            let code = unsafe {
                libc::getpwuid_r(
                    uid,
                    entry.as_mut_ptr(),
                    buffer.as_mut_ptr(),
                    buffer.len(),
                    &mut result,
                )
            };
            if code != 0 || result.is_null() {
                return (code, None);
            }
            // SAFETY: on success `result` points at `entry`, whose strings
            // live in `buffer` for the rest of this closure.
            let entry = unsafe { &*result };
            // SAFETY: `pw_name` is a NUL-terminated string in `buffer`.
            let name = unsafe { CStr::from_ptr(entry.pw_name) }.to_bytes().to_vec();
            (
                0,
                Some(Account {
                    name,
                    primary_gid: entry.pw_gid,
                }),
            )
        })
    }

    fn group(&self, gid: u32) -> io::Result<Option<Group>> {
        lookup(libc::_SC_GETGR_R_SIZE_MAX, |buffer| {
            let mut entry = std::mem::MaybeUninit::<libc::group>::uninit();
            let mut result = std::ptr::null_mut();
            // SAFETY: the entry, buffer and result pointers are valid for the
            // call, and the length is the buffer's real length.
            let code = unsafe {
                libc::getgrgid_r(
                    gid,
                    entry.as_mut_ptr(),
                    buffer.as_mut_ptr(),
                    buffer.len(),
                    &mut result,
                )
            };
            if code != 0 || result.is_null() {
                return (code, None);
            }
            // SAFETY: on success `result` points at `entry`, whose strings
            // and member array live in `buffer` for the rest of this closure.
            let entry = unsafe { &*result };
            // SAFETY: `gr_name` is a NUL-terminated string in `buffer`.
            let name = unsafe { CStr::from_ptr(entry.gr_name) }.to_bytes().to_vec();
            let mut members = Vec::new();
            let mut cursor = entry.gr_mem;
            while !cursor.is_null() {
                // SAFETY: `gr_mem` is a NULL-terminated array in `buffer`.
                let member = unsafe { *cursor };
                if member.is_null() {
                    break;
                }
                // SAFETY: each member is a NUL-terminated string in `buffer`.
                members.push(unsafe { CStr::from_ptr(member) }.to_bytes().to_vec());
                // SAFETY: the array continues until its NULL terminator.
                cursor = unsafe { cursor.add(1) };
            }
            (0, Some(Group { name, members }))
        })
    }

    fn primary_group_accounts(&self, gid: u32) -> io::Result<Vec<u32>> {
        // The local file, not getpwent: that shares one cursor across threads
        // and may enumerate a network directory on every protected open.
        let mut bytes = Vec::new();
        File::open(PASSWD_PATH)?
            .take(MAX_PASSWD_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_PASSWD_BYTES {
            return Err(invalid("the account file is too large"));
        }
        primary_group_accounts_in(&bytes, gid)
    }
}

/// Runs a reentrant `get*_r` lookup, growing the buffer on ERANGE. A missing
/// entry is `Ok(None)`; any other failure is an error.
fn lookup<T>(
    size_hint: libc::c_int,
    mut call: impl FnMut(&mut [libc::c_char]) -> (libc::c_int, Option<T>),
) -> io::Result<Option<T>> {
    // SAFETY: sysconf only reads a configuration value.
    let hint = unsafe { libc::sysconf(size_hint) };
    let mut size = usize::try_from(hint)
        .ok()
        .filter(|size| *size > 0)
        .unwrap_or(1024);
    loop {
        let mut buffer: Vec<libc::c_char> = vec![0; size];
        match call(&mut buffer) {
            (0, found) => return Ok(found),
            (libc::ERANGE, _) if size < MAX_LOOKUP_BUFFER => size *= 2,
            (code, _) => return Err(io::Error::from_raw_os_error(code)),
        }
    }
}

fn primary_group_accounts_in(passwd: &[u8], gid: u32) -> io::Result<Vec<u32>> {
    let mut uids = Vec::new();
    for line in passwd.split(|byte| *byte == b'\n') {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        // NIS compat entries pull in accounts this file does not list.
        if line.starts_with(b"+") || line.starts_with(b"-") {
            return Err(invalid("the account file has a compat entry"));
        }
        let mut fields = line.split(|byte| *byte == b':').skip(2);
        let (Some(uid), Some(entry_gid)) = (fields.next(), fields.next()) else {
            return Err(invalid("the account file has a malformed line"));
        };
        if parse_id(entry_gid)? == gid {
            uids.push(parse_id(uid)?);
        }
    }
    Ok(uids)
}

fn parse_id(field: &[u8]) -> io::Result<u32> {
    std::str::from_utf8(field)
        .ok()
        .filter(|text| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| invalid("the account file has a malformed id"))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
pub(super) mod test_accounts {
    use super::Accounts;
    use std::cell::RefCell;

    thread_local! {
        static INJECTED: RefCell<Option<Box<dyn Accounts>>> = const { RefCell::new(None) };
    }

    pub(super) fn with<T>(run: impl FnOnce(&dyn Accounts) -> T) -> Option<T> {
        INJECTED.with(|slot| slot.borrow().as_deref().map(run))
    }

    /// Answers this thread's private-group lookups from `accounts` until the
    /// guard drops.
    pub(in crate::sensitive_file::protected) fn inject(
        accounts: impl Accounts + 'static,
    ) -> Injected {
        INJECTED.with(|slot| *slot.borrow_mut() = Some(Box::new(accounts)));
        Injected
    }

    pub(in crate::sensitive_file::protected) struct Injected;

    impl Drop for Injected {
        fn drop(&mut self) {
            INJECTED.with(|slot| *slot.borrow_mut() = None);
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// One user, `tester` (uid 1000, primary gid 1000), and whatever groups
    /// and local primary memberships a case sets.
    pub(in crate::sensitive_file::protected) struct FakeAccounts {
        pub(in crate::sensitive_file::protected) primary_gid: u32,
        pub(in crate::sensitive_file::protected) group_name: &'static [u8],
        pub(in crate::sensitive_file::protected) members: Vec<&'static [u8]>,
        pub(in crate::sensitive_file::protected) primary_accounts: Vec<u32>,
        pub(in crate::sensitive_file::protected) fail: Option<&'static str>,
    }

    impl FakeAccounts {
        pub(in crate::sensitive_file::protected) fn private(uid: u32, gid: u32) -> Self {
            Self {
                primary_gid: gid,
                group_name: b"tester",
                members: Vec::new(),
                primary_accounts: vec![uid],
                fail: None,
            }
        }

        fn failure(&self, lookup: &str) -> io::Result<()> {
            match self.fail {
                Some(failing) if failing == lookup => Err(io::Error::other("lookup failed")),
                _ => Ok(()),
            }
        }
    }

    impl Accounts for FakeAccounts {
        fn account(&self, _: u32) -> io::Result<Option<Account>> {
            self.failure("account")?;
            Ok(Some(Account {
                name: b"tester".to_vec(),
                primary_gid: self.primary_gid,
            }))
        }

        fn group(&self, gid: u32) -> io::Result<Option<Group>> {
            self.failure("group")?;
            Ok((gid == self.primary_gid).then(|| Group {
                name: self.group_name.to_vec(),
                members: self.members.iter().map(|member| member.to_vec()).collect(),
            }))
        }

        fn primary_group_accounts(&self, _: u32) -> io::Result<Vec<u32>> {
            self.failure("passwd")?;
            Ok(self.primary_accounts.clone())
        }
    }

    const USER: u32 = 1000;
    const GROUP: u32 = 1000;

    #[test]
    fn a_users_own_private_group_excuses_group_write() {
        let accounts = FakeAccounts::private(USER, GROUP);
        for mode in [0o40775, 0o40770, 0o40730] {
            assert!(accepts(USER, GROUP, mode, USER, &accounts), "{mode:o}");
        }
        // The user may also be listed as the group's only member.
        let listed = FakeAccounts {
            members: vec![b"tester"],
            ..FakeAccounts::private(USER, GROUP)
        };
        assert!(accepts(USER, GROUP, 0o40775, USER, &listed));
    }

    #[test]
    fn anything_short_of_a_private_group_is_refused() {
        let private = || FakeAccounts::private(USER, GROUP);
        // Not group-writable, world-writable or someone else's folder.
        assert!(!accepts(USER, GROUP, 0o40755, USER, &private()));
        assert!(!accepts(USER, GROUP, 0o40777, USER, &private()));
        assert!(!accepts(USER, GROUP, 0o40757, USER, &private()));
        assert!(!accepts(1001, GROUP, 0o40775, USER, &private()));
        assert!(!accepts(0, GROUP, 0o40775, USER, &private()));
        // A group that is not the user's primary one.
        assert!(!accepts(USER, 27, 0o40775, USER, &private()));
        let cases = [
            FakeAccounts {
                group_name: b"staff",
                ..private()
            },
            FakeAccounts {
                members: vec![b"other"],
                ..private()
            },
            FakeAccounts {
                members: vec![b"tester", b"other"],
                ..private()
            },
            FakeAccounts {
                primary_accounts: vec![USER, 1001],
                ..private()
            },
            FakeAccounts {
                fail: Some("account"),
                ..private()
            },
            FakeAccounts {
                fail: Some("group"),
                ..private()
            },
            FakeAccounts {
                fail: Some("passwd"),
                ..private()
            },
        ];
        for (index, accounts) in cases.iter().enumerate() {
            assert!(
                !accepts(USER, GROUP, 0o40775, USER, accounts),
                "case {index}"
            );
        }
    }

    #[test]
    fn the_account_file_is_read_strictly() {
        let passwd = b"root:x:0:0:root:/root:/bin/bash\n\
            # a comment\n\
            \n\
            tester:x:1000:1000:Tester,,,:/home/tester:/bin/bash\n\
            daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";
        assert_eq!(primary_group_accounts_in(passwd, 1000).unwrap(), vec![1000]);
        assert_eq!(primary_group_accounts_in(passwd, 0).unwrap(), vec![0]);
        assert!(primary_group_accounts_in(passwd, 5).unwrap().is_empty());
        for refused in [
            b"+::::::\n".as_slice(),
            b"-baduser:::::::\n",
            b"tester:x:1000\n",
            b"tester:x:abc:1000:::\n",
            b"tester:x:1000:-1:::\n",
            b"tester:x::1000:::\n",
        ] {
            assert!(
                primary_group_accounts_in(refused, 1000).is_err(),
                "{}",
                String::from_utf8_lossy(refused)
            );
        }
    }

    #[test]
    fn the_system_lookups_answer_for_the_current_user() {
        // SAFETY: geteuid reads the current process credentials.
        let uid = unsafe { libc::geteuid() };
        // A bare container may run as a uid with no account entry.
        let Some(account) = SystemAccounts.account(uid).unwrap() else {
            return;
        };
        assert!(!account.name.is_empty());
        if let Some(group) = SystemAccounts.group(account.primary_gid).unwrap() {
            assert!(!group.name.is_empty());
        }
        SystemAccounts
            .primary_group_accounts(account.primary_gid)
            .expect("the local account file parses");
    }
}
