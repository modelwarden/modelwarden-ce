//! Seeded property sweeps for the Darwin ACL binary parser and its ancestor
//! policy (Top-6 seeded property backfill, item (d) part 1).
//!
//! `MacosAclSnapshot::from_export_bytes` is a pure decoder for Apple's portable
//! big-endian `acl_copy_ext` representation, so it runs and is swept on Linux
//! as well as macOS. Everything pinned here is a true invariant of that
//! decoder: malformed input is refused rather than misread, an accepted export
//! round-trips byte-exactly, and decoding is deterministic.
//!
//! The structural bounds below are restated in this test from the documented
//! wire contract rather than imported from the implementation, so the sweep
//! asserts an independent reading of the format instead of echoing the code
//! under test.
//!
//! Nothing here touches the filesystem or any Darwin API: the native
//! descriptor query needs macOS and lives in `macos_acl_policy_test.rs`.

use mw_core::sensitive_file::macos_acl::{MacosAclRole, MacosAclSnapshot};
use std::io;

/// Apple's `acl_copy_ext` magic.
const MAGIC: u32 = 0x012c_c16d;
/// Fixed header: magic, 32 reserved bytes, entry count, flags.
const HEADER_BYTES: usize = 44;
/// One entry: principal UUID, flags, rights.
const ENTRY_BYTES: usize = 24;
const MAX_ENTRIES: usize = 128;
const MAX_EXPORT_BYTES: usize = HEADER_BYTES + MAX_ENTRIES * ENTRY_BYTES;

/// Header-level flags the format defines.
const DEFER_INHERIT: u32 = 1 << 16;

/// Entry flags the format defines.
const INHERITED: u32 = 1 << 4;
const FILE_INHERIT: u32 = 1 << 5;
const DIRECTORY_INHERIT: u32 = 1 << 6;
const LIMIT_INHERIT: u32 = 1 << 7;
const ONLY_INHERIT: u32 = 1 << 8;
const INHERIT_FLAGS: u32 = FILE_INHERIT | DIRECTORY_INHERIT;
const KNOWN_ENTRY_FLAGS: u32 = 0xf | INHERITED | INHERIT_FLAGS | LIMIT_INHERIT | ONLY_INHERIT;

/// Rights bits the format defines, plus the one high bit it carries.
const KNOWN_RIGHTS: u32 = 0x3ffe | (1 << 20);

/// An entry-flag bit outside the known mask, for the malformed sweeps.
const UNKNOWN_ENTRY_FLAG_BIT: u32 = 1 << 20;

/// A rights bit outside the known mask, for the malformed sweeps.
const UNKNOWN_RIGHT_BIT: u32 = 1 << 31;

/// Rights that let a principal change the object or its children.
const MUTATION_RIGHTS: u32 =
    (1 << 2) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 8) | (1 << 10) | (1 << 12) | (1 << 13);

const SEED: u64 = 0x4441_5257_4E41_434C;

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }
}

fn seed_from_env() -> u64 {
    std::env::var("MW_PROP_SEED")
        .ok()
        .and_then(|value| {
            let trimmed = value.trim();
            let hex = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"));
            match hex {
                Some(digits) => u64::from_str_radix(digits, 16).ok(),
                None => trimmed.parse().ok(),
            }
        })
        .unwrap_or(SEED)
}

fn cases_from_env(default: usize) -> usize {
    std::env::var("MW_PROP_CASES")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(default)
}

/// One entry as the wire format spells it.
#[derive(Clone, Copy)]
struct WireEntry {
    principal: [u8; 16],
    flags: u32,
    rights: u32,
}

fn export(entries: &[WireEntry], header_flags: u32) -> Vec<u8> {
    let mut bytes = vec![0u8; HEADER_BYTES];
    bytes[..4].copy_from_slice(&MAGIC.to_be_bytes());
    // bytes[4..36] stay zero: the reserved region.
    bytes[36..40].copy_from_slice(&(entries.len() as u32).to_be_bytes());
    bytes[40..44].copy_from_slice(&header_flags.to_be_bytes());
    for entry in entries {
        bytes.extend_from_slice(&entry.principal);
        bytes.extend_from_slice(&entry.flags.to_be_bytes());
        bytes.extend_from_slice(&entry.rights.to_be_bytes());
    }
    bytes
}

/// A principal UUID that is never all-zero (which the format refuses).
fn principal(rng: &mut SplitMix64) -> [u8; 16] {
    let mut uuid = [0u8; 16];
    for byte in uuid.iter_mut() {
        *byte = (rng.next_u64() & 0xff) as u8;
    }
    // Keep it non-zero: the decoder refuses the nil UUID.
    uuid[0] |= 1;
    uuid
}

/// A valid entry: an allow or deny kind in the low nibble, only known flags, a
/// safe rights subset.
fn valid_entry(rng: &mut SplitMix64) -> WireEntry {
    let kind = if rng.below(2) == 0 { 1u32 } else { 2u32 };
    let extra = match rng.below(4) {
        0 => 0,
        1 => INHERITED,
        2 => FILE_INHERIT | DIRECTORY_INHERIT,
        _ => INHERITED | FILE_INHERIT,
    };
    let flags = (kind | extra) & KNOWN_ENTRY_FLAGS;
    // Any subset of the known rights bits.
    let rights = (rng.next_u64() as u32) & KNOWN_RIGHTS;
    WireEntry {
        principal: principal(rng),
        flags,
        rights,
    }
}

/// A genuinely accepting export: no header deferral, and every entry is an
/// allow entry whose rights carry no mutation bits, so the policy has nothing
/// to refuse even on the strictest role.
fn owner_and_read_safe_export(rng: &mut SplitMix64) -> Vec<u8> {
    let count = rng.below(5);
    let entries: Vec<WireEntry> = (0..count)
        .map(|_| {
            let mut entry = valid_entry(rng);
            // Allow kind only: a deny entry is irrelevant to a grant policy but
            // would keep the fixture from being a pure read-only grant.
            entry.flags = (entry.flags & !0xf) | 1;
            entry.flags &= KNOWN_ENTRY_FLAGS;
            entry.rights &= !MUTATION_RIGHTS;
            entry
        })
        // A deferring header would make even this refused, so it is never set.
        .collect();
    export(&entries, 0)
}

/// Normalise an export to exactly one structurally valid allow entry, so a
/// caller can corrupt one field and leave every other field well-formed. A
/// malformed export must then be refused for that field alone.
fn one_entry(bytes: &mut Vec<u8>) {
    bytes[36..40].copy_from_slice(&1u32.to_be_bytes());
    bytes.resize(HEADER_BYTES + ENTRY_BYTES, 0);
    // Reserved header bytes stay zero; flags stay clear.
    bytes[40..44].fill(0);
    // A non-zero principal.
    bytes[HEADER_BYTES..HEADER_BYTES + 16].fill(0x11);
    // Allow kind, no extra flags.
    bytes[HEADER_BYTES + 16..HEADER_BYTES + 20].copy_from_slice(&1u32.to_be_bytes());
    // No rights.
    bytes[HEADER_BYTES + 20..HEADER_BYTES + 24].fill(0);
}

fn is_invalid_data(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::InvalidData
}

/// Invariant 1: malformed exports are refused, and never panic.
///
/// Every mutation below is a shape a corrupted or hostile export could take.
/// The assertion is one-directional on purpose: `Err` must be `InvalidData` (a
/// structural refusal), and an `Err` of any other kind would mean the decoder
/// misattributed a format problem.
#[test]
fn seeded_darwin_acl_refuses_malformed_exports_fail_closed() {
    let seed = seed_from_env();
    let cases = cases_from_env(600);
    let mut rng = SplitMix64::new(seed);

    for case in 0..cases {
        let base = owner_and_read_safe_export(&mut rng);
        let shape = rng.below(12);
        let mut bytes = base.clone();
        let description = match shape {
            0 => {
                // A wrong magic.
                bytes[0] ^= 0xff;
                "wrong magic"
            }
            1 => {
                // Dirty reserved bytes.
                bytes[4 + rng.below(32)] = 0x7f;
                "dirty reserved region"
            }
            2 => {
                // An entry count that does not match the payload.
                let count = u32::from_be_bytes(bytes[36..40].try_into().unwrap());
                bytes[36..40].copy_from_slice(&count.wrapping_add(1).to_be_bytes());
                "entry count above the payload"
            }
            3 => {
                // An oversized entry count (past the structural maximum).
                bytes[36..40].copy_from_slice(&(MAX_ENTRIES as u32 + 1).to_be_bytes());
                "entry count above the maximum"
            }
            4 => {
                // An unknown header flag.
                bytes[40..44].copy_from_slice(&(1u32 << 31).to_be_bytes());
                "unknown header flag"
            }
            5 => {
                // A truncated payload.
                bytes.truncate(bytes.len().saturating_sub(1));
                "truncated payload"
            }
            6 => {
                // A trailing byte, so the exact size no longer holds.
                bytes.push(0);
                "trailing byte"
            }
            7 => {
                // An entry with a nil principal.
                one_entry(&mut bytes);
                bytes[HEADER_BYTES..HEADER_BYTES + 16].fill(0);
                "nil principal"
            }
            8 => {
                // An unknown entry flag bit (above the known mask).
                one_entry(&mut bytes);
                let flags = UNKNOWN_ENTRY_FLAG_BIT;
                bytes[HEADER_BYTES + 16..HEADER_BYTES + 20]
                    .copy_from_slice(&(1u32 | flags).to_be_bytes());
                "unknown entry flag"
            }
            9 => {
                // An entry kind nibble that is neither allow (1) nor deny (2).
                one_entry(&mut bytes);
                let excess = rng.below(13) as u32 + 3;
                bytes[HEADER_BYTES + 16..HEADER_BYTES + 20].copy_from_slice(&excess.to_be_bytes());
                "unknown entry kind"
            }
            10 => {
                // A rights bit the format does not define.
                one_entry(&mut bytes);
                bytes[HEADER_BYTES + 20..HEADER_BYTES + 24]
                    .copy_from_slice(&UNKNOWN_RIGHT_BIT.to_be_bytes());
                "unknown rights bit"
            }
            _ => {
                // Inheritance flags with no inheritance target: LIMIT_INHERIT
                // and ONLY_INHERIT mean nothing without FILE/DIRECTORY_INHERIT.
                one_entry(&mut bytes);
                bytes[HEADER_BYTES + 16..HEADER_BYTES + 20]
                    .copy_from_slice(&(1u32 | LIMIT_INHERIT).to_be_bytes());
                "inheritance flag without a target"
            }
        };

        // Every shape above is malformed, so acceptance is always a defect: a
        // decoder that took one would let a fail-open regression pass. This arm
        // therefore panics unconditionally rather than inspecting the snapshot —
        // `security_bytes()` returns the input verbatim, so any assertion about
        // the bytes would be vacuously satisfied by a decoder that accepted them.
        match MacosAclSnapshot::from_export_bytes(&bytes) {
            Err(error) => assert!(
                is_invalid_data(&error),
                "seed={seed:#x} case={case} ({description}): refused with {:?}, not InvalidData",
                error.kind()
            ),
            Ok(snapshot) => panic!(
                "seed={seed:#x} case={case} ({description}): a malformed export was ACCEPTED \
                 ({} entries, {} bytes); the decoder must fail closed",
                snapshot.entry_count(),
                snapshot.security_bytes().len()
            ),
        }
    }
}

/// Invariant 2: arbitrary bytes are a decode result or a refusal, never a
/// crash, and never an accepted export that violates the format.
#[test]
fn seeded_darwin_acl_survives_arbitrary_bytes() {
    let seed = seed_from_env();
    let cases = cases_from_env(400);
    let mut rng = SplitMix64::new(seed);

    for case in 0..cases {
        let len = rng.below(MAX_EXPORT_BYTES + 32);
        let mut bytes = vec![0u8; len];
        for byte in bytes.iter_mut() {
            *byte = (rng.next_u64() & 0xff) as u8;
        }
        // Half the cases keep a plausible header so the entry parser is reached.
        if rng.below(2) == 0 && bytes.len() >= HEADER_BYTES {
            bytes[..4].copy_from_slice(&MAGIC.to_be_bytes());
            bytes[4..36].fill(0);
            let payload_entries = (bytes.len() - HEADER_BYTES) / ENTRY_BYTES;
            let count = rng.below(payload_entries.min(MAX_ENTRIES) + 1);
            bytes[36..40].copy_from_slice(&(count as u32).to_be_bytes());
            bytes[40..44].fill(0);
        }

        match MacosAclSnapshot::from_export_bytes(&bytes) {
            Ok(snapshot) => {
                assert_eq!(
                    snapshot.security_bytes(),
                    bytes.as_slice(),
                    "seed={seed:#x} case={case}: an accepted export must keep its exact bytes"
                );
                assert_eq!(
                    snapshot.is_present(),
                    !bytes.is_empty(),
                    "seed={seed:#x} case={case}: presence must follow the byte length"
                );
                assert!(
                    snapshot.security_bytes().len() <= MAX_EXPORT_BYTES,
                    "seed={seed:#x} case={case}: accepted an export above the byte maximum"
                );
            }
            Err(error) => assert!(
                is_invalid_data(&error),
                "seed={seed:#x} case={case}: refused with {:?}, not InvalidData",
                error.kind()
            ),
        }
    }
}

/// Invariant 3: an accepted export is deterministic — the same bytes yield the
/// same facts every time, which is what makes the bytes usable as a
/// fingerprint.
#[test]
fn seeded_darwin_acl_decode_is_deterministic() {
    let seed = seed_from_env();
    let cases = cases_from_env(400);
    let mut rng = SplitMix64::new(seed);

    for case in 0..cases {
        let bytes = owner_and_read_safe_export(&mut rng);
        let first = MacosAclSnapshot::from_export_bytes(&bytes).unwrap_or_else(|error| {
            panic!("seed={seed:#x} case={case}: a valid export was refused: {error}")
        });
        let second = MacosAclSnapshot::from_export_bytes(&bytes).unwrap_or_else(|error| {
            panic!("seed={seed:#x} case={case}: re-decoding the same bytes failed: {error}")
        });
        assert_eq!(
            first, second,
            "seed={seed:#x} case={case}: decoding the same bytes twice differed"
        );
        assert_eq!(
            first.security_bytes(),
            bytes.as_slice(),
            "seed={seed:#x} case={case}: the accepted bytes must be kept verbatim"
        );
        assert_eq!(
            first.entry_count(),
            (bytes.len() - HEADER_BYTES) / ENTRY_BYTES,
            "seed={seed:#x} case={case}: entry count must follow the payload size"
        );
    }
}

/// Invariant 4: the policy never accepts foreign mutation, and never claims to
/// have verified principals it cannot resolve.
///
/// A deferring header refuses at once. A read-only ACL needs no principal
/// lookup at all — it cannot grant foreign mutation, so it is accepted on every
/// platform. An ACL that *does* carry a mutation grant must resolve the trusted
/// principals, which off macOS is impossible: the refusal must be `Unsupported`
/// rather than a silent pass, which is the fail-closed direction.
#[test]
fn seeded_darwin_acl_policy_is_fail_closed() {
    let seed = seed_from_env();
    let cases = cases_from_env(200);
    let mut rng = SplitMix64::new(seed);

    for case in 0..cases {
        // A deferring header refuses at once, whatever the entries hold.
        let mut entries = Vec::new();
        let count = rng.below(4);
        for _ in 0..count {
            entries.push(valid_entry(&mut rng));
        }
        let deferring = export(&entries, DEFER_INHERIT);
        let snapshot = MacosAclSnapshot::from_export_bytes(&deferring).unwrap_or_else(|error| {
            panic!("seed={seed:#x} case={case}: a deferring header is structurally valid: {error}")
        });
        let refused = snapshot.validate_role(MacosAclRole::RootShared);
        assert!(
            refused.is_err(),
            "seed={seed:#x} case={case}: deferred inheritance must be refused, got {refused:?}"
        );

        // A read-only, non-deferring export cannot grant foreign mutation, so it
        // is accepted without resolving any principal on any platform.
        let safe = owner_and_read_safe_export(&mut rng);
        let snapshot = MacosAclSnapshot::from_export_bytes(&safe).unwrap_or_else(|error| {
            panic!("seed={seed:#x} case={case}: a read-safe export is valid: {error}")
        });
        assert_eq!(
            snapshot.validate_role(MacosAclRole::RootShared).ok(),
            Some(()),
            "seed={seed:#x} case={case}: a read-only ACL grants no mutation and must be accepted"
        );

        // An allow entry with a mutation grant forces the principal check.
        let mut granting = Vec::new();
        let count = 1 + rng.below(3);
        for _ in 0..count {
            granting.push(WireEntry {
                principal: principal(&mut rng),
                flags: 1,
                rights: MUTATION_RIGHTS,
            });
        }
        let granting_bytes = export(&granting, 0);
        let snapshot =
            MacosAclSnapshot::from_export_bytes(&granting_bytes).unwrap_or_else(|error| {
                panic!(
                    "seed={seed:#x} case={case}: a mutation grant is structurally valid: {error}"
                )
            });
        match snapshot.validate_role(MacosAclRole::RootShared) {
            #[cfg(not(target_os = "macos"))]
            Err(error) => assert_eq!(
                error.kind(),
                io::ErrorKind::Unsupported,
                "seed={seed:#x} case={case}: off macOS an unverifiable mutation grant must refuse as Unsupported"
            ),
            // On macOS the principals resolve, and a random UUID is neither root
            // nor this user, so the foreign grant is refused.
            #[cfg(target_os = "macos")]
            Err(_) => {}
            Ok(()) => panic!("seed={seed:#x} case={case}: a foreign mutation grant was accepted"),
        }
    }

    // An empty export is an explicit absence, not a failure, on every platform.
    assert!(
        !MacosAclSnapshot::from_export_bytes(&[])
            .expect("empty bytes are an explicit absence")
            .is_present()
    );
}
