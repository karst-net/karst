// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Reading one DACL entry as bytes: does it grant anything to a broad
//! principal? Pure parsing, no Win32 calls, so it builds and its tests run
//! on every target (`lib.rs` compiles it under `cfg(any(windows, test))`),
//! not only on the one Windows CI job — [`crate::sys_windows`] does the FFI
//! to hand each ACE's bytes here.
//!
//! The layouts are winnt.h's: every ACE starts with an `ACE_HEADER`
//! (`AceType: u8`, `AceFlags: u8`, `AceSize: u16`), then an access mask
//! (`u32`). After that, the plain and callback allow types put the SID
//! straight after the mask; the object and callback-object allow types put
//! a `Flags: u32` there, then up to two GUIDs (each present only if its
//! flag bit is set), then the SID. Callback ACEs carry application data
//! after the SID, which grants nothing on its own and is not read.
//!
//! The verdict fails closed: an ACE type this module does not know, or one
//! too short for the layout its type claims, counts as a broad grant. A
//! false "not restricted" costs an operator a confusing refusal to start;
//! a false "restricted" leaves a secret file readable by other accounts.

/// `ACCESS_ALLOWED_ACE_TYPE`.
const ALLOWED: u8 = 0x0;
/// `ACCESS_DENIED_ACE_TYPE`.
const DENIED: u8 = 0x1;
/// `SYSTEM_AUDIT_ACE_TYPE`.
const AUDIT: u8 = 0x2;
/// `SYSTEM_ALARM_ACE_TYPE`.
const ALARM: u8 = 0x3;
/// `ACCESS_ALLOWED_COMPOUND_ACE_TYPE` — reserved and never produced by
/// Windows, so not parsed. Falls to the fail-closed arm with any other
/// unknown type.
#[cfg(test)]
const ALLOWED_COMPOUND: u8 = 0x4;
/// `ACCESS_ALLOWED_OBJECT_ACE_TYPE`.
const ALLOWED_OBJECT: u8 = 0x5;
/// `ACCESS_DENIED_OBJECT_ACE_TYPE`.
const DENIED_OBJECT: u8 = 0x6;
/// `SYSTEM_AUDIT_OBJECT_ACE_TYPE`.
const AUDIT_OBJECT: u8 = 0x7;
/// `SYSTEM_ALARM_OBJECT_ACE_TYPE`.
const ALARM_OBJECT: u8 = 0x8;
/// `ACCESS_ALLOWED_CALLBACK_ACE_TYPE`.
const ALLOWED_CALLBACK: u8 = 0x9;
/// `ACCESS_DENIED_CALLBACK_ACE_TYPE`.
const DENIED_CALLBACK: u8 = 0xA;
/// `ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE`.
const ALLOWED_CALLBACK_OBJECT: u8 = 0xB;
/// `ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE`.
const DENIED_CALLBACK_OBJECT: u8 = 0xC;
/// `SYSTEM_AUDIT_CALLBACK_ACE_TYPE`.
const AUDIT_CALLBACK: u8 = 0xD;
/// `SYSTEM_ALARM_CALLBACK_ACE_TYPE`.
const ALARM_CALLBACK: u8 = 0xE;
/// `SYSTEM_AUDIT_CALLBACK_OBJECT_ACE_TYPE`.
const AUDIT_CALLBACK_OBJECT: u8 = 0xF;
/// `SYSTEM_ALARM_CALLBACK_OBJECT_ACE_TYPE`.
const ALARM_CALLBACK_OBJECT: u8 = 0x10;
/// `SYSTEM_MANDATORY_LABEL_ACE_TYPE`.
const MANDATORY_LABEL: u8 = 0x11;
/// `SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE`.
const RESOURCE_ATTRIBUTE: u8 = 0x12;
/// `SYSTEM_SCOPED_POLICY_ID_ACE_TYPE`.
const SCOPED_POLICY_ID: u8 = 0x13;
/// `SYSTEM_PROCESS_TRUST_LABEL_ACE_TYPE`.
const PROCESS_TRUST_LABEL: u8 = 0x14;
/// `SYSTEM_ACCESS_FILTER_ACE_TYPE`.
const ACCESS_FILTER: u8 = 0x15;

/// `ACE_OBJECT_TYPE_PRESENT`: an `ObjectType` GUID follows `Flags`.
const OBJECT_TYPE_PRESENT: u32 = 0x1;
/// `ACE_INHERITED_OBJECT_TYPE_PRESENT`: an `InheritedObjectType` GUID
/// follows (after `ObjectType`, if that is present too).
const INHERITED_OBJECT_TYPE_PRESENT: u32 = 0x2;

/// Header (4 bytes) plus access mask (4 bytes).
const MASK_END: usize = 8;
/// Size of one GUID in an object ACE.
const GUID_LEN: usize = 16;

/// `SECURITY_NT_AUTHORITY`, the identifier authority of the `S-1-5-…` SIDs.
const NT: u64 = 5;
/// `SECURITY_NT_NON_UNIQUE` (`S-1-5-21-…`): the prefix of every machine-
/// and domain-relative account and group SID.
const NT_NON_UNIQUE: u32 = 21;
/// `SECURITY_BUILTIN_DOMAIN_RID` (`S-1-5-32-…`): the `BUILTIN` groups.
const BUILTIN: u32 = 32;

/// Whether `ace` (one whole ACE, `AceSize` bytes, as it sits in a DACL)
/// grants any access to a principal [`is_broad`] names — or cannot be
/// read well enough to say it does not.
///
/// Deny, audit, alarm and the SACL-only types (mandatory label, resource
/// attribute, scoped policy, trust label, access filter) grant nothing by
/// themselves and answer `false`. An allow entry with an empty mask grants
/// nothing either.
pub(crate) fn grants_broad_access(ace: &[u8]) -> bool {
    let Some(&ace_type) = ace.first() else {
        return true;
    };
    let sid_start = match ace_type {
        ALLOWED | ALLOWED_CALLBACK => MASK_END,
        ALLOWED_OBJECT | ALLOWED_CALLBACK_OBJECT => match object_sid_start(ace) {
            Some(start) => start,
            None => return true,
        },
        DENIED
        | DENIED_OBJECT
        | DENIED_CALLBACK
        | DENIED_CALLBACK_OBJECT
        | AUDIT
        | ALARM
        | AUDIT_OBJECT
        | ALARM_OBJECT
        | AUDIT_CALLBACK
        | ALARM_CALLBACK
        | AUDIT_CALLBACK_OBJECT
        | ALARM_CALLBACK_OBJECT
        | MANDATORY_LABEL
        | RESOURCE_ATTRIBUTE
        | SCOPED_POLICY_ID
        | PROCESS_TRUST_LABEL
        | ACCESS_FILTER => {
            return false;
        }
        // Compound (reserved) and anything newer than this module.
        _ => return true,
    };
    let Some(mask) = read_u32(ace, 4) else {
        return true;
    };
    if mask == 0 {
        return false;
    }
    match ace.get(sid_start..).and_then(parse_sid) {
        Some((authority, subs)) => is_broad(authority, &subs),
        None => true,
    }
}

/// Where the SID starts in an object or callback-object ACE: after the
/// mask, the `Flags` word, and each GUID its flags say is present.
fn object_sid_start(ace: &[u8]) -> Option<usize> {
    let flags = read_u32(ace, MASK_END)?;
    let mut start = MASK_END + 4;
    if flags & OBJECT_TYPE_PRESENT != 0 {
        start += GUID_LEN;
    }
    if flags & INHERITED_OBJECT_TYPE_PRESENT != 0 {
        start += GUID_LEN;
    }
    Some(start)
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let word = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(word.try_into().ok()?))
}

/// A SID's identifier authority and sub-authorities, from its binary form:
/// `Revision: u8` (always 1), `SubAuthorityCount: u8`, a 6-byte big-endian
/// authority, then that many little-endian `u32`s. `None` if `bytes` is
/// shorter than the count says, or the revision is not 1.
fn parse_sid(bytes: &[u8]) -> Option<(u64, Vec<u32>)> {
    let (&revision, rest) = bytes.split_first()?;
    let (&count, rest) = rest.split_first()?;
    if revision != 1 {
        return None;
    }
    let authority = rest
        .get(..6)?
        .iter()
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    let subs = rest.get(6..6 + 4 * usize::from(count))?;
    let subs = subs
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    Some((authority, subs))
}

/// The identities a default or careless Windows ACL grants access to: any
/// that stand for "a lot of accounts", rather than one named account or
/// the administrators this crate's own ACL names. The Windows counterpart
/// to Unix's `mode & 0o077 != 0`: a grant to *one specific other* account
/// is out of scope here for the same reason Unix's 9-bit mode does not
/// distinguish one extra named grant from another (POSIX ACLs are not
/// checked there either).
///
/// - `S-1-1-0` Everyone; `S-1-2-0` LOCAL; `S-1-2-1` CONSOLE LOGON.
/// - `S-1-5-1` Dialup, `-2` Network, `-3` Batch, `-4` Interactive,
///   `-6` Service, `-7` Anonymous Logon, `-11` Authenticated Users,
///   `-13` Terminal Server User, `-14` Remote Interactive Logon,
///   `-15` This Organization, `-17` IUSR, `-1000` Other Organization.
/// - `S-1-5-32-545` Users, `-546` Guests, `-555` Remote Desktop Users,
///   `-568` `IIS_IUSRS`.
/// - `S-1-5-21-<machine or domain>-501` the Guest account, `-513` Domain
///   Users (on a workgroup machine, the "None" group every local account is
///   in), `-514` Domain Guests, `-515` Domain Computers.
/// - `S-1-15-2-1` ALL APPLICATION PACKAGES, `S-1-15-2-2` ALL RESTRICTED
///   APPLICATION PACKAGES.
fn is_broad(authority: u64, subs: &[u32]) -> bool {
    matches!(
        (authority, subs),
        (1, [0])
            | (2, [0 | 1])
            | (15, [2, 1 | 2])
            | (
                NT,
                [1 | 2 | 3 | 4 | 6 | 7 | 11 | 13 | 14 | 15 | 17 | 1000]
                    | [BUILTIN, 545 | 546 | 555 | 568]
                    | [NT_NON_UNIQUE, _, _, _, 501 | 513 | 514 | 515]
            )
    )
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{
        grants_broad_access, ALLOWED, ALLOWED_CALLBACK, ALLOWED_CALLBACK_OBJECT, ALLOWED_COMPOUND,
        ALLOWED_OBJECT, AUDIT, DENIED, DENIED_CALLBACK, DENIED_OBJECT,
        INHERITED_OBJECT_TYPE_PRESENT, MANDATORY_LABEL, OBJECT_TYPE_PRESENT,
    };

    /// `FILE_GENERIC_READ`, a typical non-zero mask.
    const READ: u32 = 0x0012_0089;

    /// A SID's binary form from its authority and sub-authorities.
    fn sid(authority: u64, subs: &[u32]) -> Vec<u8> {
        let mut out = vec![1, u8::try_from(subs.len()).unwrap_or(u8::MAX)];
        out.extend_from_slice(&authority.to_be_bytes()[2..]);
        for s in subs {
            out.extend_from_slice(&s.to_le_bytes());
        }
        out
    }

    /// An ACE of `ace_type` with `body` (everything after the mask) and a
    /// correct `AceSize`.
    fn ace(ace_type: u8, mask: u32, body: &[u8]) -> Vec<u8> {
        let size = u16::try_from(8 + body.len()).unwrap_or(u16::MAX);
        let mut out = vec![ace_type, 0];
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&mask.to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    /// An object-shaped ACE body: `Flags`, the GUIDs its flags name, the
    /// SID.
    fn object_body(flags: u32, sid: &[u8]) -> Vec<u8> {
        let mut out = flags.to_le_bytes().to_vec();
        if flags & OBJECT_TYPE_PRESENT != 0 {
            out.extend_from_slice(&[0xAA; 16]);
        }
        if flags & INHERITED_OBJECT_TYPE_PRESENT != 0 {
            out.extend_from_slice(&[0xBB; 16]);
        }
        out.extend_from_slice(sid);
        out
    }

    fn everyone() -> Vec<u8> {
        sid(1, &[0])
    }

    fn guests() -> Vec<u8> {
        sid(5, &[32, 546])
    }

    fn administrators() -> Vec<u8> {
        sid(5, &[32, 544])
    }

    fn system() -> Vec<u8> {
        sid(5, &[18])
    }

    #[test]
    fn a_plain_allow_to_everyone_is_broad() {
        assert!(grants_broad_access(&ace(ALLOWED, READ, &everyone())));
    }

    #[test]
    fn a_plain_allow_to_administrators_or_system_is_not_broad() {
        assert!(!grants_broad_access(&ace(ALLOWED, READ, &administrators())));
        assert!(!grants_broad_access(&ace(ALLOWED, READ, &system())));
    }

    #[test]
    fn a_plain_allow_with_an_empty_mask_grants_nothing() {
        assert!(!grants_broad_access(&ace(ALLOWED, 0, &everyone())));
    }

    /// The review finding: these three allow types were skipped entirely.
    #[test]
    fn a_callback_allow_to_a_broad_principal_is_broad() {
        let mut body = guests();
        // Conditional-expression application data after the SID.
        body.extend_from_slice(b"artx\x00\x00\x00\x00");
        assert!(grants_broad_access(&ace(ALLOWED_CALLBACK, READ, &body)));
        assert!(!grants_broad_access(&ace(
            ALLOWED_CALLBACK,
            READ,
            &administrators()
        )));
    }

    #[test]
    fn an_object_allow_finds_its_sid_past_each_guid_combination() {
        for kind in [ALLOWED_OBJECT, ALLOWED_CALLBACK_OBJECT] {
            for flags in [
                0,
                OBJECT_TYPE_PRESENT,
                INHERITED_OBJECT_TYPE_PRESENT,
                OBJECT_TYPE_PRESENT | INHERITED_OBJECT_TYPE_PRESENT,
            ] {
                assert!(
                    grants_broad_access(&ace(kind, READ, &object_body(flags, &everyone()))),
                    "type {kind:#x} flags {flags:#x} to Everyone must be broad"
                );
                assert!(
                    !grants_broad_access(&ace(kind, READ, &object_body(flags, &system()))),
                    "type {kind:#x} flags {flags:#x} to SYSTEM must not be broad"
                );
            }
        }
    }

    #[test]
    fn deny_and_audit_entries_grant_nothing() {
        for kind in [DENIED, DENIED_CALLBACK, AUDIT, MANDATORY_LABEL] {
            assert!(!grants_broad_access(&ace(kind, READ, &everyone())));
        }
        assert!(!grants_broad_access(&ace(
            DENIED_OBJECT,
            READ,
            &object_body(0, &everyone())
        )));
    }

    #[test]
    fn every_listed_broad_principal_is_broad() {
        let broad: &[(u64, &[u32])] = &[
            (1, &[0]),
            (2, &[0]),
            (2, &[1]),
            (5, &[1]),
            (5, &[2]),
            (5, &[3]),
            (5, &[4]),
            (5, &[6]),
            (5, &[7]),
            (5, &[11]),
            (5, &[13]),
            (5, &[14]),
            (5, &[15]),
            (5, &[17]),
            (5, &[1000]),
            (5, &[32, 545]),
            (5, &[32, 546]),
            (5, &[32, 555]),
            (5, &[32, 568]),
            (5, &[21, 1, 2, 3, 501]),
            (5, &[21, 1, 2, 3, 513]),
            (5, &[21, 1, 2, 3, 514]),
            (5, &[21, 1, 2, 3, 515]),
            (15, &[2, 1]),
            (15, &[2, 2]),
        ];
        for (authority, subs) in broad {
            assert!(
                grants_broad_access(&ace(ALLOWED, READ, &sid(*authority, subs))),
                "S-1-{authority}-{subs:?} must be broad"
            );
        }
    }

    #[test]
    fn named_accounts_and_admin_groups_are_not_broad() {
        let narrow: &[(u64, &[u32])] = &[
            (5, &[18]),                // LocalSystem
            (5, &[19]),                // LocalService
            (5, &[20]),                // NetworkService
            (5, &[32, 544]),           // Administrators
            (3, &[0]),                 // CREATOR OWNER
            (5, &[21, 1, 2, 3, 500]),  // the Administrator account
            (5, &[21, 1, 2, 3, 512]),  // Domain Admins
            (5, &[21, 1, 2, 3, 1001]), // one named user
            (5, &[21, 1, 2, 501]),     // wrong shape for a Guest account
            (5, &[80, 1, 2, 3, 4, 5]), // a service SID
        ];
        for (authority, subs) in narrow {
            assert!(
                !grants_broad_access(&ace(ALLOWED, READ, &sid(*authority, subs))),
                "S-1-{authority}-{subs:?} must not be broad"
            );
        }
    }

    #[test]
    fn unknown_and_compound_types_fail_closed() {
        assert!(grants_broad_access(&ace(ALLOWED_COMPOUND, READ, &system())));
        assert!(grants_broad_access(&ace(0x30, READ, &system())));
    }

    #[test]
    fn a_truncated_entry_fails_closed() {
        let whole = ace(ALLOWED, READ, &system());
        for len in 0..whole.len() {
            assert!(
                grants_broad_access(&whole[..len]),
                "a {len}-byte prefix must not read as restricted"
            );
        }
        let object = ace(
            ALLOWED_OBJECT,
            READ,
            &object_body(OBJECT_TYPE_PRESENT, &system()),
        );
        assert!(grants_broad_access(&object[..object.len() - 1]));
    }

    #[test]
    fn a_sid_with_a_bad_revision_fails_closed() {
        let mut bad = system();
        bad[0] = 2;
        assert!(grants_broad_access(&ace(ALLOWED, READ, &bad)));
    }
}
