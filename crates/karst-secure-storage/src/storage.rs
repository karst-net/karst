// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Safe surface over [`crate::sys_windows`], shaped for
//! `bins/karstd/src/exit_node.rs`'s two needs: a directory only
//! Administrators and `LocalSystem` can enter, and a file only they can
//! read — the Windows counterpart to that module's `0700`/`0600` POSIX
//! permissions.

use std::io::{self, Write};
use std::path::Path;

use windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;

use crate::sys_windows::{self, OwnedHandle, SecurityDescriptor};

/// `LocalSystem` and the Builtin Administrators group; no one else is
/// named, which for a non-null DACL means no one else has access. The same
/// SDDL `karst_ipc`'s admin-only pipe uses, for the same reason: this is
/// what "administrative access" (plan §5's "Administrators and SYSTEM
/// only") means as a Windows ACL.
const ADMIN_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)";

/// Create `path` as a directory restricted to Administrators and
/// `LocalSystem`, with the ACL applied from the moment it exists — no
/// window, however brief, during which a looser default applies.
///
/// **Only `path` itself, not its ancestors.** Unlike
/// `std::fs::create_dir_all`, this creates exactly one directory; the state
/// this guards (`bins/karstd/src/exit_node.rs`) needs only its own
/// directory locked down, not `%ProgramData%\Karst` above it, so callers
/// create ancestors with the ordinary unrestricted `create_dir_all` first
/// and call this only for the directory that actually needs the ACL.
///
/// Idempotent: an existing directory at `path` is not an error, matching
/// `create_dir_all`'s own tolerance (and, like it, an existing *file* at
/// `path` still is) — though note this does **not** verify
/// an already-existing directory carries this ACL, only that a freshly
/// created one does.
///
/// # Errors
/// An [`io::Error`] from the last Win32 error, for any failure other than
/// a directory already existing at `path` — including something other
/// than a directory already being there.
pub fn create_secure_dir(path: &Path) -> io::Result<()> {
    let name = sys_windows::wide_z(&path.to_string_lossy());
    let security = SecurityDescriptor::from_sddl(ADMIN_SDDL)?;
    match sys_windows::create_directory(&name, &security) {
        Ok(()) => Ok(()),
        // `CreateDirectoryW` reports `ERROR_ALREADY_EXISTS` for any entry
        // at `path`, a file included. Only a directory is the idempotent
        // case; a file in the way is an error, as `create_dir_all` makes it.
        Err(e) if e.raw_os_error() == Some(i32_of(ERROR_ALREADY_EXISTS)) && path.is_dir() => Ok(()),
        Err(e) => Err(e),
    }
}

/// A newly created file restricted to Administrators and `LocalSystem`,
/// with the ACL applied from the moment it exists.
#[derive(Debug)]
pub struct SecureFile(OwnedHandle);

impl SecureFile {
    /// Create `path` exclusively (failing if it already exists — the same
    /// `O_EXCL`-shaped contract `OpenOptions::create_new` gives on Unix, so
    /// the atomic-rename-into-place pattern
    /// `bins/karstd/src/exit_node.rs::Selection::select` uses works
    /// identically on both platforms).
    ///
    /// # Errors
    /// An [`io::Error`] from the last Win32 error, `ERROR_FILE_EXISTS`
    /// included.
    pub fn create_new(path: &Path) -> io::Result<Self> {
        let name = sys_windows::wide_z(&path.to_string_lossy());
        let security = SecurityDescriptor::from_sddl(ADMIN_SDDL)?;
        let handle = sys_windows::create_file_exclusive(&name, &security)?;
        Ok(Self(handle))
    }

    /// Flush to stable storage — `std::fs::File::sync_all`'s counterpart,
    /// named identically so call sites read the same on both platforms.
    ///
    /// # Errors
    /// An [`io::Error`] from the last Win32 error.
    pub fn sync_all(&self) -> io::Result<()> {
        sys_windows::flush(&self.0)
    }
}

impl Write for SecureFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        sys_windows::write(&self.0, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        // `Write::flush` is about a buffered layer above the OS, which
        // there is none of here — every `write` already reaches Windows
        // directly. Durability past that is `SecureFile::sync_all`, the
        // same split `std::fs::File` draws between the two.
        Ok(())
    }
}

/// Whether `path`'s ACL restricts it to its owner and administrators — the
/// Windows counterpart to Unix's `mode & 0o077 == 0` check
/// (`bins/karstd/src/config.rs`'s and `bins/karstd/src/control.rs`'s own
/// `check_permissions`, which this exists to give a real implementation to
/// instead of their Windows no-op stub).
///
/// Unlike [`SecureFile`], which only ever verifies a file *this process*
/// just created, this reads back whatever ACL a file already has —
/// including one an operator hand-placed (`karstd genkey`'s output is never
/// written to disk by `karstd` itself; an operator always redirects it
/// there), which is the case Unix's mode check also has to cover and the
/// reason a creation-time-only guarantee is not enough here either.
///
/// # Errors
/// An [`io::Error`] from the last Win32 error if the file's security
/// descriptor cannot be read.
pub fn is_restricted(path: &Path) -> io::Result<bool> {
    let name = sys_windows::wide_z(&path.to_string_lossy());
    sys_windows::dacl_is_broadly_accessible(&name).map(|broad| !broad)
}

/// `ERROR_ALREADY_EXISTS`'s `u32` as the `i32` `raw_os_error()` returns,
/// saturating rather than wrapping — this specific code is far below
/// `i32::MAX`, so the cast is exact in practice; a named function documents
/// that rather than a bare `as`.
fn i32_of(code: u32) -> i32 {
    i32::try_from(code).unwrap_or(i32::MAX)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use super::{is_restricted, sys_windows, SecurityDescriptor, ADMIN_SDDL};

    fn scratch_dir(case: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "karst-secure-storage-unit-{case}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    /// Create `name` in a fresh scratch directory with exactly `sddl` as its
    /// security descriptor — fixtures `icacls` cannot build, made with the
    /// same creation call `SecureFile` uses.
    fn file_with_sddl(case: &str, sddl: &str) -> PathBuf {
        let path = scratch_dir(case).join("state");
        let security = SecurityDescriptor::from_sddl(sddl).expect("parse SDDL");
        let name = sys_windows::wide_z(&path.to_string_lossy());
        drop(sys_windows::create_file_exclusive(&name, &security).expect("create"));
        path
    }

    /// No DACL at all is Windows' "anyone may do anything" — Unix mode
    /// `0777`'s counterpart, and the one case `dacl_is_broadly_accessible`
    /// answers before looking at a single entry. Protected (`P`), so the
    /// scratch directory's inheritable entries cannot fill it in.
    #[test]
    fn a_file_with_no_dacl_is_not_restricted() {
        let path = file_with_sddl("null-dacl", "D:PNO_ACCESS_CONTROL");
        assert!(
            !is_restricted(&path).expect("read ACL"),
            "a file with no DACL must not report as restricted"
        );
    }

    /// The opposite extreme: a present but empty DACL grants nothing to
    /// anyone (the owner can still read it back), so it is restricted.
    #[test]
    fn a_file_with_an_empty_dacl_is_restricted() {
        let path = file_with_sddl("empty-dacl", "D:P");
        assert!(
            is_restricted(&path).expect("read ACL"),
            "a file whose DACL grants nothing must report as restricted"
        );
    }

    /// The review finding this guards: only plain allow entries used to
    /// be read, so object, callback and callback-object allows to a broad
    /// principal passed as restricted. Checked on in-memory descriptors,
    /// because a file system need not store every ACE type.
    #[test]
    fn every_allow_ace_type_to_a_broad_principal_is_broad() {
        for sddl in [
            "D:P(A;;FR;;;WD)",
            "D:P(OA;;FR;;;WD)",
            "D:P(OA;;FR;bf967aba-0de6-11d0-a285-00aa003049e2;;WD)",
            "D:P(OA;;FR;bf967aba-0de6-11d0-a285-00aa003049e2;bf967a86-0de6-11d0-a285-00aa003049e2;WD)",
            "D:P(XA;;FR;;;WD;(Member_of {SID(BA)}))",
            "D:P(ZA;;FR;bf967aba-0de6-11d0-a285-00aa003049e2;;WD;(Member_of {SID(BA)}))",
            "D:P(A;;GA;;;SY)(XA;;FR;;;BG;(Member_of {SID(BA)}))",
        ] {
            let sd = SecurityDescriptor::from_sddl(sddl).expect("parse SDDL");
            assert!(
                sd.dacl_is_broadly_accessible().expect("walk DACL"),
                "{sddl} must count as broadly accessible"
            );
        }
    }

    /// The same entry types naming only SYSTEM and Administrators, or
    /// denying a broad principal, stay restricted — so the check above is
    /// not just "any non-plain entry fails".
    #[test]
    fn allow_aces_to_admins_and_deny_aces_stay_restricted() {
        for sddl in [
            ADMIN_SDDL,
            "D:P(OA;;FR;bf967aba-0de6-11d0-a285-00aa003049e2;;SY)",
            "D:P(XA;;FR;;;BA;(Member_of {SID(BA)}))",
            "D:P(ZA;;FR;bf967aba-0de6-11d0-a285-00aa003049e2;;SY;(Member_of {SID(BA)}))",
            "D:P(D;;FA;;;WD)(A;;GA;;;SY)",
            "D:P(OD;;FA;;;WD)(A;;GA;;;BA)",
            "D:P(XD;;FA;;;BG;(Member_of {SID(BA)}))(A;;GA;;;SY)",
        ] {
            let sd = SecurityDescriptor::from_sddl(sddl).expect("parse SDDL");
            assert!(
                !sd.dacl_is_broadly_accessible().expect("walk DACL"),
                "{sddl} must count as restricted"
            );
        }
    }

    /// Principals beyond the three the check used to know: Guests,
    /// Anonymous Logon, Interactive, Network, Service, ALL APPLICATION
    /// PACKAGES — on real files, the way `is_restricted` reads them.
    #[test]
    fn a_grant_to_guests_or_another_broad_group_is_not_restricted() {
        for (case, alias) in [
            ("guests", "BG"),
            ("anonymous", "AN"),
            ("interactive", "IU"),
            ("network", "NU"),
            ("service", "SU"),
            ("app-packages", "AC"),
        ] {
            let path = file_with_sddl(case, &format!("D:P(A;;GA;;;SY)(A;;FR;;;{alias})"));
            assert!(
                !is_restricted(&path).expect("read ACL"),
                "a file readable by {alias} must not report as restricted"
            );
        }
    }

    #[test]
    fn the_admin_sddl_parses() {
        SecurityDescriptor::from_sddl(ADMIN_SDDL).expect("admin SDDL");
    }

    #[test]
    fn a_malformed_sddl_is_an_error() {
        assert!(SecurityDescriptor::from_sddl("D:(A;;GA;;;not-a-sid)").is_err());
        assert!(SecurityDescriptor::from_sddl("not sddl at all").is_err());
    }

    #[test]
    fn wide_z_is_nul_terminated_utf16() {
        assert_eq!(sys_windows::wide_z(""), [0]);
        assert_eq!(sys_windows::wide_z("C:\\a"), [0x43, 0x3A, 0x5C, 0x61, 0]);
        assert_eq!(sys_windows::wide_z("\u{1F600}"), [0xD83D, 0xDE00, 0]);
    }
}
