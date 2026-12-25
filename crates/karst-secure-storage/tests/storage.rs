// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Tests against **real files and directories**, on the actual
//! `windows-latest` CI runner (`.github/workflows/ci.yml`'s `windows-core`
//! job) — this crate is only ever cross-checked from a machine with no
//! Windows to run it on, so this is what actually exercises it. No
//! Administrator privilege is needed: creating a file or directory with a
//! security descriptor is an ordinary user operation, the ACL just says who
//! else may open it afterward.

#![cfg(windows)]
#![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

use std::io::Write as _;
use std::path::{Path, PathBuf};

use karst_secure_storage::{create_secure_dir, is_restricted, SecureFile};

/// A distinct path per test, so a slow CI runner cannot collide between
/// them — mirrors `karst-ipc/tests/pipe.rs`'s per-instance names for the
/// same reason.
fn scratch_dir(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "karst-secure-storage-test-{case}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn a_secure_dir_is_created_and_usable() {
    let dir = scratch_dir("dir");
    create_secure_dir(&dir).expect("create");
    assert!(dir.is_dir());

    // A directory this process just created should also be one it can
    // write into — the ACL must include this process's own identity
    // (LocalSystem or an Administrator, whichever is running the test),
    // not lock it out of what it made.
    std::fs::write(dir.join("probe"), b"ok").expect("write inside secured dir");
}

/// Idempotent, like `create_dir_all` — a second `karstd` start after a
/// clean shutdown must not fail just because the directory is already
/// there.
#[test]
fn creating_an_existing_secure_dir_again_is_not_an_error() {
    let dir = scratch_dir("dir-twice");
    create_secure_dir(&dir).expect("first create");
    create_secure_dir(&dir).expect("second create must not fail");
}

#[test]
fn a_secure_file_round_trips_its_content() {
    let dir = scratch_dir("file");
    create_secure_dir(&dir).expect("create dir");
    let path = dir.join("state");

    let mut file = SecureFile::create_new(&path).expect("create file");
    file.write_all(b"exit-eu\n").expect("write");
    file.sync_all().expect("sync");
    drop(file);

    let got = std::fs::read_to_string(&path).expect("read back");
    assert_eq!(got, "exit-eu\n");
}

/// `bins/karstd/src/exit_node.rs::Selection::select` renames its temporary
/// file into place *before* dropping the `SecureFile` handle it wrote
/// through (the handle only goes out of scope when the enclosing closure
/// returns, after the rename). On Unix that is unremarkable; on Windows it
/// needs `FILE_SHARE_DELETE` in `create_file_exclusive`'s share mode, or the
/// rename's own internal open fails with `ERROR_SHARING_VIOLATION` — a real
/// failure only real `windows-latest` CI caught, the first time
/// `exit_node`'s own test ran there.
#[test]
fn a_secure_file_can_be_renamed_while_still_open() {
    let dir = scratch_dir("rename-open");
    create_secure_dir(&dir).expect("create dir");
    let temporary = dir.join("state.tmp");
    let target = dir.join("state");

    let mut file = SecureFile::create_new(&temporary).expect("create");
    file.write_all(b"exit-eu\n").expect("write");
    file.sync_all().expect("sync");
    std::fs::rename(&temporary, &target).expect("rename while still open");
    drop(file);

    let got = std::fs::read_to_string(&target).expect("read back");
    assert_eq!(got, "exit-eu\n");
}

/// `CREATE_NEW`'s whole point: `bins/karstd/src/exit_node.rs::Selection::select`
/// relies on this failing so its temporary-file-then-rename pattern can
/// never silently overwrite a file it didn't create itself.
#[test]
fn creating_an_existing_secure_file_again_fails() {
    let dir = scratch_dir("file-twice");
    create_secure_dir(&dir).expect("create dir");
    let path = dir.join("state");

    drop(SecureFile::create_new(&path).expect("first create"));
    assert!(
        SecureFile::create_new(&path).is_err(),
        "a second exclusive create over an existing file must fail"
    );
}

/// `is_restricted` is what `bins/karstd/src/config.rs`'s and
/// `bins/karstd/src/control.rs`'s `check_permissions` fall back to on
/// Windows, so a file this crate itself locked down at creation is the
/// baseline it must agree with: `SecureFile`'s Administrators/`LocalSystem`
/// SDDL grants nothing to Everyone, Authenticated Users, or the local Users
/// group.
#[test]
fn a_secure_file_reports_as_restricted() {
    let dir = scratch_dir("restricted");
    create_secure_dir(&dir).expect("create dir");
    let path = dir.join("state");
    drop(SecureFile::create_new(&path).expect("create"));

    assert!(
        is_restricted(&path).expect("read ACL"),
        "a file SecureFile just created must report as restricted"
    );
}

/// The other half: a file `icacls` has explicitly opened up to Everyone —
/// standing in for the real case this whole mechanism exists to catch, an
/// operator hand-placing `karstd genkey`'s output without thinking about who
/// else can read it — must report as *not* restricted. `icacls`, not this
/// crate's own SDDL machinery, builds the fixture: testing the read side
/// against a permissive ACL this code itself never wrote is what makes this
/// a check of real Windows behavior rather than of this crate agreeing with
/// itself.
#[test]
fn a_world_readable_file_reports_as_not_restricted() {
    let dir = scratch_dir("insecure");
    std::fs::create_dir_all(&dir).expect("create dir");
    let path = dir.join("state");
    std::fs::write(&path, b"exit-eu\n").expect("write");

    let output = std::process::Command::new("icacls")
        .arg(&path)
        .arg("/grant")
        .arg("Everyone:(R)")
        .output()
        .expect("run icacls");
    assert!(
        output.status.success(),
        "icacls failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        !is_restricted(&path).expect("read ACL"),
        "a file readable by Everyone must not report as restricted"
    );
}

/// Run `icacls` with `args` on `path`, failing the test if it does not
/// succeed — the fixture builder for ACLs this crate's own SDDL never wrote.
fn icacls(path: &Path, args: &[&str]) {
    let output = std::process::Command::new("icacls")
        .arg(path)
        .args(args)
        .output()
        .expect("run icacls");
    assert!(
        output.status.success(),
        "icacls {args:?} failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A plain file in `dir`, with whatever ACL it inherits there.
fn plain_file(dir: &Path, name: &str) -> PathBuf {
    std::fs::create_dir_all(dir).expect("create dir");
    let path = dir.join(name);
    std::fs::write(&path, b"secret\n").expect("write");
    path
}

/// `create_secure_dir` makes exactly one directory, as its docs say: a
/// missing parent is an error, not something it quietly creates with no
/// ACL of its own.
#[test]
fn a_secure_dir_with_a_missing_parent_is_an_error() {
    let root = scratch_dir("no-parent");
    let dir = root.join("missing").join("state");
    assert!(
        create_secure_dir(&dir).is_err(),
        "created a directory whose parent does not exist"
    );
    assert!(!root.exists(), "an ancestor was created");
}

/// `create_secure_dir` tolerates an existing *directory*, like
/// `create_dir_all` — but an existing *file* at the path is not a directory
/// the caller can keep state in, and `create_dir_all` refuses it too.
/// Reporting success here would only move the failure to the first write
/// into it, with a far less useful error.
#[test]
fn a_secure_dir_over_an_existing_file_is_an_error() {
    let root = scratch_dir("over-file");
    std::fs::create_dir_all(&root).expect("create root");
    let path = root.join("state");
    std::fs::write(&path, b"not a directory").expect("write");

    assert!(
        create_secure_dir(&path).is_err(),
        "reported success over an existing file"
    );
    assert!(path.is_file(), "the existing file was disturbed");
}

/// The directory `create_secure_dir` makes must pass the same check
/// `is_restricted` applies to files — the two halves have to agree on what
/// "restricted" means.
#[test]
fn a_secure_dir_reports_as_restricted() {
    let dir = scratch_dir("dir-restricted");
    create_secure_dir(&dir).expect("create");
    assert!(
        is_restricted(&dir).expect("read ACL"),
        "a directory create_secure_dir just made must report as restricted"
    );
}

/// The real deployment: `bins/karstd/src/exit_node.rs` puts its secure
/// directory under `%ProgramData%\Karst`, and `%ProgramData%` lets the local
/// Users group read everything beneath it through inheritable entries. The
/// directory and the files in it must stay restricted to Administrators and
/// `LocalSystem` anyway, which means their ACL must not pick up the
/// parent's inheritable grants. The parent here is given the same kind of
/// inheritable Users grant with `icacls`.
#[test]
fn a_secure_dir_does_not_inherit_a_permissive_parent() {
    let parent = scratch_dir("permissive-parent");
    std::fs::create_dir_all(&parent).expect("create parent");
    icacls(&parent, &["/grant", "*S-1-5-32-545:(OI)(CI)(RX)"]);
    assert!(
        !is_restricted(&parent).expect("read parent ACL"),
        "fixture: the parent must be readable by Users"
    );

    let dir = parent.join("state");
    create_secure_dir(&dir).expect("create");
    assert!(
        is_restricted(&dir).expect("read ACL"),
        "the secure directory inherited the parent's Users grant"
    );

    let path = dir.join("exit-route");
    drop(SecureFile::create_new(&path).expect("create file"));
    assert!(
        is_restricted(&path).expect("read ACL"),
        "a secure file in the secure directory is readable by Users"
    );
}

/// `bins/karstd/src/control.rs` writes its secrets with `SecureFile` next
/// to the final file, wherever the operator's configuration puts it — so a
/// `SecureFile` must be restricted even in a directory that is not.
#[test]
fn a_secure_file_does_not_inherit_a_permissive_parent() {
    let parent = scratch_dir("permissive-file-parent");
    std::fs::create_dir_all(&parent).expect("create parent");
    icacls(&parent, &["/grant", "*S-1-5-32-545:(OI)(CI)(RX)"]);

    let path = parent.join("secret.tmp");
    drop(SecureFile::create_new(&path).expect("create file"));
    assert!(
        is_restricted(&path).expect("read ACL"),
        "a SecureFile inherited its directory's Users grant"
    );
}

/// A file that does not exist has no ACL to judge: that must be an error a
/// caller can report, not a silent "restricted".
#[test]
fn is_restricted_on_a_missing_file_is_not_found() {
    let dir = scratch_dir("missing-file");
    std::fs::create_dir_all(&dir).expect("create dir");
    match is_restricted(&dir.join("absent")) {
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "got {e:?}"),
        Ok(restricted) => panic!("judged a missing file: restricted = {restricted}"),
    }
}

/// Everyone is covered above; the other two principals `is_restricted`
/// treats as "anyone on this machine" must each be caught on their own.
#[test]
fn a_grant_to_authenticated_users_or_users_is_not_restricted() {
    let dir = scratch_dir("wide-principals");
    for (name, sid) in [("au", "*S-1-5-11"), ("users", "*S-1-5-32-545")] {
        let path = plain_file(&dir, name);
        assert!(
            is_restricted(&path).expect("read ACL"),
            "fixture: {name} must start out restricted"
        );
        icacls(&path, &["/grant", &format!("{sid}:(R)")]);
        assert!(
            !is_restricted(&path).expect("read ACL"),
            "a file readable by {sid} must not report as restricted"
        );
    }
}

/// A deny entry takes access away; it never grants any. A file whose ACL
/// names Everyone only to deny it is still restricted.
#[test]
fn a_deny_entry_for_everyone_is_still_restricted() {
    let dir = scratch_dir("deny-everyone");
    create_secure_dir(&dir).expect("create dir");
    let path = dir.join("state");
    drop(SecureFile::create_new(&path).expect("create"));
    icacls(&path, &["/deny", "*S-1-1-0:(W)"]);
    assert!(
        is_restricted(&path).expect("read ACL"),
        "a deny-only entry for Everyone must not count as access"
    );
}

/// A grant to one named account is outside what `is_restricted` checks, by
/// design — the same as Unix's mode bits not distinguishing one extra
/// named grant. Pinned here so a change to that scope is deliberate.
#[test]
fn a_grant_to_one_named_account_is_still_restricted() {
    let user = std::env::var("USERNAME").expect("USERNAME is set on Windows");
    let dir = scratch_dir("named-account");
    let path = plain_file(&dir, "state");
    icacls(&path, &["/grant", &format!("{user}:(R)")]);
    assert!(
        is_restricted(&path).expect("read ACL"),
        "a grant to one named account must not count as broad access"
    );
}

/// Larger than any single write is likely to take whole, written in uneven
/// pieces, so a short write that `write_all` must retry is exercised too.
#[test]
fn a_secure_file_holds_large_content_written_in_pieces() {
    let dir = scratch_dir("large");
    create_secure_dir(&dir).expect("create dir");
    let path = dir.join("state");
    let payload: Vec<u8> = (0..=250u8).cycle().take(1024 * 1024 + 7).collect();

    let mut file = SecureFile::create_new(&path).expect("create");
    for piece in payload.chunks(64 * 1024 + 3) {
        file.write_all(piece).expect("write");
    }
    file.flush().expect("flush");
    file.sync_all().expect("sync");
    drop(file);

    let got = std::fs::read(&path).expect("read back");
    assert_eq!(got.len(), payload.len(), "content was truncated");
    assert_eq!(got, payload, "content was corrupted");
}

/// An empty secure file is a valid file: creating, syncing and closing it
/// without a write must leave a zero-length file behind, not an error.
#[test]
fn an_empty_secure_file_is_created_and_synced() {
    let dir = scratch_dir("empty");
    create_secure_dir(&dir).expect("create dir");
    let path = dir.join("state");
    let file = SecureFile::create_new(&path).expect("create");
    file.sync_all().expect("sync with nothing written");
    drop(file);
    assert_eq!(std::fs::metadata(&path).expect("stat").len(), 0);
}

/// `create_new` must not create directories on the way: a missing parent
/// is an error, and nothing appears.
#[test]
fn a_secure_file_with_a_missing_parent_is_an_error() {
    let root = scratch_dir("file-no-parent");
    let path = root.join("missing").join("state");
    assert!(
        SecureFile::create_new(&path).is_err(),
        "created a file whose directory does not exist"
    );
    assert!(!root.exists(), "an ancestor was created");
}
