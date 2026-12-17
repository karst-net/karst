// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! End-to-end coverage for `--status-socket` —
//! plans/phase-6/13-macos-status-indicators.md's unprivileged status
//! listener, `ipc::bind_unprivileged_status`.
//!
//! A real `karstd` subprocess, `network_mode = "userspace"` so no
//! `CAP_NET_ADMIN` or TUN device is needed and this runs unprivileged like
//! the rest of the suite — no peers either, since this is about the socket,
//! not the datapath.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn root_dir() -> PathBuf {
    // `/tmp`, not `std::env::temp_dir()`: the latter is `TMPDIR`, which on
    // macOS is a long per-session path under `/var/folders/...`, and this
    // function's own two extra path segments (`run/karstd.sock`,
    // `status/status.sock` — see `start`) are exactly what pushed a real
    // macOS CI run's joined path past `sockaddr_un.sun_path`'s ~104-byte
    // limit (Linux's is 108, wide enough to hide the same bug — see
    // `bins/karstd/src/scratch.rs`'s `Scratch::new`, which hit this first).
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    base.join(format!("karstd-status-socket-{}", std::process::id()))
}

struct Node {
    dir: PathBuf,
    socket: PathBuf,
    status_socket: Option<PathBuf>,
    child: Child,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Write a lone node's configuration and key, then start it.
///
/// `with_status_socket` mirrors what packaging actually does: pass
/// `--status-socket` or do not, nothing in between.
fn start(tag: &str, with_status_socket: bool) -> Node {
    start_with_executable_copy(tag, with_status_socket, false)
}

fn start_with_executable_copy(tag: &str, with_status_socket: bool, copy_executable: bool) -> Node {
    let dir = root_dir().join(tag);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");

    let key = dir.join("node.key");
    std::fs::write(&key, karstd::config::encode_hex(&[0x11; 64])).expect("write key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod key");

    // Userspace mode and no `[[peer]]` at all — `File::peers` defaults to
    // empty (config.rs), and this suite never needs a session, only the
    // control-socket layer above it.
    let toml = r#"
[node]
listen = "127.0.0.1:0"
interface = "karst-status-test"
addresses = ["10.99.0.1/24"]
private_key_file = "node.key"
network_mode = "userspace"
userspace_socks5_listen = "127.0.0.1:0"
exit_node_state_file = "state/exit-route"
"#;
    let config = dir.join("karstd.toml");
    std::fs::write(&config, toml).expect("write config");
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600))
        .expect("chmod config");

    // Each socket gets its own fresh subdirectory, not `dir` itself: `dir`
    // already exists (this function just created it above), and
    // `ipc::secure_dir` now refuses to force its required mode onto a
    // directory it did not create — see that function's doc comment. Real
    // deployments already separate them the same way (the macOS LaunchDaemon
    // passes `/var/run/karst-status/karstd.sock` opposite
    // `/run/karst/karstd.sock`), which is also the only way both `0700`
    // (the admin socket's directory) and `0755` (the status socket's) can
    // hold at once.
    let socket = dir.join("run").join("karstd.sock");
    let status_socket = with_status_socket.then(|| dir.join("status").join("status.sock"));
    let log = dir.join("karstd.log");
    let out = std::fs::File::create(&log).expect("log file");
    let err = out.try_clone().expect("log file");

    let binary = if copy_executable {
        let copy = dir.join("karstd");
        std::fs::copy(env!("CARGO_BIN_EXE_karstd"), &copy).expect("copy daemon executable");
        copy
    } else {
        PathBuf::from(env!("CARGO_BIN_EXE_karstd"))
    };
    let mut command = Command::new(binary);
    command
        .arg("--config")
        .arg(&config)
        .arg("--socket")
        .arg(&socket);
    if let Some(path) = &status_socket {
        command.arg("--status-socket").arg(path);
    }
    let child = command
        .current_dir(&dir)
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .expect("spawn karstd");

    Node {
        dir,
        socket,
        status_socket,
        child,
    }
}

/// Send one line, shut down the write half, and read the reply to EOF —
/// `ipc::request`'s wire protocol, reimplemented here rather than imported so
/// this suite exercises the actual bytes on the wire, not the client library
/// that both `karst` and this test would otherwise share a bug with.
fn ask(socket: &std::path::Path, line: &str) -> std::io::Result<String> {
    let mut stream = UnixStream::connect(socket)?;
    writeln!(stream, "{line}")?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut out = String::new();
    stream.read_to_string(&mut out)?;
    Ok(out)
}

fn wait_for_socket(path: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if UnixStream::connect(path).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("{} never came up", path.display());
}

#[test]
fn the_status_socket_serves_status_and_refuses_everything_else() {
    let node = start("serves-status", true);
    let status_socket = node.status_socket.clone().expect("configured above");
    wait_for_socket(&node.socket);
    wait_for_socket(&status_socket);

    let mode = std::fs::metadata(&status_socket)
        .expect("stat")
        .permissions()
        .mode();
    assert_eq!(
        mode & 0o777,
        0o666,
        "status socket mode {mode:04o} must be reachable by any local user"
    );

    let status = ask(&status_socket, "status").expect("status");
    assert!(status.contains("interface ="), "got {status:?}");
    assert!(status.contains("[stats]"), "got {status:?}");

    // Both sockets expose the responding agent's build, independently of any
    // CLI or app bundle that requested the status.
    for socket in [&node.socket, &status_socket] {
        let reply = ask(socket, "status-json").expect("JSON status");
        let value: serde_json::Value = serde_json::from_str(&reply).expect("valid JSON");
        assert_eq!(
            value.get("version").and_then(serde_json::Value::as_str),
            Some(karstd::VERSION)
        );
        assert_eq!(
            value.get("revision").and_then(serde_json::Value::as_str),
            Some(karstd::REVISION)
        );
    }

    // Gateway inspection stays on the protected socket and uses the same
    // routing report as status, without manufacturing default-route consent.
    let gateway = ask(&node.socket, "aven-status").expect("gateway status");
    let admin_status = ask(&node.socket, "status").expect("admin status");
    let routing = admin_status
        .split_once("\n[routing]")
        .map(|(_, report)| format!("\n[routing]{report}"))
        .expect("routing section");
    assert_eq!(gateway, routing);
    assert!(gateway.contains("selected_exit = None"));
    assert!(gateway.contains("exit_route_active = false"));
    let refused = ask(&status_socket, "aven-status").expect("gateway on public socket");
    assert!(refused.contains("this socket serves status only"));

    // Anything but `status` must be refused, `down` above all — this socket
    // is reachable by any local user, and a refusal that only applied to some
    // other commands would leave the one that matters unprotected.
    let refused = ask(&status_socket, "down").expect("down");
    assert!(
        refused.contains("this socket serves status only"),
        "got {refused:?}"
    );

    // The refusal must be real, not cosmetic: the daemon must still answer.
    let still_up = ask(&node.socket, "status").expect("status after refused down");
    assert!(still_up.contains("interface ="), "got {still_up:?}");
}

#[test]
fn no_status_socket_exists_without_the_flag() {
    let node = start("no-flag", false);
    wait_for_socket(&node.socket);

    // Give a listener that should not exist a real chance to have come up
    // before asserting its absence.
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        !node.dir.join("status").join("status.sock").exists(),
        "no --status-socket was given; nothing should have been created"
    );
}

/// A package upgrade may replace the installed pathname while the old process
/// remains running. Its first observation must still identify the old inode.
#[cfg(target_os = "linux")]
#[test]
fn artifact_identity_describes_the_running_executable_after_an_on_disk_upgrade() {
    use sha2::{Digest as _, Sha256};

    let node = start_with_executable_copy("artifact-upgrade", true, true);
    wait_for_socket(&node.socket);
    wait_for_socket(node.status_socket.as_ref().expect("status socket"));
    let mut file = std::fs::File::open(node.dir.join("karstd")).expect("running binary");
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let count = file.read(&mut buffer).expect("read binary");
        if count == 0 {
            break;
        }
        digest.update(buffer.get(..count).expect("valid read length"));
    }
    let expected = format!("sha256:{}", karstd::config::encode_hex(&digest.finalize()));
    let replacement = node.dir.join("replacement");
    std::fs::write(&replacement, b"a different installed build").expect("replacement");
    std::fs::rename(&replacement, node.dir.join("karstd")).expect("install replacement");
    for socket in [
        &node.socket,
        node.status_socket.as_ref().expect("status socket"),
    ] {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let value = loop {
            let reply = ask(socket, "status-json").expect("software observation");
            let value: serde_json::Value = serde_json::from_str(&reply).expect("JSON");
            if value
                .get("artifact_id")
                .and_then(serde_json::Value::as_str)
                .is_some()
            {
                break value;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "artifact observation completed"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(
            value.get("artifact_id").and_then(serde_json::Value::as_str),
            Some(expected.as_str())
        );
    }
}
