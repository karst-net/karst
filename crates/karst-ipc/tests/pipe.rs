// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Tests against **real named pipes**.
//!
//! `karst-ipc` exists to be cross-checked (`cargo check`/`clippy` against
//! `x86_64-pc-windows-gnu`) from a machine with no Windows to run it on —
//! these tests are what actually exercises it, on the real `windows-latest`
//! CI runner (`.github/workflows/ci.yml`'s `windows-core` job). Three things
//! here were corrected against exactly that gap once already this session
//! (`bins/karstd/src/ipc.rs`'s Windows port, and `karst-tun`'s own equivalent
//! lesson): a wrong assumption about which `io::ErrorKind` a Win32 code maps
//! to, caught only by a real run — so favor asserting behavior (a message
//! round-trips, a second bind is refused) over asserting exact error codes
//! wherever the two would test the same thing.
//!
//! No Administrator privilege is needed for any of this — creating a named
//! pipe, unlike a Wintun adapter, is an ordinary user operation.

#![cfg(windows)]
#![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use karst_ipc::{Listener, Stream};

/// A distinct pipe name per test, so a slow CI runner running them
/// concurrently cannot collide — mirrors `bins/karstd`'s own per-instance
/// `Scratch` directories for the same reason on the Unix side.
fn pipe_name(case: &str) -> PathBuf {
    PathBuf::from(format!(
        r"\\.\pipe\karst-ipc-test-{case}-{}",
        std::process::id()
    ))
}

/// [`Listener::accept`] never blocks — poll it the way
/// `bins/karstd/src/run.rs`'s real accept loop does, bounded so a bug here
/// fails the test instead of hanging the CI job.
fn accept_within(listener: &Listener, timeout: Duration) -> std::io::Result<(Stream, ())> {
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            other => return other,
        }
    }
}

/// The basic contract: what a client writes, the server reads, and back —
/// exercising `CreateNamedPipeW`, the overlapped connect and its poll,
/// `CreateFileW`, and `ReadFile`/`WriteFile` in both directions.
#[test]
fn a_message_round_trips_between_server_and_client() {
    let path = pipe_name("roundtrip");
    let listener = Listener::bind(&path).expect("bind");

    let server = std::thread::spawn(move || {
        let (mut stream, ()) = accept_within(&listener, Duration::from_secs(5)).expect("accept");
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).expect("server read");
        assert_eq!(&got, b"hello");
        stream.write_all(b"world").expect("server write");
    });

    // The listener starts its first pending connect inside `bind`, so a
    // client dialing immediately after should not need to wait for a
    // separate "start listening" step — this is itself part of what is
    // being tested, not just setup.
    let mut client = connect_retrying(&path, Duration::from_secs(5));
    client.write_all(b"hello").expect("client write");

    let mut got = [0u8; 5];
    client.read_exact(&mut got).expect("client read");
    assert_eq!(&got, b"world");

    server.join().expect("server thread");
}

/// `accept` must report `WouldBlock`, not hang, when nothing has connected
/// yet — the entire reason this crate exists rather than a plain blocking
/// `ConnectNamedPipe` call (`bins/karstd/src/run.rs`'s poll-and-check-
/// shutdown accept loop depends on this).
#[test]
fn accept_reports_would_block_before_a_client_connects() {
    let path = pipe_name("wouldblock");
    let listener = Listener::bind(&path).expect("bind");
    match listener.accept() {
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock, "got {e:?}"),
        Ok(_) => panic!("accepted a connection nobody made"),
    }
}

/// The server dropping its end must look like end-of-stream to the client's
/// blocked read, not an error — `karst_ipc::sys_windows::read`'s
/// `ERROR_BROKEN_PIPE` → `Ok(0)` mapping, which
/// `bins/karstd/src/ipc.rs::request`'s `read_to_string` depends on to ever
/// return instead of hanging forever on a real daemon.
#[test]
fn dropping_the_server_stream_reports_eof_to_the_client() {
    let path = pipe_name("eof");
    let listener = Listener::bind(&path).expect("bind");

    let server = std::thread::spawn(move || {
        let (stream, ()) = accept_within(&listener, Duration::from_secs(5)).expect("accept");
        // Dropped here, deliberately, without writing anything: this is the
        // shape `bins/karstd/src/ipc.rs::serve` leaves behind once it
        // returns — its `Stream` goes out of scope in the caller's loop.
        drop(stream);
    });

    let mut client = connect_retrying(&path, Duration::from_secs(5));
    let mut got = Vec::new();
    client.read_to_end(&mut got).expect("read to EOF");
    assert!(got.is_empty(), "expected EOF with no bytes, got {got:?}");

    server.join().expect("server thread");
}

/// `DisconnectNamedPipe` documents silently discarding any data written but
/// not yet read by the other side — so a writer that drops (and so
/// disconnects) immediately after `write_all` races its own reply against
/// itself. This is exactly what truncated a real `karstd` metrics reply
/// after 79 of 79 bytes were written but before the client thread had
/// gotten to reading them, on real `windows-latest` CI — see `disconnect`'s
/// module docs in `sys_windows.rs` for the fix (`FlushFileBuffers` before
/// `DisconnectNamedPipe`). The client here deliberately sleeps before
/// reading, so the server's write-then-drop has already happened by the
/// time it starts — the disconnect must win that race without losing data,
/// not the read.
#[test]
fn a_reply_survives_the_writer_disconnecting_immediately_after_writing() {
    let path = pipe_name("no-truncate");
    let listener = Listener::bind(&path).expect("bind");
    // Larger than one `ReadFile` call is likely to consume in one go, so a
    // truncation shows up as a length mismatch even if the race only drops
    // the tail.
    let payload = vec![b'x'; 64 * 1024];
    let payload_for_server = payload.clone();

    let server = std::thread::spawn(move || {
        let (mut stream, ()) = accept_within(&listener, Duration::from_secs(5)).expect("accept");
        stream.write_all(&payload_for_server).expect("server write");
        // Dropped here, immediately — the race this test targets.
    });

    let mut client = connect_retrying(&path, Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(50));
    let mut got = Vec::new();
    client.read_to_end(&mut got).expect("read to EOF");
    assert_eq!(got, payload, "reply was truncated by an early disconnect");

    server.join().expect("server thread");
}

/// A pipe name already bound by a live listener must refuse a second bind —
/// the named-pipe counterpart to `bins/karstd/src/ipc.rs`'s
/// `a_live_socket_is_not_stolen`, so a second `karstd` cannot silently steal
/// the first's control channel.
#[test]
fn binding_an_already_live_name_fails() {
    let path = pipe_name("live");
    let first = Listener::bind(&path).expect("first bind");
    assert!(
        Listener::bind(&path).is_err(),
        "binding over a live listener must fail"
    );
    drop(first);
}

/// The unprivileged listener (`karstd`'s status channel) must carry traffic
/// exactly as the admin one does — only its security descriptor differs, so
/// a typo in that SDDL would surface here as a failed `bind`, not just as a
/// wrong ACL.
#[test]
fn an_unprivileged_listener_round_trips_a_message() {
    let path = pipe_name("unprivileged");
    let listener = Listener::bind_unprivileged(&path).expect("bind");

    let server = std::thread::spawn(move || {
        let (mut stream, ()) = accept_within(&listener, Duration::from_secs(5)).expect("accept");
        let mut got = [0u8; 6];
        stream.read_exact(&mut got).expect("server read");
        assert_eq!(&got, b"status");
        stream.write_all(b"ok").expect("server write");
    });

    let mut client = connect_retrying(&path, Duration::from_secs(5));
    client.write_all(b"status").expect("client write");
    let mut got = Vec::new();
    client.read_to_end(&mut got).expect("client read");
    assert_eq!(got, b"ok");

    server.join().expect("server thread");
}

/// Dialing a name nobody has bound must fail promptly rather than hang —
/// `bins/karstd/src/ipc.rs::request`'s "is the daemon running?" path.
/// `ERROR_FILE_NOT_FOUND` is one of the few Win32 codes whose
/// `io::ErrorKind` mapping is stable enough to assert, and it is the one
/// [`Stream::connect`] documents.
#[test]
fn connecting_to_an_unbound_name_fails_with_not_found() {
    let path = pipe_name("unbound");
    match Stream::connect(&path) {
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "got {e:?}"),
        Ok(_) => panic!("connected to a pipe nobody bound"),
    }
}

/// Dropping a listener must release its name: a `karstd` that restarts
/// after a clean shutdown binds the same pipe name again, and a client
/// dialing in between must see nothing there rather than a stale instance.
#[test]
fn a_dropped_listener_releases_its_name() {
    let path = pipe_name("rebind");
    drop(Listener::bind(&path).expect("first bind"));

    assert!(
        Stream::connect(&path).is_err(),
        "connected to a listener that was already dropped"
    );
    let again = Listener::bind(&path).expect("rebinding a released name must succeed");
    drop(again);
}

/// One listener serves many connections: every `accept` swaps in a fresh
/// pipe instance for the next client. The clients here dial concurrently,
/// so most find the single listening instance taken and must wait for the
/// next `accept` to create another — the `ERROR_PIPE_BUSY` window
/// [`Stream::connect`] documents and `connect_retrying` absorbs.
#[test]
fn one_listener_serves_several_clients_in_turn() {
    const CLIENTS: u8 = 4;
    let path = pipe_name("several");
    let listener = Listener::bind(&path).expect("bind");

    let server = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..CLIENTS {
            let (mut stream, ()) =
                accept_within(&listener, Duration::from_secs(10)).expect("accept");
            let mut id = [0u8; 1];
            stream.read_exact(&mut id).expect("server read");
            stream
                .write_all(&[id[0].wrapping_add(100)])
                .expect("server write");
            seen.push(id[0]);
        }
        seen.sort_unstable();
        seen
    });

    let clients: Vec<_> = (0..CLIENTS)
        .map(|id| {
            let path = path.clone();
            std::thread::spawn(move || {
                let mut client = connect_retrying(&path, Duration::from_secs(10));
                client.write_all(&[id]).expect("client write");
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).expect("client read");
                assert_eq!(
                    reply,
                    [id.wrapping_add(100)],
                    "client {id} got another's reply"
                );
            })
        })
        .collect();
    for client in clients {
        client.join().expect("client thread");
    }

    let seen = server.join().expect("server thread");
    assert_eq!(seen, (0..CLIENTS).collect::<Vec<_>>());
}

/// The reverse of `dropping_the_server_stream_reports_eof_to_the_client`:
/// a client that writes a request larger than the pipe's buffer and then
/// hangs up must leave the server with every byte followed by a clean EOF.
/// The payload spans many `ReadFile` calls and many buffer refills, so a
/// lost tail shows up as a length mismatch.
#[test]
fn a_large_request_reaches_the_server_whole_before_eof() {
    let path = pipe_name("large-request");
    let listener = Listener::bind(&path).expect("bind");
    let payload: Vec<u8> = (0..=250u8).cycle().take(256 * 1024).collect();
    let expected = payload.clone();

    let server = std::thread::spawn(move || {
        let (mut stream, ()) = accept_within(&listener, Duration::from_secs(5)).expect("accept");
        let mut got = Vec::new();
        stream.read_to_end(&mut got).expect("server read to EOF");
        got
    });

    let mut client = connect_retrying(&path, Duration::from_secs(5));
    client.write_all(&payload).expect("client write");
    drop(client);

    let got = server.join().expect("server thread");
    assert_eq!(got.len(), expected.len(), "request was truncated");
    assert_eq!(got, expected, "request was corrupted");
}

/// An accepted stream belongs to its caller, not to the listener: shutting
/// the listener down (as `karstd` does on exit) must not cut off a
/// connection already being served.
#[test]
fn an_accepted_stream_outlives_its_listener() {
    let path = pipe_name("outlives");
    let listener = Listener::bind(&path).expect("bind");

    let server = std::thread::spawn(move || {
        let (mut stream, ()) = accept_within(&listener, Duration::from_secs(5)).expect("accept");
        drop(listener);
        let mut got = [0u8; 4];
        stream.read_exact(&mut got).expect("server read");
        stream.write_all(&got).expect("server write");
    });

    let mut client = connect_retrying(&path, Duration::from_secs(5));
    client.write_all(b"ping").expect("client write");
    let mut got = Vec::new();
    client.read_to_end(&mut got).expect("client read");
    assert_eq!(got, b"ping");

    server.join().expect("server thread");
}

/// `set_nonblocking` exists only so `bins/karstd/src/ipc.rs` reads the same
/// on both platforms; it must succeed either way and must not change
/// `accept`'s never-blocking behavior or a stream's blocking reads.
#[test]
fn set_nonblocking_is_accepted_and_changes_nothing() {
    let path = pipe_name("nonblocking");
    let listener = Listener::bind(&path).expect("bind");
    listener
        .set_nonblocking(true)
        .expect("listener nonblocking on");
    listener
        .set_nonblocking(false)
        .expect("listener nonblocking off");
    match listener.accept() {
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock, "got {e:?}"),
        Ok(_) => panic!("accepted a connection nobody made"),
    }

    let server = std::thread::spawn(move || {
        let (mut stream, ()) = accept_within(&listener, Duration::from_secs(5)).expect("accept");
        stream.set_nonblocking(true).expect("stream nonblocking");
        // Still a blocking read: the client writes only after a pause.
        let mut got = [0u8; 2];
        stream.read_exact(&mut got).expect("server read");
        assert_eq!(&got, b"hi");
    });

    let mut client = connect_retrying(&path, Duration::from_secs(5));
    client.set_nonblocking(true).expect("client nonblocking");
    std::thread::sleep(Duration::from_millis(50));
    client.write_all(b"hi").expect("client write");
    drop(client);

    server.join().expect("server thread");
}

/// Connect, retrying briefly: a client can race a server's `bind` (which
/// starts listening asynchronously) in a way none of the assertions above
/// are about, so this is test plumbing, not part of what is under test.
fn connect_retrying(path: &Path, timeout: Duration) -> Stream {
    let deadline = Instant::now() + timeout;
    loop {
        match Stream::connect(path) {
            Ok(stream) => return stream,
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("connect: {e}"),
        }
    }
}
