// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

#![cfg(all(target_os = "macos", feature = "network-extension"))]
//! Engine lifecycle and status over an adopted `packetFlow` fd — ADR-0030,
//! the slice of GitHub issue #158 that ADR-0029 explicitly deferred.
//!
//! [`EngineHandle`] wraps `karstd::run::run_with_adopted_fd` (ADR-0030) —
//! itself already a thin wrapper over `run_with_control`'s ~1000-line body
//! — so this module adds no new engine logic of its own, only the
//! background-thread lifecycle a synchronous `NEPacketTunnelProvider` call
//! needs around a function that otherwise blocks until told to stop.
//!
//! Status reuses the control socket verbatim
//! (`karstd::ipc::request`/`Command::StatusJson`) rather than avoiding it —
//! ADR-0030's course correction on why the socket was never the actual
//! problem `PacketTunnelProvider.swift`'s original `TODO(karst-ffi)`
//! comment was naming, only a second *process* would have been.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use crate::FfiError;

/// How long [`EngineHandle::stop`] waits for the engine thread. Well inside
/// Network Extension's 20 s budget for `stopTunnel`, and far beyond a
/// healthy engine's shutdown: every loop checks the flag at least every few
/// hundred milliseconds, and a control sync is bounded at 30 s only while
/// it is still answering.
pub const STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(12);

/// A running engine, embedded over a `NEPacketTunnelProvider`'s adopted
/// tunnel descriptor.
///
/// Dropping this without calling [`Self::stop`] first only requests
/// shutdown — see that method's own doc comment on why it does not also
/// join here.
#[derive(Debug, uniffi::Object)]
pub struct EngineHandle {
    shutdown: Arc<karstd::run::Shutdown>,
    socket_path: PathBuf,
    thread: Mutex<Option<JoinHandle<()>>>,
}

#[uniffi::export]
impl EngineHandle {
    /// Load the config `enroll_invitation` already wrote to `config_path`
    /// (ADR-0029), then start the engine on a background thread over `fd` —
    /// `PacketTunnelProvider.startTunnel`'s call, once wired.
    ///
    /// `socket_path` is a path inside the extension's own sandboxed
    /// container, not `/var/run/karst`'s privileged one: this process is
    /// both ends of that socket (see [`Self::status_json`]), so it needs
    /// nowhere else to live.
    ///
    /// Waits for `socket_path` to actually be bound before returning — not
    /// for the engine's entire startup, and nowhere close to its whole
    /// lifetime (`run_with_adopted_fd` blocks for that, which is the
    /// opposite of what a synchronous `startTunnel` call needs), but past
    /// the one specific point [`Self::status_json`] depends on.
    ///
    /// **Found on real hardware (#161), not anticipated**: this used to
    /// return as soon as the engine was merely handed its own thread, with
    /// no wait at all. `PacketTunnelProvider.startTunnel` calls
    /// `status_json()` immediately after `start` returns, and on a real
    /// device that consistently raced `run_with_adopted_fd`'s own startup
    /// sequence — DNS, datapath sockets, routing state, several other
    /// things — all of which run *before* it binds the control socket
    /// `status_json()` needs. The connect side of that race fails fast
    /// (the socket path does not exist as a file yet), which looked like
    /// `startTunnel` failing near-instantly and tearing the just-created
    /// `utun` back down within milliseconds. See
    /// `karstd::run::run_with_adopted_fd`'s own doc comment for the
    /// `ready` channel that closes the window from the other side.
    ///
    /// # Safety
    /// `fd` must be a live tunnel descriptor — the extension's own
    /// `packetFlow` socket — whose exclusive ownership transfers to this
    /// call, exactly `karst_tun::Tun::from_fd`'s own contract, carried
    /// across this boundary rather than re-derived: this is the point
    /// where the raw value first enters this crate as untrusted data.
    ///
    /// # Errors
    /// Any failure loading `config_path` — see `karstd::control::load_config`
    /// — or the engine not signaling readiness within a few seconds, which
    /// almost always means it failed somewhere before binding the control
    /// socket (the sender is dropped when its thread exits, so this is
    /// usually immediate, not a several-second wait for real). The
    /// underlying cause, either way, is only in the `tracing::error!` log
    /// line the spawned thread itself writes — there is no return value
    /// left to carry it once the thread is running independently.
    #[uniffi::constructor]
    #[allow(clippy::needless_pass_by_value)]
    #[allow(unsafe_code)]
    pub fn start(config_path: String, socket_path: String, fd: i32) -> Result<Self, FfiError> {
        let socket_path = PathBuf::from(socket_path);
        // `karstd::init_tracing` writes to stderr, which a System Extension
        // has no terminal to show — every `tracing::*!` call inside
        // `run_with_adopted_fd`'s ~1000-line body had no subscriber and
        // went nowhere, until #161's real-hardware testing needed to see
        // where the engine's own startup was actually spending its time.
        // Writes beside the socket this same call is about to bind, so
        // both land in the one directory this extension already owns.
        if let Some(state_dir) = socket_path.parent() {
            init_tracing_once(state_dir);
        }

        let (config, _source, control_client) =
            karstd::control::load_config(Path::new(&config_path))
                .map_err(|error| FfiError::Engine(error.to_string()))?;
        let config = Arc::new(config);
        let shutdown = Arc::new(karstd::run::Shutdown::default());

        // Capacity 1, not 0: `run_engine`'s `try_send` must succeed whether
        // or not this thread has reached `recv_timeout` yet by the time it
        // fires — a rendezvous channel would make that ordering matter, and
        // it must not.
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(1);

        let thread_config = Arc::clone(&config);
        let thread_shutdown = Arc::clone(&shutdown);
        let thread_socket_path = socket_path.clone();
        let thread = std::thread::spawn(move || {
            // SAFETY: forwarded from this function's own contract above —
            // this closure is `start`'s only use of `fd`.
            let result = unsafe {
                karstd::run::run_with_adopted_fd(
                    &thread_config,
                    &thread_shutdown,
                    fd,
                    &thread_socket_path,
                    control_client,
                    Some(ready_tx),
                )
            };
            if let Err(error) = result {
                tracing::error!(%error, "karst-ffi: embedded engine exited with an error");
            }
        });

        // A dropped sender (the thread exited, with or without an error,
        // before ever binding the socket) reports `Disconnected` here
        // immediately, not after the full timeout — this is the fast path
        // for the common failure shape, not just the slow one.
        if ready_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_err()
        {
            // The thread is still running detached rather than joined
            // here — same reasoning `Drop` already has: whoever is
            // waiting on `start`'s `Result` did not ask to block further,
            // and requesting shutdown is enough to make sure it does not
            // run forever unsupervised.
            shutdown.request();
            return Err(FfiError::Engine(
                "engine did not become ready in time; see the extension's own log for why"
                    .to_owned(),
            ));
        }

        Ok(Self {
            shutdown,
            socket_path,
            thread: Mutex::new(Some(thread)),
        })
    }

    /// The same `status_json()` body `karst status --json` reads on the
    /// `LaunchDaemon` build (`bins/karstd/src/run.rs`'s `status_json`),
    /// fetched over the control socket [`Self::start`] bound —
    /// `PacketTunnelProvider.handleAppMessage`'s `"status"` verb, once
    /// wired.
    ///
    /// # Errors
    /// Any failure connecting to or reading from the control socket — see
    /// [`karstd::ipc::request`].
    pub fn status_json(&self) -> Result<String, FfiError> {
        karstd::ipc::request(&self.socket_path, &karstd::ipc::Command::StatusJson)
            .map_err(|error| FfiError::Engine(error.to_string()))
    }

    /// Ask the engine to stop, and wait a bounded time for it to do so —
    /// `PacketTunnelProvider.stopTunnel`'s call. Unlike [`Drop`], this
    /// waits for the background thread: `stopTunnel` expects the tunnel to
    /// be fully down before it returns.
    ///
    /// Returns `false` if the engine is still running after
    /// [`STOP_TIMEOUT`]: one of its threads is wedged (GitHub issue #635
    /// found the control sync loop stuck for 18 hours), and it still holds
    /// its sockets, so a new engine in this process cannot bind them. The
    /// caller should then end the process once it has reported the stop, so
    /// the next start gets a fresh one. Waiting forever instead, as this did
    /// before, outlasted Network Extension's own 20 s stop budget and left a
    /// process that could never start the tunnel again.
    pub fn stop(&self) -> bool {
        self.stop_within(STOP_TIMEOUT)
    }
}

/// As `bins/karstd/src/main.rs`'s own `init_tracing`, but to a file
/// (`<state_dir>/engine.log`) instead of stderr, and callable more than
/// once safely — `EngineHandle::start` runs on every `startTunnel`, which
/// can happen more than once per extension process across a stop/start or
/// re-enroll cycle, and `tracing::subscriber::set_global_default` errors
/// on a second call instead of being a no-op.
fn init_tracing_once(state_dir: &std::path::Path) {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        use tracing_subscriber::EnvFilter;
        let Ok(file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(state_dir.join("engine.log"))
        else {
            // No subscriber beats a panic here: `start` has real work left
            // to do, and losing diagnostic output is a strictly smaller
            // problem than failing the whole tunnel over it.
            return;
        };
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
            )
            .with_writer(std::sync::Mutex::new(file))
            .with_ansi(false)
            .try_init();
    });
}

impl EngineHandle {
    /// [`Self::stop`] with its timeout as a parameter, so tests need not
    /// wait out [`STOP_TIMEOUT`].
    fn stop_within(&self, timeout: std::time::Duration) -> bool {
        self.shutdown.request();
        let mut slot = self
            .thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(thread) = slot.take() else {
            return true;
        };
        let deadline = std::time::Instant::now() + timeout;
        while !thread.is_finished() {
            if std::time::Instant::now() >= deadline {
                tracing::error!(
                    timeout_secs = timeout.as_secs(),
                    "karst-ffi: the engine did not stop in time; a thread is wedged and still \
                     holds its sockets (GitHub issue #635)"
                );
                *slot = Some(thread);
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = thread.join();
        true
    }
}

impl Drop for EngineHandle {
    /// A defensive fallback, not the intended path — see [`Self::stop`]'s
    /// own doc comment. Requests shutdown so a handle nobody explicitly
    /// stopped does not run forever, but does not join: whatever dropped
    /// this handle did not ask to block, and `Drop` is not the place to
    /// decide it should have to.
    fn drop(&mut self) {
        self.shutdown.request();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `start` checks the config before it ever touches `fd` — `-1` never
    /// reaches `adopt_tun`, so this needs no real tunnel descriptor. The
    /// load failure itself is `karstd::control::load_config`'s own to
    /// define and test; this only checks that `start` reports it as
    /// `FfiError::Engine` rather than panicking on a bad path or a
    /// not-yet-spawned thread.
    #[test]
    fn start_reports_a_config_load_failure_without_touching_fd() {
        let error = EngineHandle::start(
            "/nonexistent/karst-ffi-config.toml".to_owned(),
            "/nonexistent/karst-ffi.sock".to_owned(),
            -1,
        )
        .expect_err("a missing config file must be refused");
        let FfiError::Engine(message) = &error else {
            unreachable!("start only ever returns FfiError::Engine")
        };
        assert!(!message.is_empty());
    }

    fn handle_with(thread: JoinHandle<()>, shutdown: Arc<karstd::run::Shutdown>) -> EngineHandle {
        EngineHandle {
            shutdown,
            socket_path: PathBuf::from("/nonexistent/karst-ffi.sock"),
            thread: Mutex::new(Some(thread)),
        }
    }

    #[test]
    fn stop_joins_an_engine_that_honours_shutdown() {
        let shutdown = Arc::new(karstd::run::Shutdown::default());
        let flag = Arc::clone(&shutdown);
        let thread = std::thread::spawn(move || {
            while !flag.requested() {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        let handle = handle_with(thread, shutdown);
        assert!(handle.stop_within(std::time::Duration::from_secs(5)));
        assert!(
            handle.stop_within(std::time::Duration::from_millis(1)),
            "a second stop has nothing left to wait for"
        );
    }

    // GitHub issue #635: a wedged engine thread must not block stop forever.
    #[test]
    fn stop_gives_up_on_a_wedged_engine_and_says_so() {
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let wedged = Arc::clone(&release);
        let thread = std::thread::spawn(move || {
            while !wedged.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        let handle = handle_with(thread, Arc::new(karstd::run::Shutdown::default()));
        let started = std::time::Instant::now();
        assert!(!handle.stop_within(std::time::Duration::from_millis(200)));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        release.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(
            handle.stop_within(std::time::Duration::from_secs(5)),
            "the kept thread is joined once it does exit"
        );
    }
}
