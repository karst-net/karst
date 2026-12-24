// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Report which nodes sent traffic through this Aven, how much and when —
//! ADR-0082. No destinations.
//!
//! Off unless `[traffic_audit]` is configured, and then only while the control
//! plane says this node is an Aven. The datapath only adds to counters
//! ([`crate::engine::Engine::drain_forwarded_usage`]); everything here runs on
//! the netmap refresh thread, which owns the control session. If the control
//! plane or the disk fails, forwarding continues and the counts wait.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Duration;

#[cfg(unix)]
pub use collecting::Auditor;

/// The longest the daemon's exit waits for [`Auditor::finish`]. The refresh
/// thread can be busy with a stalled control server when it is asked.
const FLUSH_LIMIT: Duration = Duration::from_secs(5);

/// `[traffic_audit]`, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub spool_dir: PathBuf,
    pub window: Duration,
}

/// What the control plane last said about this node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Role {
    /// Nothing yet. Traffic is counted, but whose it is cannot be recorded.
    #[default]
    Unknown,
    NotAven,
    /// An Aven, whose rows must carry this account reference.
    Aven(String),
}

/// One node's bytes: its 32-byte handle, received from it, sent to it.
pub type Forwarded = ([u8; 32], u64, u64);

/// Lets the daemon, which otherwise exits on the spot, wait for the refresh
/// thread to save the last window.
#[derive(Debug, Default)]
pub struct Flush {
    requested: AtomicBool,
    done: Mutex<bool>,
    changed: Condvar,
}

impl Flush {
    /// Ask for the last window to be saved, and wait until it is or time is up.
    pub fn run(&self) {
        self.requested.store(true, Ordering::Release);
        let done = self.done.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = self
            .changed
            .wait_timeout_while(done, FLUSH_LIMIT, |done| !*done);
    }

    #[must_use]
    pub fn requested(&self) -> bool {
        self.requested.load(Ordering::Acquire)
    }

    pub fn finished(&self) {
        *self.done.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.changed.notify_all();
    }
}

/// The spool requires a Unix filesystem, and only Linux can be an Aven.
#[cfg(not(unix))]
#[derive(Debug)]
pub struct Auditor;

#[cfg(not(unix))]
// The same signatures as the real one, so that callers need no `cfg`.
#[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
impl Auditor {
    /// # Errors
    /// Always.
    pub fn open(_settings: &Settings) -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "[traffic_audit] requires a Unix host",
        ))
    }

    pub fn collect(&mut self, _role: &Role, _drain: impl FnOnce() -> Vec<Forwarded>) {}

    /// # Errors
    /// Never.
    pub async fn deliver(
        &mut self,
        _client: &mut crate::control::Client,
    ) -> Result<(), crate::control::Error> {
        Ok(())
    }

    pub async fn finish(
        self,
        _client: &mut crate::control::Client,
        _drain: impl Fn() -> Vec<Forwarded>,
    ) {
    }
}

#[cfg(unix)]
mod collecting {
    use std::io;
    use std::time::{Duration, Instant};

    use karst_control_client::transport::pb::KarstTrafficAuditKind;
    use karst_usage_report::{Collector, NodeUsage, Now};

    use super::{Forwarded, Role, Settings};
    use crate::control::{Client, Error};

    /// The longest a failed upload waits; a shorter window retries sooner.
    const RETRY_MAX: Duration = Duration::from_secs(60);
    /// How long a stopping daemon spends delivering its last window. What it
    /// cannot deliver stays on disk for the next start.
    const FINAL_UPLOAD: Duration = Duration::from_secs(2);

    /// Collects windows into the spool and delivers them.
    #[derive(Debug)]
    pub struct Auditor {
        collector: Collector,
        window: Duration,
        /// The account reference for what is counted now; `None` while this
        /// node is not, or not known to be, an Aven.
        account: Option<String>,
        /// The Aven role ended, and its last window is not saved yet.
        closing: bool,
        /// No window is open: the next one starts when the role does.
        idle: bool,
        next_seal: Instant,
        next_upload: Option<Instant>,
    }

    impl Auditor {
        /// Open the spool and start the first window.
        ///
        /// # Errors
        /// If the spool cannot be used. This should stop the daemon: an
        /// operator who asked for an audit trail must not run without one
        /// unawares.
        pub fn open(settings: &Settings) -> io::Result<Self> {
            let now = Now::read();
            let kind = KarstTrafficAuditKind::AvenUsage;
            let collector = Collector::open(&settings.spool_dir, kind, now)
                .map_err(|e| io::Error::new(e.kind(), format!("traffic_audit.spool_dir: {e}")))?;
            Ok(Self {
                collector,
                window: settings.window,
                account: None,
                closing: false,
                idle: false,
                next_seal: now.mono + settings.window,
                // Batches of an earlier run may be waiting already.
                next_upload: Some(now.mono),
            })
        }

        /// Follow the node's role, and save the window if it is over. `drain`
        /// takes what was forwarded since it was last called.
        pub fn collect(&mut self, role: &Role, drain: impl FnOnce() -> Vec<Forwarded>) {
            self.collect_at(role, drain, Now::read());
        }

        fn collect_at(&mut self, role: &Role, drain: impl FnOnce() -> Vec<Forwarded>, now: Now) {
            let mut drain = Some(drain);
            let mut take = || drain.take().map_or_else(Vec::new, |drain| drain());
            match role {
                Role::Aven(account) if self.account.as_ref() == Some(account) => {}
                Role::Aven(account) => {
                    if self.account.is_some() {
                        self.add(take());
                    } else if self.idle {
                        self.collector.restart(now);
                        self.idle = false;
                    }
                    if self.account.is_none() {
                        tracing::info!("karstd: traffic audit: reporting per-node usage");
                        self.next_seal = now.mono + self.window;
                    }
                    self.account = Some(account.clone());
                    self.closing = false;
                }
                Role::NotAven if self.account.is_some() => {
                    tracing::info!("karstd: traffic audit: no longer an aven; reporting stops");
                    self.add(take());
                    self.account = None;
                    self.closing = true;
                    self.next_seal = now.mono;
                }
                Role::NotAven if !self.closing && !self.idle => {
                    // Counted on a cached netmap that is out of date. Nothing
                    // says which account it belongs to.
                    drop(take());
                    self.idle = true;
                }
                // A control plane that cannot be reached, or cannot say, does
                // not end a window that is being counted.
                Role::Unknown | Role::NotAven => {}
            }
            if (self.account.is_some() || self.closing) && now.mono >= self.next_seal {
                self.add(take());
                if self.seal(now) && self.closing {
                    self.closing = false;
                    self.idle = true;
                }
            }
        }

        fn add(&mut self, forwarded: Vec<Forwarded>) {
            let account = &self.account;
            self.collector
                .add(
                    forwarded
                        .into_iter()
                        .map(|(node_id, bytes_in, bytes_out)| NodeUsage {
                            node_id,
                            account: account.clone(),
                            bytes_in,
                            bytes_out,
                        }),
                );
        }

        fn seal(&mut self, now: Now) -> bool {
            self.next_seal = now.mono + self.window;
            match self.collector.seal(now) {
                Ok(()) => {
                    self.next_upload.get_or_insert(now.mono);
                    true
                }
                Err(e) => {
                    tracing::warn!(
                        "karstd: traffic audit: saving a window: {e}; its counts are kept \
                         for the next one"
                    );
                    false
                }
            }
        }

        /// Send the oldest waiting batch, if one is due. One at a time, so
        /// that a backlog never holds up the netmap.
        ///
        /// # Errors
        /// If the upload failed. The client has then dropped its connection.
        pub async fn deliver(&mut self, client: &mut Client) -> Result<(), Error> {
            if self.next_upload.is_none_or(|at| Instant::now() < at)
                || !client.accepts_traffic_audit()
            {
                return Ok(());
            }
            let retry = Some(Instant::now() + self.window.min(RETRY_MAX));
            let id = match self.collector.pending() {
                Ok(ids) => ids.first().copied(),
                Err(e) => {
                    tracing::warn!("karstd: traffic audit: reading the spool: {e}");
                    self.next_upload = retry;
                    return Ok(());
                }
            };
            let Some(id) = id else {
                self.next_upload = None;
                return Ok(());
            };
            let body = match self.collector.read(id) {
                Ok(body) => body,
                Err(e) => {
                    tracing::warn!("karstd: traffic audit: skipping an unreadable batch: {e}");
                    return Ok(());
                }
            };
            let reply = match client.upload_traffic_audit(&body).await {
                Ok(reply) => reply,
                Err(e) => {
                    tracing::warn!("karstd: traffic audit: {e}; will retry");
                    self.next_upload = retry;
                    return Err(e);
                }
            };
            match self.collector.settle(id, &body, &reply) {
                Ok(None) => {}
                Ok(Some(reason)) => tracing::warn!(
                    "karstd: traffic audit: the control plane refused a batch: {reason}"
                ),
                Err(e) => {
                    tracing::warn!("karstd: traffic audit: {e}; will retry");
                    self.next_upload = retry;
                }
            }
            Ok(())
        }

        /// Save the last window, try briefly to deliver it, and record a clean
        /// stop. `drain` is as for [`Self::collect`].
        pub async fn finish(mut self, client: &mut Client, drain: impl Fn() -> Vec<Forwarded>) {
            if !self.close(&drain, true) {
                return;
            }
            self.next_upload = Some(Instant::now());
            let _ = tokio::time::timeout(FINAL_UPLOAD, async {
                // Ends when nothing is left, on a failure, or without a session.
                while self.next_upload.is_some_and(|at| at <= Instant::now())
                    && client.accepts_traffic_audit()
                    && self.deliver(client).await.is_ok()
                {}
            })
            .await;
            // The datapath was still running during the upload.
            if self.close(&drain, false) {
                if let Err(e) = self.collector.clean_shutdown() {
                    tracing::warn!("karstd: traffic audit: recording a clean stop: {e}");
                }
            }
        }

        /// Returns whether everything counted so far is on disk.
        fn close(&mut self, drain: impl Fn() -> Vec<Forwarded>, even_if_empty: bool) -> bool {
            let rest = drain();
            if self.account.is_none() && !self.closing {
                return rest.is_empty();
            }
            let empty = rest.is_empty();
            self.add(rest);
            (empty && !even_if_empty) || self.seal(Now::read())
        }
    }

    #[cfg(test)]
    #[allow(clippy::unwrap_used, clippy::indexing_slicing)]
    mod tests {
        use super::*;
        use crate::scratch::Scratch;
        use karst_control_client::transport::pb;
        use prost::Message as _;

        const WINDOW: Duration = Duration::from_secs(60);

        struct Fixture {
            auditor: Auditor,
            start: Now,
            _dir: Scratch,
        }

        impl Fixture {
            fn new(name: &str) -> Self {
                let dir = Scratch::new(name);
                let auditor = Auditor::open(&Settings {
                    spool_dir: dir.join("spool"),
                    window: WINDOW,
                })
                .unwrap();
                Self {
                    auditor,
                    start: Now::read(),
                    _dir: dir,
                }
            }

            /// One tick at `secs`, with `bytes` forwarded for node 1 since the
            /// last drain. Returns whether they were taken.
            fn tick(&mut self, role: &Role, secs: u64, bytes: u64) -> bool {
                let now = Now {
                    wall: self.start.wall + Duration::from_secs(secs),
                    mono: self.start.mono + Duration::from_secs(secs),
                };
                let mut taken = false;
                self.auditor.collect_at(
                    role,
                    || {
                        taken = true;
                        vec![([1; 32], bytes, 0)]
                    },
                    now,
                );
                taken
            }

            /// (seconds covered, account, bytes in) of every row, and `None`
            /// for a batch without rows.
            fn sealed(&mut self) -> Vec<(i64, Option<(String, u64)>)> {
                let mut out = Vec::new();
                for id in self.auditor.collector.pending().unwrap() {
                    let body = self.auditor.collector.read(id).unwrap();
                    let batch = pb::KarstTrafficAuditBatch::decode(body.as_slice()).unwrap();
                    let secs = (batch.window_end_us - batch.window_start_us + 500_000) / 1_000_000;
                    if batch.rows.is_empty() {
                        out.push((secs, None));
                    }
                    for row in batch.rows {
                        assert_eq!(row.kind, KarstTrafficAuditKind::AvenUsage as i32);
                        out.push((secs, Some((row.account_mapping, row.bytes_in))));
                    }
                }
                out
            }
        }

        fn aven(account: &str) -> Role {
            Role::Aven(account.to_owned())
        }

        fn row(account: &str, bytes: u64) -> (String, u64) {
            (account.to_owned(), bytes)
        }

        #[test]
        fn counts_wait_until_the_account_is_known() {
            let mut f = Fixture::new("audit-wait");
            assert!(!f.tick(&Role::Unknown, 300, 5));
            assert!(!f.tick(&aven("a"), 310, 5));
            assert!(f.tick(&aven("a"), 370, 7));
            assert_eq!(f.sealed(), [(370, Some(row("a", 7)))]);
        }

        #[test]
        fn an_unreachable_control_plane_does_not_stop_the_windows() {
            let mut f = Fixture::new("audit-offline");
            f.tick(&aven("a"), 0, 0);
            assert!(f.tick(&Role::Unknown, 60, 3));
            assert!(!f.tick(&Role::Unknown, 100, 3));
            assert_eq!(f.sealed(), [(60, Some(row("a", 3)))]);
        }

        #[test]
        fn a_node_that_is_not_an_aven_reports_nothing() {
            let mut f = Fixture::new("audit-never");
            for secs in [0, 60, 600] {
                f.tick(&Role::NotAven, secs, 9);
            }
            assert_eq!(f.sealed(), []);
        }

        #[test]
        fn losing_the_role_saves_what_was_counted_and_regaining_it_starts_afresh() {
            let mut f = Fixture::new("audit-role");
            f.tick(&aven("a"), 0, 0);
            assert!(f.tick(&Role::NotAven, 20, 4));
            assert_eq!(f.sealed(), [(20, Some(row("a", 4)))]);
            f.tick(&Role::NotAven, 500, 0);
            f.tick(&aven("a"), 1000, 0);
            assert!(f.tick(&aven("a"), 1060, 6));
            assert_eq!(
                f.sealed(),
                [(20, Some(row("a", 4))), (60, Some(row("a", 6)))],
                "the time without the role is not covered"
            );
        }

        #[test]
        fn a_new_account_never_receives_the_old_ones_bytes() {
            let mut f = Fixture::new("audit-account");
            f.tick(&aven("a"), 0, 0);
            assert!(f.tick(&aven("b"), 30, 4));
            assert!(f.tick(&aven("b"), 60, 6));
            let mut got = f.sealed();
            got.sort();
            assert_eq!(got, [(60, Some(row("a", 4))), (60, Some(row("b", 6)))]);
        }

        #[test]
        fn a_final_window_is_saved_even_when_empty_but_only_once() {
            let mut f = Fixture::new("audit-close");
            f.tick(&aven("a"), 0, 0);
            assert!(f.auditor.close(Vec::new, true));
            assert!(f.auditor.close(Vec::new, false));
            assert_eq!(f.sealed().len(), 1);
            assert!(f.auditor.close(|| vec![([1; 32], 8, 0)], false));
            assert!(f.sealed().iter().any(|(_, r)| *r == Some(row("a", 8))));
        }

        #[test]
        fn counts_without_an_account_are_not_called_a_clean_stop() {
            let mut f = Fixture::new("audit-unknown");
            assert!(f.auditor.close(Vec::new, true));
            assert!(!f.auditor.close(|| vec![([1; 32], 8, 0)], true));
            assert_eq!(f.sealed(), []);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Flush;

    #[test]
    fn a_flush_returns_as_soon_as_the_window_is_saved() {
        let flush = Flush::default();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !flush.requested() {
                    std::thread::yield_now();
                }
                flush.finished();
            });
            let start = std::time::Instant::now();
            flush.run();
            assert!(start.elapsed() < super::FLUSH_LIMIT);
        });
    }
}
