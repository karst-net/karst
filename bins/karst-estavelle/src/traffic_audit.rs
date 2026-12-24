// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Report which nodes used this relay, how much and when — ADR-0082.
//!
//! Off unless `[traffic_audit]` is configured, and never on a forwarding
//! path: once per window the hub's own per-connection counters are read, the
//! difference is written to disk, and a background task delivers it over the
//! control channel. A relay that cannot reach the control plane, or cannot
//! write, keeps forwarding; counts it could not write are carried into a
//! later, longer window.
//!
//! The control plane learns only a node's identifier and the opaque account
//! reference it put in the roster itself.

#[cfg(not(unix))]
use std::sync::Arc;

#[cfg(not(unix))]
use crate::config::{Telemetry, TrafficAudit};
#[cfg(not(unix))]
use crate::server::Ctx;

#[cfg(unix)]
pub use collector::Runtime;

#[cfg(not(unix))]
#[derive(Debug)]
pub struct Runtime;

#[cfg(not(unix))]
impl Runtime {
    /// # Errors
    /// Always: the spool requires a Unix filesystem.
    pub fn start(
        _cfg: &TrafficAudit,
        _telemetry: Option<&Telemetry>,
        _ctx: Arc<Ctx>,
    ) -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "traffic audit requires Unix",
        ))
    }

    /// # Errors
    /// Never.
    pub async fn finish(self) -> Result<(), tokio::task::JoinError> {
        Ok(())
    }
}

#[cfg(unix)]
mod collector {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io;
    use std::path::Path;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use karst_control_client::transport::pb;
    use pb::karst_traffic_audit_ack::Status;
    use pb::KarstTrafficAuditGap as Gap;
    use prost::Message as _;
    use sha2::{Digest as _, Sha256};

    use crate::channel_report::{self, Pins};
    use crate::config::{Telemetry, TrafficAudit};
    use crate::hub::{Id, NodeUsage};
    use crate::server::Ctx;
    use crate::usage::spool::{BatchId, Spool};

    /// Must match the Go server's `control.KindTrafficAudit`.
    const KIND_TRAFFIC_AUDIT: u8 = 8;
    /// Must not exceed the Go server's `trafficaudit.MaxRows`.
    const MAX_ROWS: usize = 4096;
    /// How far the wall clock may drift from the monotonic one in a window
    /// before its bounds are declared approximate.
    const CLOCK_TOLERANCE: Duration = Duration::from_secs(2);
    /// Batches per session, and the time a session may take. Telemetry waits
    /// for the session, so a backlog must not hold it for long.
    const SESSION_BATCHES: usize = 16;
    const SESSION_TIMEOUT: Duration = Duration::from_secs(20);
    /// The longest a failed upload waits; a shorter window retries sooner.
    const RETRY_MAX: Duration = Duration::from_secs(60);
    /// How long a stopping relay spends delivering its last window. What it
    /// cannot deliver stays on disk for the next start.
    const FINAL_UPLOAD: Duration = Duration::from_secs(5);

    #[derive(Debug, Clone, Copy)]
    struct Now {
        wall: SystemTime,
        mono: Instant,
    }

    impl Now {
        fn read() -> Self {
            Self {
                wall: SystemTime::now(),
                mono: Instant::now(),
            }
        }
    }

    fn micros(t: SystemTime) -> i64 {
        t.duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .unwrap_or(0)
    }

    /// Everything that touches the disk. Synchronous; the task runs it off
    /// the async threads.
    #[derive(Debug)]
    struct Collector {
        spool: Spool,
        window_start: Now,
        rows: BTreeMap<(Id, Option<String>), (u64, u64)>,
        gaps: BTreeSet<i32>,
        /// Unreadable batches, already logged and no longer attempted.
        unreadable: BTreeSet<BatchId>,
    }

    impl Collector {
        fn open(path: &Path, now: Now) -> io::Result<Self> {
            let spool = Spool::open(path)?;
            let mut gaps = BTreeSet::new();
            if spool.recovered_unclean() {
                gaps.insert(Gap::UncleanRestart as i32);
            }
            Ok(Self {
                spool,
                window_start: now,
                rows: BTreeMap::new(),
                gaps,
                unreadable: BTreeSet::new(),
            })
        }

        /// Close the window at `now` and write it out. A window without rows
        /// is written too: it is what tells "no traffic" from "no relay".
        ///
        /// On failure whatever was not written stays for the next call.
        fn seal(&mut self, usage: Vec<NodeUsage>, now: Now) -> io::Result<()> {
            for node in usage {
                let total = self.rows.entry((node.node_id, node.account)).or_default();
                total.0 = total.0.saturating_add(node.bytes_in);
                total.1 = total.1.saturating_add(node.bytes_out);
            }
            let elapsed = now.mono.duration_since(self.window_start.mono);
            let start = micros(self.window_start.wall);
            let expected = self.window_start.wall + elapsed;
            let drift = now
                .wall
                .duration_since(expected)
                .unwrap_or_else(|behind| behind.duration());
            if drift > CLOCK_TOLERANCE {
                self.gaps.insert(Gap::Clock as i32);
            }
            let end = micros(now.wall).max(start.saturating_add(1));

            loop {
                let keys: Vec<_> = self.rows.keys().take(MAX_ROWS).cloned().collect();
                let id = self.spool.reserve()?;
                let batch = pb::KarstTrafficAuditBatch {
                    epoch: id.epoch.to_vec(),
                    sequence: id.sequence,
                    window_start_us: start,
                    window_end_us: end,
                    gaps: self.gaps.iter().copied().collect(),
                    rows: keys
                        .iter()
                        .filter_map(|key| {
                            let (bytes_in, bytes_out) = *self.rows.get(key)?;
                            Some(pb::KarstTrafficAuditRow {
                                kind: pb::KarstTrafficAuditKind::EstavelleUsage as i32,
                                source_node_id: key.0.to_vec(),
                                account_mapping: key.1.clone().unwrap_or_default(),
                                bytes_in,
                                bytes_out,
                            })
                        })
                        .collect(),
                };
                self.write(id, &batch.encode_to_vec())?;
                self.gaps.clear();
                for key in &keys {
                    self.rows.remove(key);
                }
                if self.rows.is_empty() {
                    break;
                }
            }
            self.window_start = now;
            Ok(())
        }

        fn write(&mut self, id: BatchId, body: &[u8]) -> io::Result<()> {
            match self.spool.put(id, body) {
                // The batch can be in place although the last sync failed. It
                // will be sent, so its rows must not be counted again.
                Err(_) if self.spool.read(id).is_ok_and(|stored| stored == body) => Ok(()),
                result => result,
            }
        }

        /// Batches to send, oldest first by producer run.
        fn pending(&self) -> io::Result<Vec<BatchId>> {
            let mut ids = self.spool.pending()?;
            ids.retain(|id| !self.unreadable.contains(id));
            Ok(ids)
        }

        fn read(&mut self, id: BatchId) -> Option<Vec<u8>> {
            match self.spool.read(id) {
                Ok(body) => Some(body),
                Err(e) => {
                    eprintln!("karst-estavelle: traffic audit: skipping an unreadable batch: {e}");
                    self.unreadable.insert(id);
                    None
                }
            }
        }

        /// Delete a batch the control plane has settled.
        fn settle(
            &mut self,
            id: BatchId,
            body: &[u8],
            ack: &pb::KarstTrafficAuditAck,
        ) -> Result<(), String> {
            let digest: [u8; 32] = Sha256::digest(body).into();
            if ack.digest != digest {
                return Err("the acknowledgment is for a different batch".to_owned());
            }
            match Status::try_from(ack.status) {
                Ok(Status::Stored) => {}
                Ok(Status::Rejected) => {
                    eprintln!(
                        "karst-estavelle: traffic audit: the control plane refused a batch: {}",
                        ack.reason.escape_debug()
                    );
                    self.gaps.insert(Gap::RejectedBatch as i32);
                }
                _ => return Err("the acknowledgment has no known status".to_owned()),
            }
            self.spool
                .acknowledge(id, &digest)
                .map_err(|e| e.to_string())
        }
    }

    /// The running collector and uploader.
    #[derive(Debug)]
    pub struct Runtime {
        stop: tokio::sync::oneshot::Sender<()>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Runtime {
        /// Open the spool and start collecting. Call before accepting
        /// clients, so that none is admitted uncounted.
        ///
        /// # Errors
        /// If the control channel is not configured or the spool cannot be
        /// opened. Both are fatal: an operator who asked for an audit trail
        /// must not run without one unawares.
        pub fn start(
            cfg: &TrafficAudit,
            telemetry: Option<&Telemetry>,
            ctx: Arc<Ctx>,
        ) -> io::Result<Self> {
            let invalid = |message: String| io::Error::new(io::ErrorKind::InvalidInput, message);
            let telemetry = telemetry.ok_or_else(|| {
                invalid("traffic_audit requires [telemetry] with the control channel pins".into())
            })?;
            let pins = channel_report::pins_from_config(telemetry)
                .map_err(invalid)?
                .ok_or_else(|| {
                    invalid(
                        "traffic_audit requires telemetry.control_kem_pin and \
                         telemetry.control_verify_pin"
                            .into(),
                    )
                })?;
            let collector = Collector::open(&cfg.spool_dir, Now::read())
                .map_err(|e| io::Error::new(e.kind(), format!("traffic_audit.spool_dir: {e}")))?;
            ctx.collect_node_usage();
            eprintln!(
                "karst-estavelle: reporting per-node usage to {} every {}s",
                telemetry.control_url, cfg.window_secs
            );
            let (stop, stopped) = tokio::sync::oneshot::channel();
            let task = Task {
                collector: Arc::new(Mutex::new(collector)),
                control_url: telemetry.control_url.clone(),
                pins,
                ctx,
            };
            Ok(Self {
                stop,
                task: tokio::spawn(task.run(Duration::from_secs(cfg.window_secs), stopped)),
            })
        }

        /// Seal the last window, try briefly to deliver it, and stop. Call
        /// once every client is gone.
        ///
        /// # Errors
        /// If the background task panicked.
        pub async fn finish(self) -> Result<(), tokio::task::JoinError> {
            let _ = self.stop.send(());
            self.task.await
        }
    }

    struct Task {
        collector: Arc<Mutex<Collector>>,
        control_url: String,
        pins: Pins,
        ctx: Arc<Ctx>,
    }

    impl Task {
        async fn run(self, window: Duration, mut stopped: tokio::sync::oneshot::Receiver<()>) {
            let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + window, window);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Batches of an earlier run may be waiting already.
            let mut next_upload = Some(tokio::time::Instant::now());
            loop {
                let upload = async {
                    match next_upload {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                    self.upload().await
                };
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    _ = tick.tick() => {
                        // An upload cut off here is repeated in full, which
                        // the control plane recognizes.
                        self.seal().await;
                        next_upload = next_upload.or_else(|| Some(tokio::time::Instant::now()));
                    }
                    result = upload => next_upload = match result {
                        Ok(true) => Some(tokio::time::Instant::now()),
                        Ok(false) => None,
                        Err(e) => {
                            eprintln!("karst-estavelle: traffic audit: {e}; will retry");
                            Some(tokio::time::Instant::now() + window.min(RETRY_MAX))
                        }
                    },
                }
            }

            let sealed = self.seal().await;
            let deliver = async {
                while self.upload().await? {}
                Ok::<_, String>(())
            };
            match tokio::time::timeout(FINAL_UPLOAD, deliver).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!(
                    "karst-estavelle: traffic audit: {e}; undelivered reports stay in the spool"
                ),
                Err(_) => eprintln!(
                    "karst-estavelle: traffic audit: ran out of time; undelivered reports stay in the spool"
                ),
            }
            if sealed {
                let result = self.blocking(|c| c.spool.clean_shutdown()).await;
                if let Err(e) = result.and_then(|r| r.map_err(|e| e.to_string())) {
                    eprintln!("karst-estavelle: traffic audit: recording a clean stop: {e}");
                }
            }
        }

        async fn blocking<T: Send + 'static>(
            &self,
            f: impl FnOnce(&mut Collector) -> T + Send + 'static,
        ) -> Result<T, String> {
            let collector = Arc::clone(&self.collector);
            tokio::task::spawn_blocking(move || {
                f(&mut collector.lock().unwrap_or_else(PoisonError::into_inner))
            })
            .await
            .map_err(|e| e.to_string())
        }

        async fn seal(&self) -> bool {
            let usage = self.ctx.drain_node_usage();
            let now = Now::read();
            let result = self.blocking(move |c| c.seal(usage, now)).await;
            match result.and_then(|r| r.map_err(|e| e.to_string())) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!(
                        "karst-estavelle: traffic audit: saving a window: {e}; \
                         its counts are kept for the next one"
                    );
                    false
                }
            }
        }

        /// Deliver up to one session's worth of batches. Returns whether more
        /// are waiting.
        async fn upload(&self) -> Result<bool, String> {
            let pending = self
                .blocking(|c| c.pending())
                .await?
                .map_err(|e| format!("reading the spool: {e}"))?;
            if pending.is_empty() {
                return Ok(false);
            }
            let _session = self.ctx.control_session.lock().await;
            tokio::time::timeout(SESSION_TIMEOUT, self.session(&pending))
                .await
                .map_err(|_| "the control plane did not answer in time".to_owned())??;
            Ok(pending.len() > SESSION_BATCHES)
        }

        async fn session(&self, pending: &[BatchId]) -> Result<(), String> {
            let mut conn =
                channel_report::open(&self.control_url, &self.pins, &self.ctx.identity).await?;
            for &id in pending.iter().take(SESSION_BATCHES) {
                let Some(body) = self.blocking(move |c| c.read(id)).await? else {
                    continue;
                };
                let mut payload = Vec::with_capacity(1 + body.len());
                payload.push(KIND_TRAFFIC_AUDIT);
                payload.extend_from_slice(&body);
                let reply = conn
                    .request(&payload)
                    .await
                    .map_err(|e| channel_report::transport_error_string(&e))?;
                let ack = pb::KarstTrafficAuditAck::decode(reply.as_slice())
                    .map_err(|e| format!("unreadable acknowledgment: {e}"))?;
                self.blocking(move |c| c.settle(id, &body, &ack)).await??;
            }
            Ok(())
        }
    }

    #[cfg(test)]
    #[allow(clippy::unwrap_used, clippy::indexing_slicing)]
    mod tests {
        use super::*;
        use std::path::PathBuf;

        struct Temp(PathBuf);
        impl Temp {
            fn new() -> Self {
                let mut name = [0u8; 8];
                getrandom::fill(&mut name).unwrap();
                Self(
                    std::env::temp_dir()
                        .join(format!("karst-audit-{:x}", u64::from_ne_bytes(name))),
                )
            }
        }
        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn at(start: Now, secs: u64) -> Now {
            Now {
                wall: start.wall + Duration::from_secs(secs),
                mono: start.mono + Duration::from_secs(secs),
            }
        }

        fn node(n: u16, bytes: u64) -> NodeUsage {
            let mut node_id = [0; 32];
            node_id[..2].copy_from_slice(&n.to_be_bytes());
            NodeUsage {
                node_id,
                account: Some("a".repeat(64)),
                bytes_in: bytes,
                bytes_out: 2 * bytes,
            }
        }

        fn stored(c: &mut Collector) -> Vec<(BatchId, Vec<u8>, pb::KarstTrafficAuditBatch)> {
            c.pending()
                .unwrap()
                .into_iter()
                .map(|id| {
                    let body = c.read(id).unwrap();
                    let batch = pb::KarstTrafficAuditBatch::decode(body.as_slice()).unwrap();
                    (id, body, batch)
                })
                .collect()
        }

        fn ack(body: &[u8], status: Status) -> pb::KarstTrafficAuditAck {
            pb::KarstTrafficAuditAck {
                status: status as i32,
                digest: Sha256::digest(body).to_vec(),
                reason: String::new(),
            }
        }

        #[test]
        fn windows_follow_one_another_and_empty_ones_are_reported() {
            let dir = Temp::new();
            let t0 = Now::read();
            let mut c = Collector::open(&dir.0, t0).unwrap();
            c.seal(vec![node(1, 10)], at(t0, 60)).unwrap();
            c.seal(vec![], at(t0, 120)).unwrap();
            let got = stored(&mut c);
            assert_eq!(got.len(), 2);
            assert_eq!(got[0].2.epoch, got[0].0.epoch);
            assert_eq!(got[0].2.rows[0].bytes_in, 10);
            assert_eq!(got[0].2.rows[0].bytes_out, 20);
            assert_eq!(got[0].2.rows[0].account_mapping, "a".repeat(64));
            assert!(got[0].2.gaps.is_empty());
            assert!(got[1].2.rows.is_empty());
            assert_eq!(got[0].2.window_end_us, got[1].2.window_start_us);
            assert_eq!(got[1].2.window_end_us, micros(at(t0, 120).wall));
        }

        #[test]
        fn a_large_window_is_split_without_losing_or_repeating_rows() {
            let dir = Temp::new();
            let t0 = Now::read();
            let mut c = Collector::open(&dir.0, t0).unwrap();
            let count = u16::try_from(MAX_ROWS + 1).unwrap();
            c.seal((0..count).map(|n| node(n, 1)).collect(), at(t0, 60))
                .unwrap();
            let got = stored(&mut c);
            let sizes: Vec<_> = got.iter().map(|(_, _, b)| b.rows.len()).collect();
            assert_eq!(sizes, [MAX_ROWS, 1]);
        }

        #[test]
        fn counts_that_cannot_be_written_move_to_the_next_window() {
            let dir = Temp::new();
            let t0 = Now::read();
            let mut c = Collector::open(&dir.0, t0).unwrap();
            let away = dir.0.with_extension("away");
            std::fs::rename(&dir.0, &away).unwrap();
            assert!(c.seal(vec![node(1, 10)], at(t0, 60)).is_err());
            std::fs::rename(&away, &dir.0).unwrap();
            c.seal(vec![node(1, 5), node(2, 1)], at(t0, 120)).unwrap();
            let got = stored(&mut c);
            assert_eq!(got.len(), 1);
            let rows: Vec<_> = got[0].2.rows.iter().map(|r| r.bytes_in).collect();
            assert_eq!(rows, [15, 1]);
            assert_eq!(got[0].2.window_start_us, micros(t0.wall));
        }

        #[test]
        fn only_the_matching_acknowledgment_deletes_a_batch() {
            let dir = Temp::new();
            let t0 = Now::read();
            let mut c = Collector::open(&dir.0, t0).unwrap();
            c.seal(vec![node(1, 10)], at(t0, 60)).unwrap();
            let (id, body, _) = stored(&mut c).remove(0);
            assert!(c.settle(id, &body, &ack(b"other", Status::Stored)).is_err());
            assert!(c
                .settle(id, &body, &ack(&body, Status::Unspecified))
                .is_err());
            assert_eq!(c.pending().unwrap(), [id]);
            c.settle(id, &body, &ack(&body, Status::Stored)).unwrap();
            assert!(c.pending().unwrap().is_empty());
        }

        #[test]
        fn a_refused_batch_is_dropped_and_declared() {
            let dir = Temp::new();
            let t0 = Now::read();
            let mut c = Collector::open(&dir.0, t0).unwrap();
            c.seal(vec![node(1, 10)], at(t0, 60)).unwrap();
            let (id, body, _) = stored(&mut c).remove(0);
            c.settle(id, &body, &ack(&body, Status::Rejected)).unwrap();
            c.seal(vec![], at(t0, 120)).unwrap();
            c.seal(vec![], at(t0, 180)).unwrap();
            let got = stored(&mut c);
            assert_eq!(got[0].2.gaps, [Gap::RejectedBatch as i32]);
            assert!(got[1].2.gaps.is_empty());
        }

        #[test]
        fn undelivered_batches_and_a_crash_survive_a_restart() {
            let dir = Temp::new();
            let t0 = Now::read();
            let mut c = Collector::open(&dir.0, t0).unwrap();
            c.seal(vec![node(1, 10)], at(t0, 60)).unwrap();
            let before = stored(&mut c).remove(0);
            drop(c);

            let mut c = Collector::open(&dir.0, at(t0, 90)).unwrap();
            assert!(stored(&mut c).contains(&before), "byte for byte");
            c.seal(vec![], at(t0, 150)).unwrap();
            let restarted = stored(&mut c)
                .into_iter()
                .find(|(id, ..)| id.epoch == c.spool.epoch())
                .unwrap();
            assert_eq!(restarted.2.gaps, [Gap::UncleanRestart as i32]);
            c.spool.clean_shutdown().unwrap();
            drop(c);

            let c = Collector::open(&dir.0, at(t0, 200)).unwrap();
            assert!(c.gaps.is_empty());
        }

        #[test]
        fn a_clock_step_is_declared_and_never_inverts_the_window() {
            let dir = Temp::new();
            let t0 = Now::read();
            let mut c = Collector::open(&dir.0, t0).unwrap();
            let back = Now {
                wall: t0.wall - Duration::from_secs(3600),
                mono: t0.mono + Duration::from_secs(60),
            };
            c.seal(vec![node(1, 1)], back).unwrap();
            let (_, _, batch) = stored(&mut c).remove(0);
            assert_eq!(batch.gaps, [Gap::Clock as i32]);
            assert!(batch.window_end_us > batch.window_start_us);
        }

        #[test]
        fn a_damaged_batch_does_not_hold_up_the_others() {
            let dir = Temp::new();
            let t0 = Now::read();
            let mut c = Collector::open(&dir.0, t0).unwrap();
            c.seal(vec![node(1, 1)], at(t0, 60)).unwrap();
            c.seal(vec![node(1, 1)], at(t0, 120)).unwrap();
            let ids = c.pending().unwrap();
            let mut files: Vec<_> = std::fs::read_dir(&dir.0)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.extension().is_some_and(|x| x == "batch"))
                .collect();
            files.sort();
            std::fs::write(&files[0], b"damaged").unwrap();
            assert!(c.read(ids[0]).is_none());
            assert_eq!(c.pending().unwrap(), ids[1..]);
        }
    }
}
