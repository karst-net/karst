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
    use std::io;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use karst_control_client::transport::pb::KarstTrafficAuditKind;
    use karst_usage_report::spool::BatchId;
    use karst_usage_report::{request, Collector, Now};

    use crate::channel_report::{self, Pins};
    use crate::config::{Telemetry, TrafficAudit};
    use crate::server::Ctx;

    /// Batches per session, and the time a session may take. Telemetry waits
    /// for the session, so a backlog must not hold it for long.
    const SESSION_BATCHES: usize = 16;
    const SESSION_TIMEOUT: Duration = Duration::from_secs(20);
    /// The longest a failed upload waits; a shorter window retries sooner.
    const RETRY_MAX: Duration = Duration::from_secs(60);
    /// How long a stopping relay spends delivering its last window. What it
    /// cannot deliver stays on disk for the next start.
    const FINAL_UPLOAD: Duration = Duration::from_secs(5);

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
            let kind = KarstTrafficAuditKind::EstavelleUsage;
            let collector = Collector::open(&cfg.spool_dir, kind, Now::read())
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
                let result = self.blocking(Collector::clean_shutdown).await;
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
            let result = self
                .blocking(move |c| {
                    c.add(usage);
                    c.seal(now)
                })
                .await;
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
                let body = match self.blocking(move |c| c.read(id)).await? {
                    Ok(body) => body,
                    Err(e) => {
                        eprintln!(
                            "karst-estavelle: traffic audit: skipping an unreadable batch: {e}"
                        );
                        continue;
                    }
                };
                let reply = conn
                    .request(&request(&body))
                    .await
                    .map_err(|e| channel_report::transport_error_string(&e))?;
                let refused = self
                    .blocking(move |c| c.settle(id, &body, &reply))
                    .await??;
                if let Some(reason) = refused {
                    eprintln!(
                        "karst-estavelle: traffic audit: the control plane refused a batch: {reason}"
                    );
                }
            }
            Ok(())
        }
    }
}
