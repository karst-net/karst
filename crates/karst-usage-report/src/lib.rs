// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Durable reports of who used Karst infrastructure.
//!
//! [`spool`] keeps sealed batches on disk until the control plane has stored
//! them; the relay's billing meter (ADR-0050) uses it too. [`Collector`] turns
//! per-node byte counts into ADR-0082 traffic audit batches in such a spool,
//! for an Estavelle and an Aven alike.
//!
//! Nothing here opens a connection or logs. The spool needs a Unix
//! filesystem, so on other systems only [`NodeUsage`] exists.

#[cfg(unix)]
mod collector;
#[cfg(unix)]
pub mod spool;

#[cfg(unix)]
pub use collector::{request, Collector, Now};

/// The kind byte of a `KarstTrafficAuditBatch` on the control channel. Must
/// match the Go server's `control.KindTrafficAudit`.
pub const KIND_TRAFFIC_AUDIT: u8 = 8;

/// What one node sent and was sent since its reporter last asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeUsage {
    pub node_id: [u8; 32],
    /// The control plane's own account reference; `None` when it gave none.
    pub account: Option<String>,
    pub bytes_in: u64,
    pub bytes_out: u64,
}
