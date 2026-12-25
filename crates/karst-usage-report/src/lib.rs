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
//! filesystem, so on other systems only the types in this module exist.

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

/// Where a node's traffic went, as the node addressed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Destination {
    pub ip: std::net::IpAddr,
    /// 0 for a protocol without ports.
    pub port: u16,
    pub protocol: u8,
}

/// A destination and how it was reached.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Contact {
    pub destination: Destination,
    /// Through an exit route, and not a subnet route.
    pub exit: bool,
    /// Through an exit, the host name the node asked for, where TLS shows
    /// one. On a subnet route, the name a plain DNS query asked a resolver
    /// that an administrator marked as their own (ADR-0082 §2).
    pub host: Option<std::sync::Arc<str>>,
}

/// What one node exchanged with one destination, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowUsage {
    pub usage: NodeUsage,
    pub contact: Contact,
    pub first_seen: std::time::SystemTime,
    pub last_seen: std::time::SystemTime,
}
