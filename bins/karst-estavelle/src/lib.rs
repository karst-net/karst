// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

#![forbid(unsafe_code)]
//! `karst-relay` — the Ponor relay server.
//!
//! Implements `spec/ponor-v1.md`. The protocol itself lives in
//! `karst-estavelle-proto`; this crate is the server around it.
//!
//! A library beside the binary, for the same reason `karstd` has one: the
//! forwarding core is worth integration-testing, and a `[[bin]]`-only package
//! cannot be imported from `tests/`.

pub mod channel_report;
pub mod cloud_location;
pub mod config;
pub mod credits;
pub mod http;
pub mod hub;
pub mod limits;
pub mod mesh;
pub mod metrics;
pub mod quic;
pub mod reflect;
pub mod roster;
pub mod roster_pull;
pub mod server;
pub mod sign;
pub mod telemetry;
pub mod tls;
pub mod traffic_audit;
pub mod usage;
