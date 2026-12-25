// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

// ADR-0030 permits `unsafe` in this crate, as narrowly as ADR-0003 already
// holds `karst-tun` to: confined to `run.rs`'s `adopt_tun`, which carries its
// own `#[allow(unsafe_code)]` and states its own argument. Nothing else here
// needs it, which is what `deny` (rather than a blanket `allow`) still
// enforces — only that one function may opt back in.
#![deny(unsafe_code)]
//! `karstd` — the node agent.
//!
//! Joins the two halves built so far: [`karst_tun`] takes packets from the host
//! kernel, [`karst_node`] encrypts them, and [`karst_transport`] puts them on
//! the wire. Everything protocol-shaped lives in the crates; this binary is
//! configuration, routing and an event loop.
//!
//! Phase 2 had no control server, so the roster came from a TOML file
//! ([`config`]). Phase 3 adds the other source: [`netmap`] holds what the
//! coordination server sent, and produces the same peer types, so the datapath
//! below cannot tell where a peer came from.

pub mod anchor_probe;
pub mod aven;
pub mod bedrock;
pub mod build_identity;
pub mod compliance;
pub mod config;
pub mod control;
pub mod destinations;
pub mod disco;
pub mod dns;
pub mod dns_query;
pub mod engine;
pub mod enrollment;
pub mod ephemeral_anchor_probe;
pub mod exit_node;
pub mod exit_policy;
pub mod filetransfer;
pub mod filter;
pub mod flow;
pub mod home;
pub mod ipc;
mod metrics_http;
pub mod nat64;
pub mod netmap;
pub mod ondemand;
pub mod portmap;
mod publish;
mod pump;
pub mod relay;
pub mod relay_tls;
pub mod route_offer;
pub mod routing;
pub mod run;
#[cfg(test)]
mod scratch;
pub mod service_windows;
pub mod setup;
pub mod sni;
mod socks5;
pub mod trace_export;
pub mod traffic_audit;
pub mod wake;
pub mod zone_route;

pub use config::{Config, ConfigError};
pub use engine::Engine;
pub use filter::PacketFilter;
pub use netmap::Netmap;
pub use routing::{AllowedIps, InterfaceAddress, Prefix};

/// The exact release this binary was built from — `build.rs` reads
/// `KARST_VERSION` (scripts/release-version.sh's third output line) at
/// compile time, so this is the pushed tag (`v0.1.0-rc.6`) on a release
/// build, `0.0.0+git.<sha>` on an untagged CI build, or `dev` for a plain
/// local `cargo build`. `karstd --version`, `karst --version`, and karstd's
/// first startup log line all report this — `karst-cli` reads it from here
/// rather than running its own `build.rs`, so the daemon and the CLI that
/// talks to it can never disagree about which build either one is.
pub const VERSION: &str = env!("KARST_VERSION");

/// Source commit of the running agent, or `unknown` for source archives without
/// a `KARST_REVISION` build override. This is not an artifact digest.
pub const REVISION: &str = env!("KARST_REVISION");

/// Fill a buffer from the operating system's CSPRNG.
///
/// Handshakes need fresh randomness per attempt, and the sans-io crates take it
/// as an argument rather than reaching for it themselves (ADR-0003). This is
/// the one place the daemon asks the OS.
///
/// # Panics
/// If the OS entropy source fails. There is no safe way to continue: every
/// alternative — a counter, a hash of the clock — produces a handshake that
/// looks fine and is not.
#[must_use]
pub fn random_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    #[allow(clippy::panic)]
    if let Err(e) = getrandom::fill(&mut seed) {
        panic!("the OS entropy source failed ({e}); refusing to generate a handshake without it");
    }
    seed
}
