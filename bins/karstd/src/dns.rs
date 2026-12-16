// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Turn authenticated netmap DNS data into the resolver's typed configuration.

#![allow(clippy::missing_errors_doc, clippy::doc_markdown)]
#![cfg_attr(
    test,
    allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)
)]

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use karst_dns::{Config, MeshPeer, Resolver, Route, Transport, Upstream};

use crate::netmap::Netmap;

/// The selected host resolver mechanism. It is owned beside the listeners so
/// the host is changed only after a live stub has successfully bound.
#[derive(Debug)]
pub enum HostRuntime {
    None,
    Resolved(karst_dns::host::Resolved),
    NetworkManager(karst_dns::host::NetworkManager),
    ResolvConf(karst_dns::host::Controller),
    /// macOS's `/etc/resolver` directory, plus the resolver search list
    /// [`karst_dns::host::Macos`] installs alongside it. The variant is
    /// compiled on every platform even though only macOS selects it, so a
    /// Linux build type-checks this path rather than discovering it on the
    /// release runner.
    Macos(karst_dns::host::Macos),
    /// Windows's Name Resolution Policy Table. Unlike [`Self::Macos`], the
    /// underlying `karst_dns::host::Nrpt` type is `cfg(windows)`-gated at
    /// its own source (it depends on `windows-registry`, which does not
    /// build off Windows), so this variant — and every match arm below that
    /// touches it — is gated the same way, rather than compiled everywhere
    /// and merely unreachable off Windows.
    #[cfg(windows)]
    Nrpt {
        host: karst_dns::host::Nrpt,
        /// Same purpose as [`Self::Macos`]'s field of the same name: the
        /// NRPT has no key for a resolver search list either (it only
        /// routes names that arrive already qualified), so the same
        /// once-per-daemon warning applies here.
        announced_search_gap: bool,
    },
    /// macOS's NetworkExtension backend. `NEDNSSettings` — not resolver
    /// files or `scutil` — is what actually applies these, installed by the
    /// embedding `PacketTunnelProvider`'s `setTunnelNetworkSettings` call
    /// (docs/adr/0026-macos-network-extension-backend.md item 4), the same
    /// way item 3 already gives `NEPacketTunnelNetworkSettings` addressing
    /// and routing instead of this process's own `ifconfig`/`route`
    /// shell-out. This variant carries no host handle and does nothing on
    /// apply/revert/observe: a sandboxed system extension has neither
    /// `/etc/resolver` to write nor permission to write it, so pretending
    /// otherwise here would be the same invented-success
    /// `karst_dns::host::macos` already refuses to ship. The DNS state the
    /// extension needs already lives in `config.netmap_dns`, which
    /// `status_json` (`run.rs`) already exposes for its own
    /// `setTunnelNetworkSettings` call to read. Compiled on every platform,
    /// like `Macos` above, so a non-macOS build still type-checks this path.
    NetworkExtension,
}

/// What a mechanism does with the netmap's search domains.
///
/// Reported because every mechanism prints the same `search_domains` list
/// regardless of whether it acts on it: (Windows) `Nrpt` structurally cannot,
/// and `Macos` usually can but reports whether its `scutil` write actually
/// succeeded. An operator reading `search_domains` next to
/// `host_integration = "/etc/resolver"` would otherwise have no way to tell
/// whether a bare `laptop` becomes `laptop.aquifer.karst` — the exact
/// "appeared to succeed and changed nothing" outcome `karst_dns::host::macos`
/// refuses to ship silently.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchList {
    /// The mechanism installs the search domains as a resolver search list, so
    /// a bare name is qualified with each of them in turn.
    Applied,
    /// It does not. Names below the search domains still route to the stub —
    /// that is what the per-domain resolver files do — but they must arrive
    /// fully qualified.
    NotApplied,
}

impl SearchList {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::NotApplied => "not applied",
        }
    }
}

impl HostRuntime {
    /// Select one mechanism. `Auto` prefers resolved because its link routing
    /// domains preserve the host's normal DNS behavior; NetworkManager is the
    /// next choice only when resolved is unavailable.
    pub fn new(
        settings: &crate::config::DnsSettings,
        ifindex: Option<u32>,
        interface: &str,
    ) -> Result<Self, String> {
        use crate::config::HostIntegration;

        let resolved = || {
            let index =
                ifindex.ok_or_else(|| "DNS host integration requires a kernel TUN".to_owned())?;
            let index =
                i32::try_from(index).map_err(|_| "TUN interface index is too large".to_owned())?;
            karst_dns::host::Resolved::connect(index).map_err(|error| error.to_string())
        };
        let network_manager = || {
            karst_dns::host::NetworkManager::connect(interface).map_err(|error| error.to_string())
        };
        let resolvconf = || {
            let controller =
                karst_dns::host::Controller::new(karst_dns::host::ResolvConf::system());
            controller.recover().map_err(|error| error.to_string())?;
            Ok::<_, String>(Self::ResolvConf(controller))
        };
        // `/etc/resolver` files are the whole split-DNS story on macOS: one
        // file per domain, longest suffix wins, and non-mesh names keep the
        // resolvers the host already had. Recovering first is what consumes a
        // record left by a killed daemon before this run can write its own.
        //
        // **`karst-dns` compiles this mechanism everywhere**, so the closure is
        // not `cfg`-gated and every platform type-checks it. Whether it is
        // *selected* is the question below, and off macOS the answer is never.
        #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
        let macos = || {
            let mut host = karst_dns::host::Macos::system();
            host.recover().map_err(|error| error.to_string())?;
            Ok::<_, String>(Self::Macos(host))
        };
        // Unlike `macos` above, `karst_dns::host::Nrpt` does not exist as a
        // type off Windows at all (see the `#[cfg(windows)]` on
        // `Self::Nrpt`), so this closure cannot be written unconditionally
        // the same way — there is nothing to name off-target.
        #[cfg(windows)]
        let nrpt = || {
            let mut host = karst_dns::host::Nrpt::system();
            host.recover().map_err(|error| error.to_string())?;
            Ok::<_, String>(Self::Nrpt {
                host,
                announced_search_gap: false,
            })
        };
        match settings.host_integration {
            HostIntegration::None => Ok(Self::None),
            HostIntegration::Resolved => resolved().map(Self::Resolved),
            HostIntegration::Networkmanager => network_manager().map(Self::NetworkManager),
            HostIntegration::Resolvconf => resolvconf(),
            #[cfg(target_os = "macos")]
            HostIntegration::Macos => macos(),
            // Refused rather than quietly accepted. Writing `/etc/resolver`
            // files on Linux would leave real state on the host and change no
            // resolution whatsoever, which is the worst of both outcomes.
            #[cfg(not(target_os = "macos"))]
            HostIntegration::Macos => Err(
                "dns.host_integration = \"macos\" is the /etc/resolver mechanism \
                 and only macOS reads that directory"
                    .to_owned(),
            ),
            #[cfg(target_os = "windows")]
            HostIntegration::Nrpt => nrpt(),
            // Same posture as `Macos` above, mirrored for the platform that
            // actually reads the NRPT.
            #[cfg(not(target_os = "windows"))]
            HostIntegration::Nrpt => {
                Err("dns.host_integration = \"nrpt\" is the Windows NRPT (Name \
                     Resolution Policy Table) mechanism and only Windows reads it"
                    .to_owned())
            }
            // No host handle to construct — see `Self::NetworkExtension`'s
            // doc comment on why apply/revert/observe are all no-ops here.
            #[cfg(target_os = "macos")]
            HostIntegration::NetworkExtension => Ok(Self::NetworkExtension),
            // Refused off macOS for the same reason `Macos` and `Nrpt` are
            // refused off their own platforms: selectable by name anywhere
            // for a portable config, but this mechanism changes nothing on a
            // platform with no NetworkExtension framework to apply it.
            #[cfg(not(target_os = "macos"))]
            HostIntegration::NetworkExtension => {
                Err("dns.host_integration = \"network-extension\" is macOS's \
                     NetworkExtension/NEDNSSettings mechanism and only macOS has it"
                    .to_owned())
            }
            // macOS: `/etc/resolver` files, which make every mesh name resolve
            // system-wide, plus the resolver search list `karst_dns::host::Macos`
            // installs alongside them so a bare hostname needs no domain either.
            // `karst status` reports whether the search list actually applied.
            #[cfg(target_os = "macos")]
            HostIntegration::Auto => macos(),
            // Windows: the NRPT, the only mechanism this platform implements.
            #[cfg(target_os = "windows")]
            HostIntegration::Auto => nrpt(),
            // None of Linux, macOS or Windows. Every mechanism Karst
            // implements belongs to one of those three, so `Auto` selects
            // nothing rather than falling through to `resolvconf`.
            //
            // **That fall-through would be worse than doing nothing.** It would
            // leave a modified system file, and a revert file for it, on a
            // machine whose resolver may never consult either. Announcing the
            // gap is the honest outcome, and the daemon's DNS resolver still
            // listens for anything pointed at it explicitly.
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            HostIntegration::Auto => {
                tracing::warn!(
                    "karstd: host DNS integration is not implemented on this \
                     platform; mesh names will not resolve system-wide. Set \
                     dns.host_integration explicitly to override."
                );
                Ok(Self::None)
            }
            #[cfg(target_os = "linux")]
            HostIntegration::Auto => {
                if let Ok(value) = resolved() {
                    return Ok(Self::Resolved(value));
                }
                if let Ok(value) = network_manager() {
                    return Ok(Self::NetworkManager(value));
                }
                resolvconf()
            }
        }
    }

    /// Apply the current MagicDNS state, or restore host DNS immediately when
    /// the control plane turns it off.
    pub fn update(&mut self, config: &crate::config::Config) -> Result<(), String> {
        let enabled = config.dns.enabled && config.netmap_dns.magic_dns;
        match self {
            Self::None => Ok(()),
            Self::Resolved(resolved) => {
                if enabled {
                    resolved
                        .apply(
                            config.dns.stub_address,
                            &config.netmap_dns.zone,
                            &config.netmap_dns.search_domains,
                        )
                        .map_err(|error| error.to_string())
                } else {
                    resolved.revert().map_err(|error| error.to_string())
                }
            }
            Self::NetworkManager(network_manager) => {
                if enabled {
                    network_manager
                        .apply(
                            config.dns.stub_address,
                            &config.netmap_dns.zone,
                            &config.netmap_dns.search_domains,
                        )
                        .map_err(|error| error.to_string())
                } else {
                    network_manager.revert().map_err(|error| error.to_string())
                }
            }
            Self::ResolvConf(controller) => controller
                .update(
                    enabled,
                    &config.dns.stub_address.ip().to_string(),
                    &config.netmap_dns.search_domains,
                )
                .map_err(|error| error.to_string()),
            Self::Macos(host) => {
                if enabled {
                    host.apply(
                        config.dns.stub_address,
                        &config.netmap_dns.zone,
                        &config.netmap_dns.search_domains,
                    )
                } else {
                    host.revert()
                }
                .map_err(|error| error.to_string())?;
                warn_flush_error("resolver files", host.flush_error());
                warn_flush_error("resolver search list", host.search_list_error());
                Ok(())
            }
            #[cfg(windows)]
            Self::Nrpt {
                host,
                announced_search_gap,
            } => {
                if enabled {
                    host.apply(
                        config.dns.stub_address,
                        &config.netmap_dns.zone,
                        &config.netmap_dns.search_domains,
                    )
                } else {
                    host.revert()
                }
                .map_err(|error| error.to_string())?;
                warn_search_gap(
                    "NRPT",
                    announced_search_gap,
                    enabled,
                    &config.netmap_dns.search_domains,
                );
                warn_flush_error("NRPT rules", host.flush_error());
                Ok(())
            }
            // `setTunnelNetworkSettings` applies and reverts this, driven by
            // the extension's own `startTunnel`/`stopTunnel`, not by a
            // netmap poll here — see the variant's doc comment.
            Self::NetworkExtension => Ok(()),
        }
    }

    pub fn shutdown(&mut self) -> Result<(), String> {
        match self {
            Self::None => Ok(()),
            Self::Resolved(resolved) => resolved.revert().map_err(|error| error.to_string()),
            Self::NetworkManager(network_manager) => {
                network_manager.revert().map_err(|error| error.to_string())
            }
            Self::ResolvConf(controller) => {
                controller.shutdown().map_err(|error| error.to_string())
            }
            Self::Macos(host) => host.revert().map_err(|error| error.to_string()),
            #[cfg(windows)]
            Self::Nrpt { host, .. } => host.revert().map_err(|error| error.to_string()),
            // Tunnel teardown reverts `NEDNSSettings` on its own; there is no
            // separate host record for this process to revert.
            Self::NetworkExtension => Ok(()),
        }
    }

    /// Read current host ownership without altering host state.
    pub fn observe(&self) -> Result<&'static str, String> {
        match self {
            Self::None => Ok("not configured"),
            Self::Resolved(resolved) => resolved
                .observe()
                .map(|applied| {
                    if applied {
                        "configured"
                    } else {
                        "not configured"
                    }
                })
                .map_err(|error| error.to_string()),
            Self::NetworkManager(network_manager) => network_manager
                .observe()
                .map(|applied| {
                    if applied {
                        "configured"
                    } else {
                        "not configured"
                    }
                })
                .map_err(|error| error.to_string()),
            Self::ResolvConf(controller) => controller
                .observe()
                .map(|applied| {
                    if applied {
                        "configured"
                    } else {
                        "not configured"
                    }
                })
                .map_err(|error| error.to_string()),
            Self::Macos(host) => host
                .observe()
                .map(|applied| {
                    if applied {
                        "configured"
                    } else {
                        "not configured"
                    }
                })
                .map_err(|error| error.to_string()),
            #[cfg(windows)]
            Self::Nrpt { host, .. } => host
                .observe()
                .map(|applied| {
                    if applied {
                        "configured"
                    } else {
                        "not configured"
                    }
                })
                .map_err(|error| error.to_string()),
            // Honest about the gap rather than guessing: this process never
            // applies `NEDNSSettings` and has no API to read back what the
            // extension's own `setTunnelNetworkSettings` call did with it.
            Self::NetworkExtension => {
                Ok("not observable from karstd; applied via NEDNSSettings by the host extension")
            }
        }
    }

    #[must_use]
    pub const fn mechanism(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Resolved(_) => "systemd-resolved",
            Self::NetworkManager(_) => "networkmanager",
            Self::ResolvConf(_) => "resolv.conf",
            Self::Macos(_) => "/etc/resolver",
            #[cfg(windows)]
            Self::Nrpt { .. } => "NRPT",
            Self::NetworkExtension => "NEDNSSettings",
        }
    }

    /// Whether the selected mechanism turns the netmap's search domains into a
    /// resolver search list. See [`SearchList`] for why this is reported at all.
    #[must_use]
    pub const fn search_list(&self) -> SearchList {
        match self {
            // `resolved` sets them as link search domains, NetworkManager as
            // the connection's `dns-search`, and the `resolv.conf` controller
            // writes them to the `search` line. All three qualify a bare name.
            // `NEDNSSettings.searchDomains` is the same kind of first-class
            // field — unlike `/etc/resolver`'s per-domain files, it needs no
            // `scutil` workaround to qualify a bare name — so it belongs in
            // this structural group rather than with `Macos`'s
            // live-success-dependent case below.
            Self::Resolved(_)
            | Self::NetworkManager(_)
            | Self::ResolvConf(_)
            | Self::NetworkExtension => SearchList::Applied,
            // Reflects whether the last `scutil` write actually succeeded —
            // see `karst_dns::host::Macos::search_list_applied`.
            Self::Macos(host) if host.search_list_applied() => SearchList::Applied,
            // No host integration at all, a `scutil` failure, or (Windows)
            // the NRPT, which has no key for a search list at all.
            #[cfg(windows)]
            Self::Nrpt { .. } => SearchList::NotApplied,
            Self::None | Self::Macos(_) => SearchList::NotApplied,
        }
    }
}

/// The netmap asked for a search list and `mechanism` structurally has no key
/// for one. Said once per daemon, not once per netmap poll, because the
/// alternative is an operator who reads `search_domains` in `karst dns
/// status` and concludes that bare names work. Windows's NRPT is the one
/// mechanism left with this gap — `Macos` used to share it, until it started
/// installing a search list via `karst_dns::host::Macos`'s `scutil`
/// mechanism; a failure there is reported through
/// [`warn_flush_error`]/`search_list_error` instead, every poll, since it is
/// a transient condition rather than a structural one.
#[cfg(windows)]
fn warn_search_gap(
    mechanism: &str,
    announced: &mut bool,
    enabled: bool,
    search_domains: &[String],
) {
    if enabled && !*announced && !search_domains.is_empty() {
        *announced = true;
        tracing::warn!(
            "karstd: the netmap supplies search domains {search_domains:?}, and \
             the {mechanism} mechanism has no search list — names below them \
             resolve when fully qualified, but a bare hostname still needs its \
             domain"
        );
    }
}

/// `what` (e.g. "resolver files", "NRPT rules") is already correct on the
/// host by the time this is called; the flush that follows is only what
/// stops the host's own resolver cache serving answers from before the
/// change. Reporting a flush failure as an apply failure would say the
/// opposite of what happened, so it is a warning on its own — shared for the
/// same reason [`warn_search_gap`] is.
fn warn_flush_error(what: &str, detail: Option<&str>) {
    if let Some(detail) = detail {
        tracing::warn!(
            "karstd: {what} applied, but the DNS cache was not flushed \
             ({detail}); names may resolve to their previous answers until the \
             cache expires"
        );
    }
}

/// Undo whatever host DNS integration is currently applied, without a running
/// daemon. This is what `karst dns revert` calls — including from
/// `ExecStopPost=`, where the process that applied the change has already
/// exited and the TUN interface it used may already be gone with it.
///
/// Reconstructing a [`HostRuntime`] recovers the persisted mechanism the same
/// way daemon startup does, then [`HostRuntime::shutdown`] reverts it
/// unconditionally — independent of whether MagicDNS is currently on or off,
/// since the point of this path is a clean host regardless.
///
/// # Errors
/// A string describing the failure. A missing interface is not one: it means
/// the link-scoped mechanisms (`resolved`, NetworkManager) already lost their
/// state along with the interface, which is the outcome revert wants anyway.
pub fn revert_host(settings: &crate::config::DnsSettings, interface: &str) -> Result<(), String> {
    use crate::config::HostIntegration;

    let interface_exists = std::path::Path::new("/sys/class/net")
        .join(interface)
        .exists();
    match settings.host_integration {
        // `NetworkExtension` joins `None` here, not because it is unselected
        // the way `None` is, but because it never writes host state either:
        // this process's own `stopTunnel` already reverts `NEDNSSettings`
        // when the tunnel goes down, leaving nothing for a separate `karst
        // dns revert` invocation to undo.
        HostIntegration::None | HostIntegration::NetworkExtension => Ok(()),
        // The opposite case to the link-scoped one below, and the reason it is
        // named rather than left to fall through: `/etc/resolver` files and
        // NRPT rules are not attached to the interface and outlive it, which
        // is precisely why they must be reverted when the TUN is already
        // gone. Constructing the runtime is what recovers a record a killed
        // daemon left behind.
        HostIntegration::Macos | HostIntegration::Nrpt => {
            HostRuntime::new(settings, None, interface)?.shutdown()
        }
        // A mechanism pinned to a link-scoped backend never touched
        // `resolv.conf`, and the link's own DNS state disappears with it —
        // there is nothing left for either to revert.
        HostIntegration::Resolved | HostIntegration::Networkmanager if !interface_exists => Ok(()),
        _ => {
            let ifindex = std::fs::read_to_string(format!("/sys/class/net/{interface}/ifindex"))
                .ok()
                .and_then(|contents| contents.trim().parse().ok());
            HostRuntime::new(settings, ifindex, interface)?.shutdown()
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("netmap DNS resolver {value:?} is not an IP socket address")]
    Resolver { value: String },
    #[error("netmap peer {peer:?} has invalid mesh address {value:?}")]
    Address { peer: String, value: String },
    #[error("DoT upstream {address}'s SPKI pin is invalid: {reason}")]
    SpkiPin { address: SocketAddr, reason: String },
    #[error(transparent)]
    Config(#[from] karst_dns::Error),
}

/// Reports a successfully forwarded DNS answer — ADR-0068's input for
/// DNS-zone-scoped Gateway affinity. Called with the canonical queried name
/// (lower-case, no trailing root dot — [`karst_dns::canonical_name`]'s form,
/// matching how a `dns_zone` binding is itself stored) and every A/AAAA
/// record the answer carried, each with its own TTL.
///
/// A node with no `dns_zone` binding configured pays for this only as one
/// extra closure call per answer; [`crate::zone_route::ZoneRoutes::is_empty`]
/// is the real short-circuit, on the consuming side in `run.rs`.
pub type AnswerHook = dyn Fn(&str, &[(IpAddr, Duration)]) + Send + Sync;

/// UDP and TCP listeners owned together so a netmap replacement can stop the
/// old authoritative zone before installing the new one.
pub struct Runtime {
    stopping: Arc<AtomicBool>,
    workers: Vec<JoinHandle<()>>,
    resolver: Resolver,
}

impl fmt::Debug for Runtime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Runtime")
            .field("workers", &self.workers.len())
            .finish_non_exhaustive()
    }
}

/// Windows' `ERROR_ADDRESS_NOT_AVAILABLE`/`WSAEADDRNOTAVAIL`. Not part of
/// the `Win32_Foundation` re-exports this crate otherwise pulls from, so
/// named directly here for the one place that needs it.
#[cfg(windows)]
const WSAEADDRNOTAVAIL: i32 = 10049;

/// Bind, retrying briefly on Windows if the address was only just assigned
/// to the interface.
///
/// [`bring_up_interface`] adds the stub's secondary address
/// (`add_secondary_address`) and returns before this runs — plain
/// sequential code, no race between *tasks* — but on real Windows 11 25H2
/// the bind here still fails once with `WSAEADDRNOTAVAIL` immediately
/// afterward and succeeds a moment later: `CreateUnicastIpAddressEntry`
/// returning success does not mean the address is bindable yet, only that
/// Windows has accepted the request to add it. Linux/macOS have not shown
/// this gap (netlink and the BSD routing socket both make the address
/// immediately usable), so the retry is Windows-only rather than a general
/// startup delay that would slow every platform's common case down for a
/// problem only one of them has.
///
/// Empirically (real Windows 11 25H2, a Wintun-backed adapter), the address
/// has taken as long as ~3.3 seconds to become bindable — long enough that
/// this needs a real budget, not a couple of quick attempts, but bounded
/// rather than unconditional so a genuinely wrong address still fails
/// startup instead of hanging it for 15 seconds.
#[cfg(windows)]
fn bind_retrying<T>(bind: impl Fn() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut last = None;
    for _ in 0..150 {
        match bind() {
            Ok(bound) => return Ok(bound),
            Err(error) if error.raw_os_error() == Some(WSAEADDRNOTAVAIL) => {
                last = Some(error);
                thread::sleep(Duration::from_millis(100));
            }
            Err(error) => return Err(error),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::from(std::io::ErrorKind::AddrNotAvailable)))
}

#[cfg(not(windows))]
fn bind_retrying<T>(bind: impl Fn() -> std::io::Result<T>) -> std::io::Result<T> {
    bind()
}

/// Most TCP DNS connections served at once. A stub's TCP clients are the
/// host's own resolver falling back for a large answer, a handful at a time;
/// past this a new connection is closed straight away, which a client treats
/// like any refused TCP fallback, rather than queued behind slow ones.
const MAX_TCP_CONNECTIONS: usize = 32;

/// Serve one accepted TCP DNS connection on a thread of its own, so a client
/// that is slow to send (or never sends) holds up only itself, for at most
/// [`karst_dns::listener::TCP_REQUEST_TIMEOUT`], and never the accept loop,
/// other clients or `Runtime::stop` (#703).
fn serve_tcp_connection(
    stream: std::net::TcpStream,
    in_flight: &Arc<AtomicUsize>,
    resolver: &Resolver,
    on_answered: &Arc<AnswerHook>,
) {
    if in_flight.fetch_add(1, Ordering::AcqRel) >= MAX_TCP_CONNECTIONS {
        in_flight.fetch_sub(1, Ordering::AcqRel);
        return; // dropping the stream closes it
    }
    let held = Arc::clone(in_flight);
    let resolver = resolver.clone();
    let hook = Arc::clone(on_answered);
    let spawned = thread::Builder::new()
        .name("karst-dns-tcp".to_owned())
        .spawn(move || {
            let _ = karst_dns::listener::serve_tcp_stream_with(
                stream,
                &resolver,
                karst_dns::listener::TCP_REQUEST_TIMEOUT,
                |name, addrs| hook(name, addrs),
            );
            held.fetch_sub(1, Ordering::AcqRel);
        });
    if spawned.is_err() {
        in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Runtime {
    /// Bind both DNS transports. The caller supplies an unprivileged address in
    /// tests/userspace mode or the socket-unit/TUN address in kernel mode.
    ///
    /// `on_answered` is [`AnswerHook`] — pass `Arc::new(|_, _| {})` for a
    /// caller with no Gateway affinity to learn.
    pub fn start(
        address: SocketAddr,
        resolver: Resolver,
        on_answered: Arc<AnswerHook>,
    ) -> std::io::Result<Self> {
        let bind_error = |transport: &str, error: std::io::Error| {
            std::io::Error::new(error.kind(), format!("DNS {transport} listener at {address}: {error}; configure dns.stub_address to a free endpoint"))
        };
        let udp =
            bind_retrying(|| UdpSocket::bind(address)).map_err(|error| bind_error("UDP", error))?;
        let tcp = bind_retrying(|| TcpListener::bind(address))
            .map_err(|error| bind_error("TCP", error))?;
        udp.set_read_timeout(Some(Duration::from_millis(100)))?;
        tcp.set_nonblocking(true)?;
        let stopping = Arc::new(AtomicBool::new(false));
        let tcp_resolver = resolver.clone();
        let runtime_resolver = resolver.clone();
        let tcp_hook = Arc::clone(&on_answered);

        let udp_stop = Arc::clone(&stopping);
        let udp_worker = thread::spawn(move || {
            while !udp_stop.load(Ordering::Relaxed) {
                let _ = karst_dns::listener::serve_udp_once_with(&udp, &resolver, |name, addrs| {
                    on_answered(name, addrs);
                });
            }
        });
        let tcp_stop = Arc::clone(&stopping);
        let tcp_worker = thread::spawn(move || {
            let in_flight = Arc::new(AtomicUsize::new(0));
            while !tcp_stop.load(Ordering::Relaxed) {
                match tcp.accept() {
                    Ok((stream, _)) => {
                        serve_tcp_connection(stream, &in_flight, &tcp_resolver, &tcp_hook);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {}
                }
            }
        });
        Ok(Self {
            stopping,
            workers: vec![udp_worker, tcp_worker],
            resolver: runtime_resolver,
        })
    }

    /// Serve DNS inside the userspace overlay stack. Unlike [`Self::start`],
    /// this opens no host socket and therefore needs neither an interface
    /// address nor `CAP_NET_BIND_SERVICE`.
    ///
    /// `on_answered` is [`AnswerHook`], as [`Self::start`].
    pub fn start_userspace(
        stack: karst_tun::Userspace,
        port: u16,
        resolver: Resolver,
        on_answered: Arc<AnswerHook>,
    ) -> std::io::Result<Self> {
        let listener = stack
            .listen_udp(port)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let tcp_listener = stack
            .listen_tcp(port)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let upstream = stack
            .listen_udp(49_152)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let stopping = Arc::new(AtomicBool::new(false));
        let runtime_resolver = resolver.clone();
        let stop = Arc::clone(&stopping);
        let worker = thread::spawn(move || {
            let mut tcp_request = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                let mut request = Vec::new();
                if let Some(from) = stack.udp_recv(listener, &mut request) {
                    let response = userspace_handle_wire(&stack, upstream, &resolver, &request)
                        .or_else(|_| {
                            karst_dns::service::servfail_wire(&request).ok_or_else(|| {
                                karst_dns::service::Error::Request("invalid DNS request".to_owned())
                            })
                        });
                    if let Ok(response) = response {
                        report_answer(on_answered.as_ref(), &request, &response);
                        let _ = stack.udp_send(listener, &response, from);
                    }
                }

                if stack.tcp_can_recv(tcp_listener) {
                    let _ = stack.tcp_recv(tcp_listener, &mut tcp_request);
                    let Some(length) = tcp_request
                        .get(..2)
                        .and_then(|prefix| <[u8; 2]>::try_from(prefix).ok())
                        .map(u16::from_be_bytes)
                        .map(usize::from)
                    else {
                        continue;
                    };
                    let Some(request) = tcp_request.get(2..2 + length) else {
                        continue;
                    };
                    let response = userspace_handle_wire(&stack, upstream, &resolver, request)
                        .or_else(|_| {
                            karst_dns::service::servfail_wire(request).ok_or_else(|| {
                                karst_dns::service::Error::Request("invalid DNS request".to_owned())
                            })
                        });
                    if let Ok(response) = response {
                        report_answer(on_answered.as_ref(), request, &response);
                        if let Ok(length) = u16::try_from(response.len()) {
                            let mut framed = length.to_be_bytes().to_vec();
                            framed.extend_from_slice(&response);
                            let _ = stack.tcp_send(tcp_listener, &framed);
                            stack.tcp_close(tcp_listener);
                        }
                    }
                    tcp_request.clear();
                } else if !stack.tcp_is_listening(tcp_listener)
                    && !stack.tcp_is_active(tcp_listener)
                {
                    let _ = stack.tcp_listen_again(tcp_listener, port);
                }
            }
        });
        Ok(Self {
            stopping,
            workers: vec![worker],
            resolver: runtime_resolver,
        })
    }

    /// Stop both listeners and wait for their short bounded polling interval.
    pub fn stop(self) {
        self.stopping.store(true, Ordering::Relaxed);
        for worker in self.workers {
            let _ = worker.join();
        }
    }

    #[must_use]
    pub fn cache_stats(&self) -> karst_dns::cache::Stats {
        self.resolver.cache_stats()
    }

    #[must_use]
    pub fn recent_failures(&self) -> Vec<String> {
        self.resolver.recent_failures()
    }
}

fn userspace_handle_wire(
    stack: &karst_tun::Userspace,
    upstream: karst_tun::UdpHandle,
    resolver: &Resolver,
    request: &[u8],
) -> Result<Vec<u8>, karst_dns::service::Error> {
    match karst_dns::service::decide_wire(resolver, request)? {
        karst_dns::service::Decision::Respond(response) => response
            .to_vec()
            .map_err(|error| karst_dns::service::Error::Response(error.to_string())),
        karst_dns::service::Decision::Forward {
            resolvers,
            split: true,
        } => userspace_forward(stack, upstream, request, &resolvers).map_err(|error| {
            karst_dns::service::Error::Request(format!("userspace split-DNS upstream: {error}"))
        }),
        // Global upstreams are ordinary Internet nameservers, not mesh
        // services. Keep their existing host-socket path (including cache and
        // retry behavior); only a split route promises mesh reachability.
        karst_dns::service::Decision::Forward { split: false, .. } => {
            karst_dns::service::handle_wire(resolver, request)
        }
    }
}

/// As `karst_dns::listener`'s own (private) `report_answer` — duplicated
/// rather than shared across the crate boundary, since the userspace
/// overlay path (unlike the host-socket path `listener::serve_udp_once_with`
/// already covers) has no other reason to depend on that module. Decodes
/// `request` only far enough to canonicalize the queried name, extracts
/// `response`'s answered addresses, and calls `hook` — skipped entirely when
/// there is nothing to report, so a hook never sees an empty address list.
fn report_answer(hook: &AnswerHook, request: &[u8], response: &[u8]) {
    let addresses = karst_dns::service::answered_addresses(response);
    if addresses.is_empty() {
        return;
    }
    let Ok(decoded) = karst_dns::message::decode(request) else {
        return;
    };
    let Some(query) = decoded.queries.first() else {
        return;
    };
    let Ok(name) = karst_dns::canonical_name(&query.name().to_ascii()) else {
        return;
    };
    hook(&name, &addresses);
}

fn userspace_forward(
    stack: &karst_tun::Userspace,
    socket: karst_tun::UdpHandle,
    request: &[u8],
    resolvers: &[Upstream],
) -> std::io::Result<Vec<u8>> {
    let _ = karst_dns::message::decode(request).map_err(std::io::Error::other)?;
    let mut last_error = None;
    for upstream in resolvers {
        // The userspace overlay stack has no TLS-over-its-own-TCP adapter
        // (ADR-0034's DoT client is a blocking `std::net::TcpStream`, which
        // this poll-based handle API is not) — a DoT upstream here fails
        // closed rather than being sent in plaintext or silently skipped.
        let Transport::Plain = &upstream.transport else {
            last_error = Some(std::io::Error::other(
                "userspace mode does not support DoT upstreams",
            ));
            continue;
        };
        if let Err(error) = stack.udp_send(socket, request, upstream.addr) {
            last_error = Some(std::io::Error::other(error.to_string()));
            continue;
        }
        // The same resend schedule as karst-dns's host-socket forwarder
        // (#702): a lost datagram on the overlay costs a resend, not the
        // client's answer.
        let started = Instant::now();
        let deadline = started + karst_dns::forward::UDP_TIMEOUT;
        let mut resends = karst_dns::forward::UDP_RESEND_AT
            .iter()
            .map(|after| started + *after)
            .peekable();
        let mut response = Vec::new();
        while Instant::now() < deadline {
            if resends.next_if(|at| *at <= Instant::now()).is_some() {
                let _ = stack.udp_send(socket, request, upstream.addr);
            }
            if let Some(source) = stack.udp_recv(socket, &mut response) {
                if source != upstream.addr {
                    response.clear();
                    continue;
                }
                if karst_dns::service::matching_response(request, &response) {
                    return Ok(response);
                }
                response.clear();
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        last_error = Some(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "userspace DNS upstream timed out",
        ));
    }
    Err(last_error.unwrap_or_else(|| std::io::Error::other("no DNS upstream configured")))
}

/// Replace the listener for a newly assembled netmap. Resolver construction is
/// validated before the old listener stops, so a malformed update cannot turn
/// a working DNS service into an outage. A same-address replacement still
/// requires a brief stop before it can bind, ensuring a withdrawn MagicDNS
/// suffix cannot keep answering from stale state.
pub fn reconcile(
    runtime: &mut Option<Runtime>,
    config: &crate::config::Config,
    userspace: Option<karst_tun::Userspace>,
    on_answered: Arc<AnswerHook>,
) -> Result<(), String> {
    let resolver = from_config(config).map_err(|error| error.to_string())?;
    if let Some(old) = runtime.take() {
        old.stop();
    }
    if let Some(resolver) = resolver {
        let next = match userspace {
            Some(stack) => Runtime::start_userspace(
                stack,
                config.dns.stub_address.port(),
                resolver,
                on_answered,
            ),
            None => Runtime::start(config.dns.stub_address, resolver, on_answered),
        }
        .map_err(|error| error.to_string())?;
        *runtime = Some(next);
    }
    Ok(())
}

/// Construct the local resolver view from one fully assembled authenticated
/// netmap. This is intentionally rebuilt wholesale after every netmap change:
/// a deleted peer must immediately stop resolving, and a MagicDNS disable must
/// leave no stale mesh zone behind.
pub fn from_netmap(netmap: &Netmap) -> Result<Resolver, Error> {
    let config = &netmap.dns_config;
    let mut nameservers = parse_upstreams(&config.nameservers)?;
    for upstream in &config.upstreams {
        nameservers.push(wire_upstream(upstream)?);
    }
    let routes = config
        .routes
        .iter()
        .map(|route| {
            let mut resolvers = parse_upstreams(&route.resolvers)?;
            for upstream in &route.upstreams {
                resolvers.push(wire_upstream(upstream)?);
            }
            Ok(Route {
                match_domain: route.match_domain.clone(),
                resolvers,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let peers = netmap
        .peers()
        .map(|peer| {
            let mut ipv4 = Vec::new();
            let mut ipv6 = Vec::new();
            for address in &peer.allowed_ips {
                let bare = address.split('/').next().unwrap_or(address);
                if let Ok(value) = bare.parse::<Ipv4Addr>() {
                    ipv4.push(value);
                } else if let Ok(value) = bare.parse::<Ipv6Addr>() {
                    ipv6.push(value);
                } else {
                    return Err(Error::Address {
                        peer: peer.dns_name.clone(),
                        value: address.clone(),
                    });
                }
            }
            Ok(MeshPeer::new(peer.dns_name.clone(), ipv4, ipv6))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(Resolver::new(
        Config::new(
            nameservers,
            config.search_domains.clone(),
            routes,
            &config.zone,
            config.magic_dns,
        )?,
        peers,
    ))
}

/// Build the same resolver from the daemon's assembled runtime configuration.
/// `None` is the static-roster/no-MagicDNS state, not an error.
pub fn from_config(config: &crate::config::Config) -> Result<Option<Resolver>, Error> {
    if !config.dns.enabled || !config.netmap_dns.magic_dns || config.netmap_dns.zone.is_empty() {
        return Ok(None);
    }
    let nameservers = if config.dns.upstream.is_empty() && config.dns.dot_upstream.is_empty() {
        let netmap = parse_upstreams(&config.netmap_dns.nameservers)?;
        if netmap.is_empty() {
            host_resolvers()?
                .into_iter()
                .filter(|address| *address != config.dns.stub_address)
                .map(Upstream::plain)
                .collect()
        } else {
            netmap
        }
    } else {
        let mut combined: Vec<Upstream> = config
            .dns
            .upstream
            .iter()
            .copied()
            .map(Upstream::plain)
            .collect();
        for entry in &config.dns.dot_upstream {
            combined.push(dot_upstream(entry)?);
        }
        combined
    };
    let routes = if config.dns.accept_netmap_config {
        config
            .netmap_dns
            .routes
            .iter()
            .map(|route| {
                Ok(Route {
                    match_domain: route.match_domain.clone(),
                    resolvers: parse_upstreams(&route.resolvers)?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?
    } else {
        Vec::new()
    };
    let peers = config
        .peers
        .iter()
        .map(|peer| {
            let mut ipv4 = Vec::new();
            let mut ipv6 = Vec::new();
            for prefix in &peer.allowed_ips {
                let bare = prefix
                    .to_string()
                    .split('/')
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                if let Ok(value) = bare.parse::<Ipv4Addr>() {
                    ipv4.push(value);
                } else if let Ok(value) = bare.parse::<Ipv6Addr>() {
                    ipv6.push(value);
                } else {
                    return Err(Error::Address {
                        peer: peer.name.clone(),
                        value: bare,
                    });
                }
            }
            Ok(MeshPeer::new(peer.name.clone(), ipv4, ipv6))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(Some(Resolver::new(
        Config::for_listener(
            nameservers,
            config.netmap_dns.search_domains.clone(),
            routes,
            &config.netmap_dns.zone,
            true,
            config.dns.stub_address,
        )?,
        peers,
    )))
}

fn parse_upstreams(values: &[String]) -> Result<Vec<Upstream>, Error> {
    values
        .iter()
        .map(|value| {
            value
                .parse()
                .map(Upstream::plain)
                .map_err(|_| Error::Resolver {
                    value: value.clone(),
                })
        })
        .collect()
}

/// Convert one local TOML `[[dns.dot_upstream]]` entry into an [`Upstream`].
fn dot_upstream(entry: &crate::config::DotUpstreamSection) -> Result<Upstream, Error> {
    let pin = entry
        .spki_pin_hex
        .as_deref()
        .map(|hex| {
            parse_spki_pin(hex).ok_or_else(|| Error::SpkiPin {
                address: entry.address,
                reason: format!("{hex:?} is not 64 hex characters (32 bytes)"),
            })
        })
        .transpose()?;
    Ok(Upstream {
        addr: entry.address,
        transport: Transport::Dot {
            server_name: entry.tls_server_name.clone(),
            pin,
        },
    })
}

/// Convert one netmap-sourced `KarstDNSUpstream` (already decoded into
/// [`crate::netmap::DNSUpstream`]) into an [`Upstream`] — ADR-0034 / #177.
fn wire_upstream(upstream: &crate::netmap::DNSUpstream) -> Result<Upstream, Error> {
    let addr = upstream.address.parse().map_err(|_| Error::Resolver {
        value: upstream.address.clone(),
    })?;
    let transport = match upstream.transport {
        crate::netmap::DNSTransport::Plain => Transport::Plain,
        crate::netmap::DNSTransport::Dot => Transport::Dot {
            server_name: upstream.tls_server_name.clone(),
            pin: match upstream.spki_pin.len() {
                0 => None,
                32 => {
                    let mut pin = [0u8; 32];
                    pin.copy_from_slice(&upstream.spki_pin);
                    Some(pin)
                }
                len => {
                    return Err(Error::SpkiPin {
                        address: addr,
                        reason: format!("{len} bytes, expected 32"),
                    })
                }
            },
        },
    };
    Ok(Upstream { addr, transport })
}

fn parse_spki_pin(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut pin = [0u8; 32];
    for (byte, chunk) in pin.iter_mut().zip(0..32) {
        *byte = u8::from_str_radix(&hex[chunk * 2..chunk * 2 + 2], 16).ok()?;
    }
    Some(pin)
}

/// Read normal host upstreams before a bare-file integration replaces them.
/// A persisted revert record takes precedence over the live file, which may
/// already name the KarstDNS stub after a prior netmap generation.
///
/// `/etc/resolv.conf` is a Unix path; Windows has no counterpart; see
/// [`windows_host_resolvers`] for why the resolvers there come from the
/// registry instead.
#[cfg(not(windows))]
fn host_resolvers() -> Result<Vec<SocketAddr>, Error> {
    let host = karst_dns::host::ResolvConf::system();
    let contents = host.original_contents().map_err(|error| Error::Resolver {
        value: error.to_string(),
    })?;
    let mut resolvers = Vec::new();
    for line in String::from_utf8_lossy(&contents).lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        let Some(address) = fields.next() else {
            continue;
        };
        let ip = address.parse::<IpAddr>().map_err(|_| Error::Resolver {
            value: address.to_owned(),
        })?;
        let resolver = SocketAddr::new(ip, 53);
        if !resolvers.contains(&resolver) {
            resolvers.push(resolver);
        }
    }
    Ok(resolvers)
}

/// As [`host_resolvers`], reading the registry instead of a file that does
/// not exist on this platform. Previously this crate called the Unix path
/// unconditionally on every platform, which on Windows always failed with a
/// raw `ERROR_PATH_NOT_FOUND` (`karst_dns::host::system_resolvers`'s own doc
/// comment has the detail) — rejecting the entire MagicDNS config the
/// moment an account had no explicit nameserver group, the common case.
///
/// Always `Ok`: the registry read is already best effort (a missing or
/// unreadable value is skipped, not an error, so a clean host without
/// static or DHCP resolvers configured yet is not a failure this needs to
/// report) — `Result` only to keep this arm's signature identical to
/// non-Windows's, which callers use uniformly.
#[cfg(windows)]
#[allow(clippy::unnecessary_wraps)]
fn host_resolvers() -> Result<Vec<SocketAddr>, Error> {
    Ok(karst_dns::host::system_resolvers())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netmap::{DNSConfig, Netmap, Peer};

    #[test]
    fn dot_upstream_parses_a_valid_pin() {
        let entry = crate::config::DotUpstreamSection {
            address: "1.1.1.1:853".parse().expect("address"),
            tls_server_name: "cloudflare-dns.com".to_owned(),
            spki_pin_hex: Some("ab".repeat(32)),
        };
        let upstream = dot_upstream(&entry).expect("convert");
        assert_eq!(upstream.addr, entry.address);
        let Transport::Dot { server_name, pin } = upstream.transport else {
            unreachable!("dot_upstream always produces Transport::Dot");
        };
        assert_eq!(server_name, "cloudflare-dns.com");
        assert_eq!(pin, Some([0xab; 32]));
    }

    #[test]
    fn dot_upstream_without_a_pin_trusts_the_system_store() {
        let entry = crate::config::DotUpstreamSection {
            address: "9.9.9.9:853".parse().expect("address"),
            tls_server_name: "dns.quad9.net".to_owned(),
            spki_pin_hex: None,
        };
        let Transport::Dot { pin, .. } = dot_upstream(&entry).expect("convert").transport else {
            unreachable!("dot_upstream always produces Transport::Dot");
        };
        assert_eq!(pin, None);
    }

    #[test]
    fn dot_upstream_rejects_a_malformed_pin() {
        let entry = crate::config::DotUpstreamSection {
            address: "1.1.1.1:853".parse().expect("address"),
            tls_server_name: "cloudflare-dns.com".to_owned(),
            spki_pin_hex: Some("not-hex".to_owned()),
        };
        assert!(matches!(dot_upstream(&entry), Err(Error::SpkiPin { .. })));
    }

    /// The userspace overlay stack has no TLS-over-its-own-TCP adapter (see
    /// `userspace_forward`'s own comment) — a DoT upstream must fail closed
    /// rather than being sent in plaintext.
    #[test]
    fn userspace_forward_fails_closed_on_a_dot_upstream() {
        use hickory_proto::op::{Message, MessageType, OpCode};

        let stack = karst_tun::Userspace::create(&karst_tun::TunConfig::default()).expect("stack");
        stack
            .set_address("100.64.0.1".parse().expect("address"), 24)
            .expect("set address");
        let socket = stack.listen_udp(49_154).expect("socket");
        let dot = Upstream {
            addr: "9.9.9.9:853".parse().expect("address"),
            transport: Transport::Dot {
                server_name: "dns.quad9.net".to_owned(),
                pin: None,
            },
        };
        let request = Message::new(1, MessageType::Query, OpCode::Query)
            .to_vec()
            .expect("wire query");
        let error = userspace_forward(&stack, socket, &request, std::slice::from_ref(&dot))
            .expect_err("DoT is not supported in userspace mode");
        assert!(error.to_string().contains("DoT"), "{error}");
    }

    fn relay(from: &karst_tun::Userspace, to: &karst_tun::Userspace) {
        let mut buffer = vec![0; karst_proto::consts::TUNNEL_MTU];
        let mut packets = Vec::new();
        let _ = from
            .recv_segments(&mut buffer, &mut packets)
            .expect("packet");
        for packet in packets {
            to.send(&packet).expect("relay packet");
        }
    }

    /// Start a `Runtime` on a port nothing else is using.
    ///
    /// `Runtime::start` binds both a `UdpSocket` and a `TcpListener` to the
    /// *same* port — a real DNS server answers both on one well-known port —
    /// so a test needing "a free port" can't just pass `:0` to each
    /// independently and get the same number back twice. Probing with one
    /// throwaway `TcpListener`, reading the port it got, and dropping it
    /// finds a number; it does not reserve it. Another test's socket, or
    /// anything else on the machine, can take that exact port in the gap
    /// between the drop and this function's own bind — which is a real race,
    /// not a hypothetical one: it is what turned this test flaky on a loaded
    /// CI runner. A few retries with a fresh probe absorb that, at the cost
    /// of nothing a passing run ever pays.
    fn start_runtime_on_free_port(resolver: &Resolver) -> (Runtime, SocketAddr) {
        try_start_runtime_on_free_port(resolver).expect("runtime start")
    }

    /// The fallible half of [`start_runtime_on_free_port`], split out so the
    /// retry loop can use `?` instead of a `panic!` clippy denies even in
    /// test code here.
    fn try_start_runtime_on_free_port(
        resolver: &Resolver,
    ) -> std::io::Result<(Runtime, SocketAddr)> {
        let mut attempt = 0;
        loop {
            let (udp, tcp) = free_port_for_both_transports()?;
            let address = udp.local_addr()?;
            drop((udp, tcp));
            match Runtime::start(address, resolver.clone(), Arc::new(|_: &str, _: &[_]| {})) {
                Ok(runtime) => return Ok((runtime, address)),
                // Something took the port in the gap between the probe's drop
                // and this bind: probe again, a bounded number of times.
                Err(e) if port_unavailable(&e) && attempt < 9 => attempt += 1,
                Err(e) => return Err(e),
            }
        }
    }

    /// A bind that failed because the port cannot be had right now, rather
    /// than because the listener is broken: in use, or (on Windows) inside
    /// a reserved range, which `bind` reports as WSAEACCES.
    fn port_unavailable(error: &std::io::Error) -> bool {
        error.kind() == std::io::ErrorKind::AddrInUse
            || (cfg!(windows) && error.kind() == std::io::ErrorKind::PermissionDenied)
    }

    /// A loopback port bound for both UDP and TCP at once, held by the two
    /// sockets returned.
    ///
    /// **UDP picks, TCP follows** (#708). Windows reserves blocks of ports
    /// per protocol (`netsh int ipv4 show excludedportrange`) and assigns an
    /// ephemeral port only outside its own protocol's blocks. A port TCP
    /// assigned can sit in a block reserved for UDP, which fails every UDP
    /// bind there with WSAEACCES, so probing with TCP could keep choosing
    /// ports the runtime's UDP listener can never have. Letting UDP assign
    /// the port and then checking TCP on it finds one both can use.
    fn free_port_for_both_transports() -> std::io::Result<(UdpSocket, TcpListener)> {
        let mut attempt = 0;
        loop {
            let udp = UdpSocket::bind("127.0.0.1:0")?;
            match TcpListener::bind(udp.local_addr()?) {
                Ok(tcp) => return Ok((udp, tcp)),
                Err(e) if port_unavailable(&e) && attempt < 49 => attempt += 1,
                Err(e) => return Err(e),
            }
        }
    }

    #[test]
    fn revert_host_is_a_no_op_when_host_integration_is_none() {
        let settings = crate::config::DnsSettings {
            host_integration: crate::config::HostIntegration::None,
            ..crate::config::DnsSettings::default()
        };
        revert_host(&settings, "does-not-exist0").expect("no-op revert");
    }

    #[test]
    fn revert_host_is_a_no_op_for_a_link_scoped_mechanism_with_no_interface() {
        for host_integration in [
            crate::config::HostIntegration::Resolved,
            crate::config::HostIntegration::Networkmanager,
        ] {
            let settings = crate::config::DnsSettings {
                host_integration,
                ..crate::config::DnsSettings::default()
            };
            revert_host(&settings, "karst-test-missing0")
                .expect("a gone interface already lost its link-scoped DNS state");
        }
    }

    /// The `/etc/resolver` mechanism is compiled everywhere so that a Linux
    /// build type-checks it, which makes "compiled" and "selectable" two
    /// different questions. This is the second one, and off macOS the answer
    /// has to be a refusal rather than a daemon that writes real files into a
    /// directory no resolver on this host reads.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_resolver_directory_mechanism_is_refused_off_macos() {
        let settings = crate::config::DnsSettings {
            host_integration: crate::config::HostIntegration::Macos,
            ..crate::config::DnsSettings::default()
        };
        let error = HostRuntime::new(&settings, None, "karst0")
            .expect_err("/etc/resolver is not a mechanism on this platform");
        assert!(error.contains("/etc/resolver"), "{error}");
        assert!(
            revert_host(&settings, "karst0").is_err(),
            "and reverting it must not silently report success either"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn auto_selects_the_resolver_directory_on_macos() {
        let settings = crate::config::DnsSettings::default();
        let host = HostRuntime::new(&settings, None, "utun9").expect("auto-selected mechanism");
        assert_eq!(host.mechanism(), "/etc/resolver");
        assert_eq!(host.observe().expect("observe"), "not configured");
    }

    /// The Windows counterpart of `auto_selects_the_resolver_directory_on_macos`
    /// above — `Auto` has exactly one mechanism to choose on this platform too.
    #[cfg(windows)]
    #[test]
    fn auto_selects_the_nrpt_on_windows() {
        let settings = crate::config::DnsSettings::default();
        let host = HostRuntime::new(&settings, None, "karst0").expect("auto-selected mechanism");
        assert_eq!(host.mechanism(), "NRPT");
        assert_eq!(host.observe().expect("observe"), "not configured");
    }

    /// The Windows counterpart of `the_resolver_directory_mechanism_is_refused_off_macos`
    /// below — selectable by name on any host, refused at startup off the one
    /// platform that reads it.
    #[cfg(not(windows))]
    #[test]
    fn the_nrpt_mechanism_is_refused_off_windows() {
        let settings = crate::config::DnsSettings {
            host_integration: crate::config::HostIntegration::Nrpt,
            ..crate::config::DnsSettings::default()
        };
        let error = HostRuntime::new(&settings, None, "karst0")
            .expect_err("NRPT is not a mechanism on this platform");
        assert!(error.contains("NRPT"), "{error}");
        assert!(
            revert_host(&settings, "karst0").is_err(),
            "and reverting it must not silently report success either"
        );
    }

    /// `karst status` prints this, and the walkthrough in
    /// `plans/phase-5/06-macos-client.md` §10 reads it to tell a machine with
    /// host DNS integration from one without.
    #[test]
    fn every_mechanism_names_itself() {
        assert_eq!(HostRuntime::None.mechanism(), "none");
        assert_eq!(
            HostRuntime::Macos(karst_dns::host::Macos::system()).mechanism(),
            "/etc/resolver"
        );
        #[cfg(windows)]
        assert_eq!(
            HostRuntime::Nrpt {
                host: karst_dns::host::Nrpt::system(),
                announced_search_gap: false,
            }
            .mechanism(),
            "NRPT"
        );
        assert_eq!(HostRuntime::NetworkExtension.mechanism(), "NEDNSSettings");
    }

    /// `NEDNSSettings` supports a first-class search-domain list, unlike
    /// `/etc/resolver`'s per-domain files or the NRPT — so, unlike those two,
    /// it belongs in the "applied" group, and it does so unconditionally
    /// rather than depending on a live host write the way `Macos` does.
    #[test]
    fn network_extension_reports_its_search_list_as_applied_unconditionally() {
        assert_eq!(
            HostRuntime::NetworkExtension.search_list(),
            SearchList::Applied
        );
    }

    /// Revert/observe are no-ops: the extension's own
    /// `setTunnelNetworkSettings`/`stopTunnel` own this state, not `karstd`.
    /// (`update` takes a full `crate::config::Config`, exercised instead by
    /// `revert_host`'s and `HostRuntime::new`'s own tests above, which don't
    /// need one.)
    #[test]
    fn network_extension_revert_and_observe_are_no_ops() {
        let mut host = HostRuntime::NetworkExtension;
        assert!(host
            .observe()
            .expect("no-op observe")
            .contains("NEDNSSettings"));
        host.shutdown().expect("no-op shutdown");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn network_extension_is_selectable_by_name_on_macos() {
        let settings = crate::config::DnsSettings {
            host_integration: crate::config::HostIntegration::NetworkExtension,
            ..crate::config::DnsSettings::default()
        };
        let host = HostRuntime::new(&settings, None, "utun9").expect("selectable mechanism");
        assert_eq!(host.mechanism(), "NEDNSSettings");
    }

    /// Selectable by name on any host so a config is portable and a mistake
    /// is diagnosable, and refused at startup off macOS, where there is no
    /// NetworkExtension framework to apply it — the same posture
    /// `the_resolver_directory_mechanism_is_refused_off_macos` and
    /// `the_nrpt_mechanism_is_refused_off_windows` already hold their own
    /// mechanisms to.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_network_extension_mechanism_is_refused_off_macos() {
        let settings = crate::config::DnsSettings {
            host_integration: crate::config::HostIntegration::NetworkExtension,
            ..crate::config::DnsSettings::default()
        };
        let error = HostRuntime::new(&settings, None, "karst0")
            .expect_err("NetworkExtension is not a mechanism on this platform");
        assert!(error.contains("network-extension"), "{error}");
        assert!(
            revert_host(&settings, "karst0").is_ok(),
            "reverting a never-applied mechanism is a no-op, not an error"
        );
    }

    /// A fresh, never-applied `Macos` host reports no search list (nothing has
    /// been written yet), same as Windows's NRPT, which structurally never
    /// can — see [`SearchList`].
    #[test]
    fn only_the_per_domain_mechanisms_report_no_search_list() {
        assert_eq!(
            HostRuntime::Macos(karst_dns::host::Macos::system()).search_list(),
            SearchList::NotApplied
        );
        #[cfg(windows)]
        assert_eq!(
            HostRuntime::Nrpt {
                host: karst_dns::host::Nrpt::system(),
                announced_search_gap: false,
            }
            .search_list(),
            SearchList::NotApplied
        );
        assert_eq!(HostRuntime::None.search_list(), SearchList::NotApplied);
        assert_eq!(SearchList::Applied.as_str(), "applied");
        assert_eq!(SearchList::NotApplied.as_str(), "not applied");
    }

    #[test]
    fn netmap_peer_addresses_become_mesh_records() {
        let mut netmap = Netmap::new();
        netmap.dns_config = DNSConfig {
            zone: "aquifer.karst".to_owned(),
            magic_dns: true,
            ..DNSConfig::default()
        };
        netmap.insert_test_peer(Peer {
            node_id: b"peer".to_vec(),
            allowed_ips: vec!["100.64.0.2/32".to_owned(), "fd00::2/128".to_owned()],
            dns_name: "beta".to_owned(),
            endpoint: String::new(),
            home_estavelle: vec![],
            kem_public_key: vec![],
            psk: None,
            psk_previous: None,
            disco_key: None,
            candidates: Vec::new(),
        });
        let resolver = from_netmap(&netmap).expect("resolver");
        assert!(matches!(
            resolver.resolve("beta.aquifer.karst", karst_dns::RecordType::A, true),
            Ok(karst_dns::Resolution::Authoritative(_))
        ));

        // A refreshed root suffix rebuilds both forward and reverse records.
        // The old snapshot remains usable by an offline client until refresh.
        netmap.dns_config.zone = "corp.example".to_owned();
        let renamed = from_netmap(&netmap).expect("renamed resolver");
        assert!(matches!(
            renamed.resolve("beta.corp.example", karst_dns::RecordType::A, true),
            Ok(karst_dns::Resolution::Authoritative(_))
        ));
        assert!(matches!(
            renamed.resolve("beta.aquifer.karst", karst_dns::RecordType::A, true),
            Ok(karst_dns::Resolution::Forward { .. })
        ));
        assert_eq!(
            renamed
                .resolve("2.0.64.100.in-addr.arpa", karst_dns::RecordType::Ptr, true)
                .expect("PTR"),
            karst_dns::Resolution::Authoritative(karst_dns::Response::answer(vec![
                karst_dns::Record::Ptr("beta.corp.example.".to_owned())
            ]))
        );
        assert_eq!(
            resolver
                .resolve("2.0.64.100.in-addr.arpa", karst_dns::RecordType::Ptr, true)
                .expect("offline PTR"),
            karst_dns::Resolution::Authoritative(karst_dns::Response::answer(vec![
                karst_dns::Record::Ptr("beta.aquifer.karst.".to_owned())
            ]))
        );
    }

    #[test]
    fn netmap_dot_upstream_produces_a_transport_dot_entry() {
        let mut netmap = Netmap::new();
        netmap.dns_config = DNSConfig {
            zone: "aquifer.karst".to_owned(),
            magic_dns: true,
            upstreams: vec![crate::netmap::DNSUpstream {
                address: "1.1.1.1:853".to_owned(),
                transport: crate::netmap::DNSTransport::Dot,
                tls_server_name: "cloudflare-dns.com".to_owned(),
                spki_pin: vec![],
            }],
            routes: vec![crate::netmap::DNSRoute {
                match_domain: "internal.example".to_owned(),
                resolvers: vec![],
                upstreams: vec![crate::netmap::DNSUpstream {
                    address: "100.64.0.53:853".to_owned(),
                    transport: crate::netmap::DNSTransport::Dot,
                    tls_server_name: "resolver.internal".to_owned(),
                    spki_pin: vec![0xab; 32],
                }],
            }],
            ..DNSConfig::default()
        };
        let resolver = from_netmap(&netmap).expect("resolver");
        let config = resolver.config();
        assert_eq!(
            config.nameservers,
            vec![Upstream {
                addr: "1.1.1.1:853".parse().expect("address"),
                transport: Transport::Dot {
                    server_name: "cloudflare-dns.com".to_owned(),
                    pin: None,
                },
            }]
        );
        assert_eq!(
            config.routes,
            vec![Route {
                match_domain: "internal.example".to_owned(),
                resolvers: vec![Upstream {
                    addr: "100.64.0.53:853".parse().expect("address"),
                    transport: Transport::Dot {
                        server_name: "resolver.internal".to_owned(),
                        pin: Some([0xab; 32]),
                    },
                }],
            }]
        );
    }

    #[test]
    fn wire_upstream_rejects_a_malformed_pin_length() {
        let upstream = crate::netmap::DNSUpstream {
            address: "1.1.1.1:853".to_owned(),
            transport: crate::netmap::DNSTransport::Dot,
            tls_server_name: "cloudflare-dns.com".to_owned(),
            spki_pin: vec![0xab; 10],
        };
        assert!(matches!(
            wire_upstream(&upstream),
            Err(Error::SpkiPin { .. })
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wildcard_dns_server_conflict_is_reported_without_claiming_tunnel_address() {
        let occupied = UdpSocket::bind("0.0.0.0:0").unwrap();
        let address = SocketAddr::new(
            karst_dns::default_stub_address().ip(),
            occupied.local_addr().unwrap().port(),
        );
        let resolver = Resolver::new(
            Config::new(vec![], vec![], vec![], "karst", true).unwrap(),
            [],
        );
        let error = Runtime::start(address, resolver, Arc::new(|_, _| {}))
            .map(Runtime::stop)
            .expect_err("wildcard DNS conflict was ignored");
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        assert!(error.to_string().contains("127.0.0.153"));
    }

    #[test]
    fn occupied_tcp_port_reports_endpoint_and_releases_udp() {
        // A port UDP can have, so the only bind that fails is the TCP one this
        // test occupies on purpose (#708).
        let (udp, occupied) = free_port_for_both_transports().unwrap();
        let address = occupied.local_addr().unwrap();
        drop(udp);
        let resolver = Resolver::new(
            Config::new(vec![], vec![], vec![], "karst", true).unwrap(),
            [],
        );
        let error = Runtime::start(address, resolver, Arc::new(|_, _| {}))
            .map(Runtime::stop)
            .expect_err("occupied TCP endpoint was accepted");
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        assert!(error.to_string().contains(&address.to_string()));
        assert!(error.to_string().contains("TCP"));
        assert!(
            UdpSocket::bind(address).is_ok(),
            "failed startup leaked its UDP listener"
        );
    }

    #[test]
    fn occupied_udp_port_reports_endpoint() {
        let occupied = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = occupied.local_addr().unwrap();
        let resolver = Resolver::new(
            Config::new(vec![], vec![], vec![], "karst", true).unwrap(),
            [],
        );
        let error = Runtime::start(address, resolver, Arc::new(|_, _| {}))
            .map(Runtime::stop)
            .expect_err("occupied UDP endpoint was accepted");
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        assert!(error.to_string().contains(&address.to_string()));
        assert!(error.to_string().contains("UDP"));
    }

    #[test]
    fn runtime_binds_and_stops_both_transports() {
        let resolver = Resolver::new(
            Config::new(vec![], vec![], vec![], "aquifer.karst", true).expect("config"),
            [],
        );
        start_runtime_on_free_port(&resolver).0.stop();
    }

    /// One framed TCP query for a name the resolver answers locally (NXDOMAIN
    /// in its own zone), and how long the answer took.
    fn tcp_query(address: SocketAddr, id: u16) -> std::io::Result<Duration> {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};
        use hickory_proto::rr::{Name, RecordType};
        use std::io::{Read, Write};
        let started = std::time::Instant::now();
        let mut request = Message::new(id, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(
            Name::from_ascii("missing.aquifer.karst.").map_err(std::io::Error::other)?,
            RecordType::A,
        ));
        let wire = request.to_vec().map_err(std::io::Error::other)?;
        let mut client = std::net::TcpStream::connect(address)?;
        client.set_read_timeout(Some(Duration::from_secs(10)))?;
        let length = u16::try_from(wire.len()).map_err(std::io::Error::other)?;
        client.write_all(&length.to_be_bytes())?;
        client.write_all(&wire)?;
        let mut prefix = [0u8; 2];
        client.read_exact(&mut prefix)?;
        let mut response = vec![0; usize::from(u16::from_be_bytes(prefix))];
        client.read_exact(&mut response)?;
        Ok(started.elapsed())
    }

    /// #703: clients that connect and never send, or send half a length
    /// prefix, hold up neither another client's TCP query nor shutdown.
    #[test]
    fn a_stalled_tcp_client_does_not_block_others_or_stop() {
        let resolver = Resolver::new(
            Config::new(vec![], vec![], vec![], "aquifer.karst", true).expect("config"),
            [],
        );
        let (runtime, address) = start_runtime_on_free_port(&resolver);
        let _silent = std::net::TcpStream::connect(address).expect("silent client");
        let mut half = std::net::TcpStream::connect(address).expect("half client");
        std::io::Write::write_all(&mut half, &[0]).expect("one byte of the prefix");
        std::thread::sleep(Duration::from_millis(100));

        let took = tcp_query(address, 7).expect("a second client is answered");
        assert!(
            took < Duration::from_secs(2),
            "the answer waited {took:?} behind stalled clients"
        );

        let started = std::time::Instant::now();
        runtime.stop();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stop waited {:?} on stalled clients",
            started.elapsed()
        );
    }

    /// Past the connection cap a new client is closed at once, not queued;
    /// once the stalled ones time out, service resumes.
    #[test]
    fn tcp_connections_past_the_cap_are_refused_not_queued() {
        let resolver = Resolver::new(
            Config::new(vec![], vec![], vec![], "aquifer.karst", true).expect("config"),
            [],
        );
        let (runtime, address) = start_runtime_on_free_port(&resolver);
        let stalled: Vec<_> = (0..MAX_TCP_CONNECTIONS)
            .map(|_| std::net::TcpStream::connect(address).expect("stalled client"))
            .collect();
        std::thread::sleep(Duration::from_millis(300));
        let started = std::time::Instant::now();
        assert!(
            tcp_query(address, 8).is_err(),
            "a client past the cap was served"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "a client past the cap was queued"
        );

        std::thread::sleep(karst_dns::listener::TCP_REQUEST_TIMEOUT + Duration::from_millis(500));
        tcp_query(address, 9).expect("served again once the stalled clients timed out");
        drop(stalled);
        runtime.stop();
    }

    #[test]
    fn live_listener_resolves_a_netmap_peer_in_both_families() {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};
        use hickory_proto::rr::{Name, RecordType};
        let mut netmap = Netmap::new();
        netmap.dns_config = DNSConfig {
            zone: "aquifer.karst".to_owned(),
            magic_dns: true,
            ..DNSConfig::default()
        };
        netmap.insert_test_peer(Peer {
            node_id: b"peer".to_vec(),
            allowed_ips: vec!["100.64.0.2/32".to_owned(), "fd00::2/128".to_owned()],
            dns_name: "beta".to_owned(),
            endpoint: String::new(),
            home_estavelle: vec![],
            kem_public_key: vec![],
            psk: None,
            psk_previous: None,
            disco_key: None,
            candidates: Vec::new(),
        });
        let resolver = from_netmap(&netmap).expect("resolver");
        let (runtime, address) = start_runtime_on_free_port(&resolver);
        for kind in [RecordType::A, RecordType::AAAA] {
            let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("client");
            client
                .set_read_timeout(Some(Duration::from_secs(1)))
                .expect("timeout");
            let mut request = Message::new(11, MessageType::Query, OpCode::Query);
            request.metadata.recursion_desired = true;
            request.add_query(Query::query(
                Name::from_ascii("beta.aquifer.karst.").expect("name"),
                kind,
            ));
            client
                .send_to(&request.to_vec().expect("query"), address)
                .expect("send");
            let mut response = [0u8; 512];
            let (length, _) = client.recv_from(&mut response).expect("answer");
            let response = karst_dns::message::decode(&response[..length]).expect("decode");
            assert_eq!(response.answers.len(), 1, "{kind:?} answer");
            assert_eq!(response.answers[0].record_type(), kind);
        }
        for reverse in [
            "2.0.64.100.in-addr.arpa.",
            "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.",
        ] {
            let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("client");
            client
                .set_read_timeout(Some(Duration::from_secs(1)))
                .expect("timeout");
            let mut request = Message::new(12, MessageType::Query, OpCode::Query);
            request.metadata.recursion_desired = true;
            request.add_query(Query::query(
                Name::from_ascii(reverse).expect("name"),
                RecordType::PTR,
            ));
            client
                .send_to(&request.to_vec().expect("query"), address)
                .expect("send");
            let mut response = [0u8; 512];
            let (length, _) = client.recv_from(&mut response).expect("answer");
            let response = karst_dns::message::decode(&response[..length]).expect("decode");
            assert_eq!(response.answers.len(), 1, "{reverse} answer");
            assert_eq!(response.answers[0].record_type(), RecordType::PTR);
        }
        runtime.stop();
    }

    #[test]
    fn userspace_listener_resolves_a_mesh_peer_without_a_host_socket() {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};
        use hickory_proto::rr::{Name, RecordType};

        let server =
            karst_tun::Userspace::create(&karst_tun::TunConfig::default()).expect("server stack");
        server
            .set_address("100.64.0.1".parse().expect("server address"), 24)
            .expect("server address");
        let client =
            karst_tun::Userspace::create(&karst_tun::TunConfig::default()).expect("client stack");
        client
            .set_address("100.64.0.2".parse().expect("client address"), 24)
            .expect("client address");
        let resolver = Resolver::new(
            Config::new(vec![], vec![], vec![], "aquifer.karst", true).expect("config"),
            [MeshPeer::new("atlas", [Ipv4Addr::new(100, 64, 0, 9)], [])],
        );
        let runtime = Runtime::start_userspace(
            server.clone(),
            53,
            resolver,
            Arc::new(|_: &str, _: &[_]| {}),
        )
        .expect("runtime");
        let socket = client.listen_udp(49_153).expect("client UDP");
        let mut request = Message::new(41, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(
            Name::from_ascii("atlas.aquifer.karst.").expect("name"),
            RecordType::A,
        ));
        client
            .udp_send(
                socket,
                &request.to_vec().expect("wire query"),
                "100.64.0.1:53".parse().expect("DNS endpoint"),
            )
            .expect("send query");
        relay(&client, &server);
        std::thread::sleep(Duration::from_millis(30));
        relay(&server, &client);
        let mut answer = Vec::new();
        let _ = client.udp_recv(socket, &mut answer).expect("DNS response");
        let response = karst_dns::message::decode(&answer).expect("decode response");
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].record_type(), RecordType::A);
        runtime.stop();
    }

    #[test]
    fn userspace_listener_serves_dns_over_tcp() {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};
        use hickory_proto::rr::{Name, RecordType};

        let server =
            karst_tun::Userspace::create(&karst_tun::TunConfig::default()).expect("server stack");
        server
            .set_address("100.64.0.1".parse().expect("server address"), 24)
            .expect("server address");
        let client =
            karst_tun::Userspace::create(&karst_tun::TunConfig::default()).expect("client stack");
        client
            .set_address("100.64.0.2".parse().expect("client address"), 24)
            .expect("client address");
        let resolver = Resolver::new(
            Config::new(vec![], vec![], vec![], "aquifer.karst", true).expect("config"),
            [MeshPeer::new("atlas", [Ipv4Addr::new(100, 64, 0, 9)], [])],
        );
        let runtime = Runtime::start_userspace(
            server.clone(),
            53,
            resolver,
            Arc::new(|_: &str, _: &[_]| {}),
        )
        .expect("runtime");
        let connection = client
            .connect_tcp("100.64.0.1".parse().expect("server address"), 53)
            .expect("connect");
        relay(&client, &server);
        relay(&server, &client);
        relay(&client, &server);

        let mut request = Message::new(42, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(
            Name::from_ascii("atlas.aquifer.karst.").expect("name"),
            RecordType::A,
        ));
        let request = request.to_vec().expect("wire query");
        let mut framed = u16::try_from(request.len())
            .expect("DNS query length")
            .to_be_bytes()
            .to_vec();
        framed.extend_from_slice(&request);
        client.tcp_send(connection, &framed).expect("send query");
        relay(&client, &server);
        std::thread::sleep(Duration::from_millis(30));
        relay(&server, &client);
        let mut response = Vec::new();
        assert!(client.tcp_can_recv(connection), "DNS TCP response arrived");
        client
            .tcp_recv(connection, &mut response)
            .expect("receive response");
        let length = response
            .get(..2)
            .and_then(|prefix| <[u8; 2]>::try_from(prefix).ok())
            .map(u16::from_be_bytes)
            .map(usize::from)
            .expect("DNS TCP length");
        let message =
            karst_dns::message::decode(response.get(2..2 + length).expect("DNS response"))
                .expect("decode response");
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].record_type(), RecordType::A);
        runtime.stop();
    }

    #[test]
    fn userspace_split_dns_reaches_an_overlay_only_resolver() {
        let (response, _) = userspace_split_dns_query(false);
        assert_eq!(response.metadata.id, 72);
        assert_eq!(response.metadata.message_type, MessageType::Response);
    }

    /// #702: the overlay loses the first copy of the forwarded query; the
    /// resend is answered, and the client gets its answer rather than a
    /// SERVFAIL after the whole upstream timeout.
    #[test]
    fn userspace_split_dns_survives_a_lost_query() {
        // The relays block until a stack has a packet, so a forwarder that
        // never resends would hang this exchange rather than fail it: run it
        // on a thread and give it a bound.
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sent.send(userspace_split_dns_query(true));
        });
        let (response, took) = received
            .recv_timeout(Duration::from_secs(5))
            .expect("the forwarder never resent the lost query");
        assert_eq!(response.metadata.id, 72);
        assert_eq!(
            response.metadata.response_code,
            hickory_proto::op::ResponseCode::NoError
        );
        assert!(
            took < karst_dns::forward::UDP_TIMEOUT,
            "answered only after {took:?}"
        );
    }

    use hickory_proto::op::MessageType;

    /// One split-DNS query from a client stack, through the userspace DNS
    /// stack, to an overlay-only resolver on a third stack. With
    /// `lose_first`, the DNS stack's first packet towards the resolver is
    /// dropped instead of relayed. Returns the client's answer and how long
    /// it took.
    fn userspace_split_dns_query(lose_first: bool) -> (hickory_proto::op::Message, Duration) {
        use hickory_proto::op::{Message, OpCode, Query};
        use hickory_proto::rr::{Name, RecordType};

        let dns =
            karst_tun::Userspace::create(&karst_tun::TunConfig::default()).expect("DNS stack");
        let client =
            karst_tun::Userspace::create(&karst_tun::TunConfig::default()).expect("client stack");
        let upstream =
            karst_tun::Userspace::create(&karst_tun::TunConfig::default()).expect("upstream stack");
        for (stack, address) in [
            (&dns, "100.64.0.1"),
            (&client, "100.64.0.2"),
            (&upstream, "100.64.0.3"),
        ] {
            stack
                .set_address(address.parse().expect("overlay address"), 24)
                .expect("set address");
        }
        let resolver = Resolver::new(
            Config::new(
                vec![Upstream::plain(
                    "127.0.0.1:9".parse().expect("host-only global"),
                )],
                vec![],
                vec![Route {
                    match_domain: "internal.example".to_owned(),
                    resolvers: vec![Upstream::plain(
                        "100.64.0.3:53".parse().expect("overlay resolver"),
                    )],
                }],
                "aquifer.karst",
                true,
            )
            .expect("config"),
            [],
        );
        let runtime =
            Runtime::start_userspace(dns.clone(), 53, resolver, Arc::new(|_: &str, _: &[_]| {}))
                .expect("DNS runtime");
        let upstream_socket = upstream.listen_udp(53).expect("upstream listener");
        let client_socket = client.listen_udp(49_153).expect("client socket");
        let mut request = Message::new(72, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(
            Name::from_ascii("db.internal.example.").expect("name"),
            RecordType::A,
        ));
        client
            .udp_send(
                client_socket,
                &request.to_vec().expect("query"),
                "100.64.0.1:53".parse().expect("KarstDNS"),
            )
            .expect("send query");

        let started = Instant::now();
        let deadline = started + Duration::from_secs(3);
        let mut answer = Vec::new();
        let mut lost = !lose_first;
        while Instant::now() < deadline {
            relay(&client, &dns);
            if !lost {
                // The first copy of the forwarded query, lost on the way.
                // `recv_segments` waits for it, as `relay` waits below for
                // the next one: only a resend lets this exchange continue.
                let mut buffer = vec![0; karst_proto::consts::TUNNEL_MTU];
                let mut dropped = Vec::new();
                let _ = dns.recv_segments(&mut buffer, &mut dropped);
                lost = true;
            }
            relay(&dns, &upstream);
            let mut forwarded = Vec::new();
            if let Some(source) = upstream.udp_recv(upstream_socket, &mut forwarded) {
                let query = karst_dns::message::decode(&forwarded).expect("forwarded DNS query");
                let mut response =
                    Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                response.metadata.recursion_desired = query.metadata.recursion_desired;
                response.add_queries(query.queries.iter().cloned());
                upstream
                    .udp_send(
                        upstream_socket,
                        &response.to_vec().expect("upstream response"),
                        source,
                    )
                    .expect("respond over overlay");
            }
            relay(&upstream, &dns);
            relay(&dns, &client);
            if client.udp_recv(client_socket, &mut answer).is_some() {
                break;
            }
        }
        let took = started.elapsed();
        let response = karst_dns::message::decode(&answer).expect("split DNS response");
        runtime.stop();
        (response, took)
    }
}
