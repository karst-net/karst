// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

// ADR-0003 permits `unsafe` in this crate. It is confined to the per-platform
// `sys`/`sys_macos`/`sys_windows` modules, each carrying its own
// `allow(unsafe_code)` and each block stating its argument; the rest of the
// crate — including the packet parser that reads bytes decrypted from a peer
// — cannot contain any.
#![deny(unsafe_code)]

//! Platform TUN device: where Karst meets the host's network stack.
//!
//! A TUN interface is a file descriptor that yields one bare IP packet per read
//! and injects one per write. The kernel routes to it like any other interface,
//! so `karstd` reads outbound packets here, encrypts them, and writes inbound
//! plaintext back.
//!
//! [`Tun`] is that interface on whichever platform this is built for — Linux's
//! `/dev/net/tun` in `IFF_TUN`/`IFF_NO_PI` mode, or macOS's `utun`. The two
//! implementations expose the same surface, and the differences between them
//! stop at the module boundary: macOS's four-byte address-family prefix is
//! added and removed inside [`macos`], and its lack of segmentation offload
//! shows up only as [`Tun::offload`] answering false. Nothing above this crate
//! is written twice.
//!
//! # Privileges
//!
//! Creating an interface needs `CAP_NET_ADMIN` on Linux and root on macOS, and
//! so does setting its MTU, address, or routes. The failure arrives at
//! different points: `/dev/net/tun` is usually world-accessible, so a Linux
//! process opens the device successfully and then fails at `TUNSETIFF`, while
//! on macOS the `PF_SYSTEM` socket opens and the `connect` that creates the
//! interface is refused. Both are why [`TunError::Ioctl`] names the operation.
//!
//! # The `network-extension` feature
//!
//! On `target_os = "macos"`, this selects [`mobile::Tun`]'s fd-adoption
//! backend — the same one iOS already uses — instead of [`macos::Tun`],
//! which creates its own `utun` and needs root. See
//! docs/adr/0026-macos-network-extension-backend.md: a
//! `NEPacketTunnelProvider` system extension cannot create a tunnel
//! interface itself any more than iOS's can, so it needs the same shape of
//! backend, not a third one. The two are alternative builds, never both at
//! once — enabling the feature is meaningless off macOS and does not affect
//! the default macOS build unless passed explicitly.
//!
//! # Interface names
//!
//! [`TunConfig::name`] is a **preference**, not a request. Linux honors it;
//! macOS assigns `utunN` itself and cannot be told otherwise. Callers must read
//! [`Tun::name`] for the name the interface actually has — anything that
//! assumes the configured one is correct on Linux and silently wrong on macOS.
//!
//! # MTU
//!
//! The tunnel MTU is fixed at [`karst_proto::consts::TUNNEL_MTU`], and both
//! bounds are load-bearing (spec §13.6):
//!
//! - **Not lower.** Nodes carry a ULA IPv6 address, and RFC 8200 §5 requires
//!   1280 on any link that carries IPv6.
//! - **Not higher.** A larger packet would not fit one PHREATIC datagram, and
//!   §8 forbids fragmenting transport messages.
//!
//! [`validate_mtu`] therefore rejects any other value rather than accepting a
//! configuration that would fail later, on the data path, as lost packets.

pub mod ip;
pub mod userspace;
pub mod vnet;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod sys;

// The default macOS backend — creates its own `utun`, needs root. Excluded
// under `network-extension` (ADR-0026), which selects `mobile`'s
// fd-adoption `Tun` instead: the two are alternative builds for the same
// `target_os`, not simultaneous ones, so only one may define `Tun` here.
#[cfg(all(target_os = "macos", not(feature = "network-extension")))]
mod macos;
// `local_addresses`/`default_gateway` below need this regardless of which
// `Tun` backend is selected — only `macos.rs`'s own `utun`-creation calls are
// specific to the LaunchDaemon backend, and are gated individually inside
// this module rather than by excluding the whole thing.
#[cfg(target_os = "macos")]
mod sys_macos;
// Compiled everywhere, on purpose: it holds the two macOS byte formats that
// are easy to get wrong and impossible to see, so its tests run on the same
// job as the rest of the suite rather than only on a Mac. See the module.
mod macos_wire;

#[cfg(target_os = "windows")]
mod sys_windows;
#[cfg(target_os = "windows")]
mod windows;

// ADR-0026: a macOS System Extension's `packetFlow` fd is reached the same
// private-KVC way iOS's is, over the same kernel primitive (`utun`) —
// `mobile`'s iOS `impl Tun` block already covers the framing this needs, so
// `network-extension` widens this module's reach rather than adding a
// second implementation of it.
#[cfg(any(
    target_os = "ios",
    target_os = "android",
    all(target_os = "macos", feature = "network-extension")
))]
mod mobile;

#[cfg(target_os = "linux")]
pub use linux::Tun;
#[cfg(all(target_os = "macos", not(feature = "network-extension")))]
pub use macos::Tun;
#[cfg(any(
    target_os = "ios",
    target_os = "android",
    all(target_os = "macos", feature = "network-extension")
))]
pub use mobile::Tun;
pub use userspace::{TcpHandle, UdpHandle, Userspace};
#[cfg(target_os = "windows")]
pub use windows::Tun;

use std::fmt;
use std::io;

use karst_proto::consts::TUNNEL_MTU;

/// Interface names are at most 15 bytes plus a terminating NUL.
pub const MAX_NAME_LEN: usize = 15;

/// Default interface name.
pub const DEFAULT_NAME: &str = "karst0";

/// How to bring up a TUN interface.
#[derive(Debug, Clone)]
pub struct TunConfig {
    /// Requested interface name. Empty asks the kernel to allocate one.
    pub name: String,
    /// Tunnel MTU. Must be [`TUNNEL_MTU`] — a field rather than a bare
    /// constant because path MTU discovery (PLAN.md Phase 6) is where this
    /// starts to vary, and that is the moment the checks here must be revisited
    /// rather than deleted.
    pub mtu: usize,
    /// Open the device non-blocking, for a poll-driven event loop.
    pub nonblocking: bool,
    /// Request `IFF_VNET_HDR` and segmentation offload.
    ///
    /// Best-effort: if the kernel declines, the device still comes up and
    /// returns one packet per read. Check [`Tun::offload`] for what actually
    /// happened rather than assuming this was honored.
    pub offload: bool,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: DEFAULT_NAME.to_owned(),
            mtu: TUNNEL_MTU,
            nonblocking: false,
            offload: false,
        }
    }
}

/// Why a TUN operation failed.
#[derive(Debug)]
pub enum TunError {
    /// The platform TUN facility could not be opened: `/dev/net/tun` on
    /// Linux (usually the `tun` module is not loaded, or a container lacks
    /// the device node), the `PF_SYSTEM` control socket on macOS, or
    /// `wintun.dll` and its expected exports on Windows.
    OpenDevice(io::Error),
    /// An `ioctl` failed. `op` names it, because `EPERM` alone says nothing
    /// about which privilege was missing.
    Ioctl {
        /// The operation that failed.
        op: &'static str,
        /// The underlying error.
        source: io::Error,
    },
    /// The requested name is too long or contains bytes the kernel will not
    /// accept in an interface name.
    InvalidName(String),
    /// The requested MTU is not the one the protocol permits.
    InvalidMtu {
        /// What was asked for.
        requested: usize,
        /// The only permitted value.
        required: usize,
    },
    /// A packet handed to `Tun::send` exceeds the interface MTU. The kernel
    /// would drop it silently.
    PacketTooLarge {
        /// Packet length.
        len: usize,
        /// Interface MTU.
        mtu: usize,
    },
    /// A receive buffer smaller than the MTU. The kernel truncates a packet
    /// that does not fit and reports no error, so this is refused up front
    /// rather than corrupting traffic invisibly.
    BufferTooSmall {
        /// Buffer length.
        len: usize,
        /// Interface MTU.
        mtu: usize,
    },
    /// A read or write on the device failed.
    Io(io::Error),
    /// A netlink request failed. `op` names it, because `EPERM` alone says
    /// nothing about which privilege was missing — routes need `CAP_NET_ADMIN`
    /// just as interface creation does.
    Netlink {
        /// The request that failed.
        op: &'static str,
        /// The underlying error.
        source: io::Error,
    },
    /// A system tool refused an operation — macOS only, where addressing and
    /// routing go through `ifconfig` and `route` rather than through a
    /// syscall. See [`macos`] for why.
    ///
    /// `detail` carries the tool's own message rather than a paraphrase: it is
    /// the more specific of the two, and an operator can search for it.
    Tool {
        /// The tool that refused.
        tool: &'static str,
        /// What it said, or the exit status if it said nothing.
        detail: String,
    },
    /// The operation needs a capability this handle does not have — Linux's
    /// `Tun::open_queue` on an interface `Tun::create` did not itself open
    /// with `IFF_MULTI_QUEUE`, most likely because the kernel declined it.
    Unsupported(&'static str),
}

impl fmt::Display for TunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenDevice(e) => write!(f, "opening the TUN device: {e}"),
            Self::Ioctl { op, source } | Self::Netlink { op, source } => {
                write!(f, "{op}: {source}")
            }
            Self::InvalidName(n) => write!(
                f,
                "invalid interface name {n:?}: at most {MAX_NAME_LEN} bytes of \
                 ASCII alphanumerics, '-', '_' or '.'"
            ),
            Self::InvalidMtu {
                requested,
                required,
            } => write!(
                f,
                "MTU {requested} is not permitted; Karst requires exactly \
                 {required} (spec §13.6: below it IPv6 cannot run inside the \
                 tunnel, above it transport messages would fragment)"
            ),
            Self::PacketTooLarge { len, mtu } => {
                write!(f, "packet of {len} B exceeds the {mtu} B interface MTU")
            }
            Self::BufferTooSmall { len, mtu } => write!(
                f,
                "receive buffer of {len} B is smaller than the {mtu} B MTU; a \
                 larger packet would be truncated without an error"
            ),
            Self::Io(e) => write!(f, "tun I/O: {e}"),
            Self::Tool { tool, detail } => write!(f, "{tool} {detail}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
        }
    }
}

impl std::error::Error for TunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::OpenDevice(e)
            | Self::Io(e)
            | Self::Ioctl { source: e, .. }
            | Self::Netlink { source: e, .. } => Some(e),
            _ => None,
        }
    }
}

/// Validate an interface name and encode it for the kernel.
///
/// The kernel is stricter than it looks: a name containing `/` or `:` breaks
/// the sysfs paths every tool uses to inspect the interface, and the kernel
/// reports only `EINVAL`. Rejecting here gives an operator something to act on.
///
/// # Errors
/// [`TunError::InvalidName`] if the name cannot be used.
pub fn encode_name(name: &str) -> Result<[u8; 16], TunError> {
    let invalid = || TunError::InvalidName(name.to_owned());
    if name.len() > MAX_NAME_LEN || name == "." || name == ".." {
        return Err(invalid());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(invalid());
    }
    let mut out = [0u8; 16];
    if let Some(head) = out.get_mut(..name.len()) {
        head.copy_from_slice(name.as_bytes());
    }
    Ok(out)
}

/// Decode a NUL-padded kernel interface name.
#[must_use]
pub fn decode_name(raw: &[u8; 16]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(raw.get(..end).unwrap_or_default()).into_owned()
}

/// Turn IPv4 forwarding on or off for one interface, through rtnetlink rather
/// than `/proc/sys`.
///
/// **Not a tunnel operation, and here anyway**, for the same reason as
/// [`local_addresses`]: it needs `AF_NETLINK`, and ADR-0003 keeps every such
/// call in this crate. It exists for a gateway in a container, where
/// `/proc/sys` is mounted read-only but the process holds `CAP_NET_ADMIN`.
/// IPv4 decides whether to forward a packet by the interface it arrived on,
/// so enabling every interface forwards as `net.ipv4.ip_forward = 1` would.
///
/// # Errors
/// [`TunError::InvalidName`] for a name the kernel cannot hold,
/// [`TunError::Ioctl`] if the interface does not exist, and
/// [`TunError::Netlink`] if the kernel refuses the change -- `EPERM` without
/// `CAP_NET_ADMIN`.
#[cfg(target_os = "linux")]
pub fn set_ipv4_forwarding(interface: &str, enabled: bool) -> Result<(), TunError> {
    use std::os::fd::AsFd as _;

    let name = encode_name(interface)?;
    let ctl = sys::control_socket().map_err(|source| TunError::Ioctl {
        op: "socket(AF_INET)",
        source,
    })?;
    let index = sys::interface_index(ctl.as_fd(), name).map_err(|source| TunError::Ioctl {
        op: "SIOCGIFINDEX",
        source,
    })?;
    let sock = sys::netlink_socket().map_err(|source| TunError::Netlink {
        op: "socket(AF_NETLINK)",
        source,
    })?;
    sys::set_ipv4_forwarding(sock.as_fd(), 1, index, enabled).map_err(|source| TunError::Netlink {
        op: "RTM_SETLINK",
        source,
    })
}

/// Every global-scope unicast address this host currently holds.
///
/// **Not a tunnel operation, and here anyway.** Resurgence needs the addresses a
/// peer might reach this node on (`spec/resurgence-v1.md` §7.3), which needs
/// `AF_NETLINK` and therefore `unsafe` — and ADR-0003 keeps every such call in
/// this crate. Putting it anywhere else would mean a second file with an
/// `unsafe` allow in it, which is the property that decision buys.
///
/// Loopback, link-local, tentative and deprecated addresses are already
/// excluded: a peer cannot reach any of them, so their absence is a fact about
/// the address rather than a policy choice. **The caller must still exclude
/// its own overlay addresses** — this reports what the host has, including the
/// tunnel's, and advertising a tunnel address as a way to reach the tunnel is
/// a loop.
///
/// # Errors
/// [`TunError::Netlink`] if the socket cannot be opened or the dump fails.
#[cfg(target_os = "linux")]
pub fn local_addresses() -> Result<Vec<std::net::IpAddr>, TunError> {
    use std::os::fd::AsFd as _;

    let sock = sys::netlink_socket().map_err(|source| TunError::Netlink {
        op: "socket(AF_NETLINK)",
        source,
    })?;
    sys::local_addresses(sock.as_fd(), 1)
        .map(|addresses| addresses.into_iter().map(|(ip, _)| ip).collect())
        .map_err(|source| TunError::Netlink {
            op: "RTM_GETADDR",
            source,
        })
}

/// One of the host's addresses, with the interface that holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAddress {
    /// The address, as [`local_addresses`] reports it.
    pub ip: std::net::IpAddr,
    /// The interface's name (`eth0`, `docker0`), or `None` where it is not
    /// known: always on macOS and Windows (see [`local_interface_addresses`]),
    /// and on Linux for an interface removed while it was being read.
    pub interface: Option<String>,
}

/// [`local_addresses`], each with the name of the interface that holds it.
///
/// **Names are read on Linux only.** The caller uses them to leave out
/// host-local bridges, such as Docker's `docker0` or libvirt's `virbr0`, whose
/// subnets every host reuses. Those bridges exist on Linux hosts; Docker
/// Desktop and its kind on macOS and Windows keep theirs inside a VM, so the
/// host never holds their addresses. Elsewhere every `interface` is `None`.
///
/// # Errors
/// As [`local_addresses`].
#[cfg(target_os = "linux")]
pub fn local_interface_addresses() -> Result<Vec<LocalAddress>, TunError> {
    use std::os::fd::AsFd as _;

    let sock = sys::netlink_socket().map_err(|source| TunError::Netlink {
        op: "socket(AF_NETLINK)",
        source,
    })?;
    let addresses = sys::local_addresses(sock.as_fd(), 1).map_err(|source| TunError::Netlink {
        op: "RTM_GETADDR",
        source,
    })?;
    Ok(addresses
        .into_iter()
        .map(|(ip, index)| LocalAddress {
            ip,
            interface: sys::interface_name(index),
        })
        .collect())
}

/// [`local_addresses`], each with the name of the interface that holds it:
/// on this platform, none. See the Linux version for why.
///
/// # Errors
/// As [`local_addresses`].
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub fn local_interface_addresses() -> Result<Vec<LocalAddress>, TunError> {
    Ok(local_addresses()?
        .into_iter()
        .map(|ip| LocalAddress {
            ip,
            interface: None,
        })
        .collect())
}

/// Every global-scope unicast address this host currently holds.
///
/// As the Linux path above, through `getifaddrs(3)`. It carries one documented
/// gap — tentative and deprecated IPv6 addresses are not filtered, because
/// `getifaddrs` does not report those flags; see [`sys_macos::local_addresses`]
/// for what that costs and why it is not a correctness problem.
///
/// # Errors
/// [`TunError::Netlink`] if the enumeration fails. The variant is shared with
/// the Linux path rather than duplicated: it means "the host's own network
/// configuration could not be read", which is the same fact on both.
#[cfg(target_os = "macos")]
pub fn local_addresses() -> Result<Vec<std::net::IpAddr>, TunError> {
    sys_macos::local_addresses().map_err(|source| TunError::Netlink {
        op: "getifaddrs",
        source,
    })
}

/// The next hop of the main-table default route, if this host has one.
///
/// Karst uses this as the well-known port-mapping gateway when explicit NAT
/// traversal is enabled: NAT-PMP and PCP are spoken to the default gateway's
/// next hop rather than discovered by multicast.
///
/// # Errors
/// [`TunError::Netlink`] if the socket cannot be opened or the dump fails.
#[cfg(target_os = "linux")]
pub fn default_gateway() -> Result<Option<std::net::IpAddr>, TunError> {
    use std::os::fd::AsFd as _;

    let sock = sys::netlink_socket().map_err(|source| TunError::Netlink {
        op: "socket(AF_NETLINK)",
        source,
    })?;
    sys::default_gateway(sock.as_fd(), 2).map_err(|source| TunError::Netlink {
        op: "RTM_GETROUTE",
        source,
    })
}

/// The next hop of the default route, if this host has one.
///
/// As the Linux path above, through `sysctl(NET_RT_DUMP)`.
///
/// # Errors
/// [`TunError::Netlink`] if the routing table cannot be read.
#[cfg(target_os = "macos")]
pub fn default_gateway() -> Result<Option<std::net::IpAddr>, TunError> {
    sys_macos::default_gateway().map_err(|source| TunError::Netlink {
        op: "sysctl(NET_RT_DUMP)",
        source,
    })
}

/// Every global-scope unicast address this host currently holds.
///
/// As the other platforms, through IP Helper's `GetUnicastIpAddressTable`
/// rather than `GetAdaptersAddresses` — see [`sys_windows::local_addresses`]
/// for why.
///
/// # Errors
/// [`TunError::Netlink`] if the table cannot be read. The variant is shared
/// with the other platforms rather than duplicated: it means "the host's own
/// network configuration could not be read", which is the same fact on all
/// three.
#[cfg(target_os = "windows")]
pub fn local_addresses() -> Result<Vec<std::net::IpAddr>, TunError> {
    sys_windows::local_addresses().map_err(|source| TunError::Netlink {
        op: "GetUnicastIpAddressTable",
        source,
    })
}

/// The next hop of the default route, if this host has one.
///
/// As the other platforms, through IP Helper's `GetIpForwardTable2`.
///
/// # Errors
/// [`TunError::Netlink`] if the forwarding table cannot be read.
#[cfg(target_os = "windows")]
pub fn default_gateway() -> Result<Option<std::net::IpAddr>, TunError> {
    sys_windows::default_gateway().map_err(|source| TunError::Netlink {
        op: "GetIpForwardTable2",
        source,
    })
}

/// Check a requested MTU against what the protocol permits.
///
/// # Errors
/// [`TunError::InvalidMtu`] for any value other than [`TUNNEL_MTU`].
pub fn validate_mtu(mtu: usize) -> Result<(), TunError> {
    if mtu == TUNNEL_MTU {
        Ok(())
    } else {
        Err(TunError::InvalidMtu {
            requested: mtu,
            required: TUNNEL_MTU,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn valid_names_round_trip() {
        for name in ["karst0", "k", "karst-1", "a.b_c", "abcdefghijklmno"] {
            let encoded = encode_name(name).expect("valid name");
            assert_eq!(decode_name(&encoded), name);
        }
    }

    /// A 16-byte name leaves no room for the terminating NUL.
    #[test]
    fn rejects_names_the_kernel_cannot_hold() {
        assert!(matches!(
            encode_name("abcdefghijklmnop"),
            Err(TunError::InvalidName(_))
        ));
    }

    #[test]
    fn rejects_names_that_break_sysfs() {
        for bad in ["karst/0", "karst:0", "karst 0", "karst\0", ".", ".."] {
            assert!(
                matches!(encode_name(bad), Err(TunError::InvalidName(_))),
                "{bad:?} must be rejected"
            );
        }
    }

    /// An empty name is legal: it asks the kernel to allocate `tunN`.
    #[test]
    fn an_empty_name_asks_the_kernel_to_choose() {
        assert_eq!(encode_name("").expect("empty is valid"), [0u8; 16]);
    }

    #[test]
    fn decoding_tolerates_an_unterminated_name() {
        assert_eq!(decode_name(&[b'x'; 16]), "x".repeat(16));
    }

    /// Both bounds matter and both are enforced — §13.6.
    #[test]
    fn only_the_protocol_mtu_is_accepted() {
        assert!(validate_mtu(TUNNEL_MTU).is_ok());
        for bad in [0, 576, 1279, 1281, 1500, 9000] {
            assert!(
                matches!(validate_mtu(bad), Err(TunError::InvalidMtu { .. })),
                "MTU {bad} must be rejected"
            );
        }
    }

    /// The error has to explain itself: an operator who sets 1500 needs to know
    /// why the value they use everywhere else is refused here.
    #[test]
    fn the_mtu_error_explains_both_bounds() {
        let msg = validate_mtu(1500).unwrap_err().to_string();
        assert!(msg.contains("1280"), "must name the required value: {msg}");
        assert!(msg.contains("§13.6"), "must cite the spec: {msg}");
        assert!(
            msg.contains("IPv6"),
            "must give the lower-bound reason: {msg}"
        );
        assert!(
            msg.contains("fragment"),
            "must give the upper-bound reason: {msg}"
        );
    }

    #[test]
    fn the_default_config_is_the_one_the_protocol_requires() {
        let cfg = TunConfig::default();
        assert!(validate_mtu(cfg.mtu).is_ok());
        assert!(encode_name(&cfg.name).is_ok());
    }
}
