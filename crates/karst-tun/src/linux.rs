// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! The Linux TUN interface.
//!
//! Safe throughout — every syscall goes through [`crate::sys`], which is the
//! only module permitted `unsafe`.

use std::fs::{File, OpenOptions};
use std::io::{IoSlice, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;

use crate::sys;
use crate::vnet::{self, VnetHdr, VNET_HDR_LEN};
use crate::{decode_name, encode_name, validate_mtu, TunConfig, TunError};

/// Cap on segments produced by one coalesced read.
///
/// A bound rather than a guess: it is what stops a malformed or hostile
/// `gso_size` turning one read into an unbounded allocation. 64 KB of payload
/// at the smallest sane segment size stays well inside it.
const MAX_SEGMENTS: usize = 128;

const DEV_NET_TUN: &str = "/dev/net/tun";

/// Open the TUN clone device, creating its node first if this process's
/// `/dev` lacks one -- a container that was given `CAP_NET_ADMIN` and
/// `CAP_MKNOD` but not the host's `/dev/net/tun`. If the node cannot be
/// created, the original "not found" is what the caller sees, since that is
/// the fact an operator can act on.
fn open_tun_device(opts: &OpenOptions) -> Result<File, TunError> {
    match opts.open(DEV_NET_TUN) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let created = std::fs::create_dir_all("/dev/net")
                .and_then(|()| sys::make_tun_node(c"/dev/net/tun"));
            match created {
                Ok(()) => {}
                Err(made) if made.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(TunError::OpenDevice(error)),
            }
            opts.open(DEV_NET_TUN).map_err(TunError::OpenDevice)
        }
        result => result.map_err(TunError::OpenDevice),
    }
}

/// An open TUN interface.
///
/// Dropping this closes the descriptor, and the kernel removes the interface —
/// TUN devices created this way are not persistent unless `TUNSETPERSIST` is
/// used, which Karst deliberately does not do: a crashed daemon should not
/// leave a dead interface routing traffic into a black hole.
#[derive(Debug)]
pub struct Tun {
    dev: File,
    name: String,
    mtu: usize,
    /// Whether reads and writes carry a `virtio_net_hdr`, and so whether the
    /// kernel may hand over coalesced segments.
    offload: bool,
    /// Whether this handle negotiated `IFF_MULTI_QUEUE`, and so whether
    /// [`Tun::open_queue`] can attach another queue to the same interface.
    /// Device-wide once set at [`Tun::create`] time — see the constant's own
    /// doc comment in `sys` for why a later open cannot change it.
    multi_queue: bool,
    /// Whether this handle (and so every queue [`Tun::open_queue`] opens from
    /// it) was opened `O_NONBLOCK`. Carried rather than re-read from the fd,
    /// since a queue's own open call is what needs to match it.
    nonblocking: bool,
    /// Netlink sequence numbers for route requests.
    ///
    /// Atomic because routes are added from the control thread while the
    /// datapath threads hold `&self`, and a reply must be matched to the
    /// request that caused it rather than assumed to be the right one.
    route_seq: std::sync::atomic::AtomicU32,
}

impl Tun {
    /// Create and configure a TUN interface.
    ///
    /// The interface is created, its MTU set, and it is brought up. Addresses
    /// are assigned separately — see [`Tun::set_ipv4`] and [`Tun::set_ipv6`] —
    /// because the control plane supplies them later than interface creation.
    ///
    /// # Errors
    /// [`TunError::InvalidName`] or [`TunError::InvalidMtu`] for a
    /// configuration that cannot work; [`TunError::OpenDevice`] if
    /// `/dev/net/tun` is unavailable; [`TunError::Ioctl`] if a step is refused,
    /// which without `CAP_NET_ADMIN` means `TUNSETIFF` failing with `EPERM`.
    pub fn create(cfg: &TunConfig) -> Result<Self, TunError> {
        let requested = encode_name(&cfg.name)?;
        validate_mtu(cfg.mtu)?;

        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        if cfg.nonblocking {
            opts.custom_flags(libc::O_NONBLOCK);
        }
        let dev = open_tun_device(&opts)?;

        // IFF_NO_PI: no 4-byte packet-information prefix, so one read is
        // exactly one IP packet with nothing to strip.
        //
        // IFF_VNET_HDR additionally prefixes a `virtio_net_hdr`, which is what
        // lets the kernel coalesce; IFF_MULTI_QUEUE is what lets `open_queue`
        // attach a second, independent queue later (karst-net/karst#118). Both
        // are requested richest-first and dropped one at a time on refusal —
        // multi-queue before offload, since offload's fallback predates it and
        // is kept exactly as it was for a kernel or container that supports
        // neither. Whichever rung actually succeeds decides both flags at once:
        // there is no later chance to add either back, only to open a *queue*
        // that inherits whatever this call negotiated (see `open_queue`'s own
        // doc comment for why offload cannot be negotiated per queue).
        let base = sys::IFF_TUN | sys::IFF_NO_PI;
        let mut rungs: Vec<(i16, bool, bool)> = Vec::with_capacity(4);
        if cfg.offload {
            rungs.push((base | sys::IFF_MULTI_QUEUE | sys::IFF_VNET_HDR, true, true));
        }
        rungs.push((base | sys::IFF_MULTI_QUEUE, false, true));
        if cfg.offload {
            rungs.push((base | sys::IFF_VNET_HDR, true, false));
        }
        rungs.push((base, false, false));

        let mut negotiated = None;
        let mut last_err = None;
        for (flags, off, mq) in rungs {
            match sys::set_iff(dev.as_fd(), requested, flags) {
                Ok(name) => {
                    negotiated = Some((name, off, mq));
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let Some((assigned, mut offload, multi_queue)) = negotiated else {
            return Err(TunError::Ioctl {
                op: "TUNSETIFF",
                // The loop above always tries `base` alone last, with no flag
                // that could plausibly be refused, so reaching here without a
                // recorded error would mean the loop never ran at all.
                source: last_err.unwrap_or_else(std::io::Error::last_os_error),
            });
        };
        let name = decode_name(&assigned);

        if offload {
            // Both of these are best-effort. If either is refused the device
            // still works — it simply returns one packet per read — so the flag
            // is lowered rather than the interface abandoned.
            let sized =
                sys::set_vnet_hdr_size(dev.as_fd(), i32::try_from(VNET_HDR_LEN).unwrap_or(10))
                    .is_ok();
            let enabled = sys::set_offload(
                dev.as_fd(),
                sys::TUN_F_CSUM | sys::TUN_F_TSO4 | sys::TUN_F_TSO6,
            )
            .is_ok();
            offload = sized && enabled;
        }

        let sock = sys::control_socket().map_err(|source| TunError::Ioctl {
            op: "socket(AF_INET)",
            source,
        })?;

        let mtu = i32::try_from(cfg.mtu).map_err(|_| TunError::InvalidMtu {
            requested: cfg.mtu,
            required: karst_proto::consts::TUNNEL_MTU,
        })?;
        sys::set_mtu(sock.as_fd(), assigned, mtu).map_err(|source| TunError::Ioctl {
            op: "SIOCSIFMTU",
            source,
        })?;
        sys::set_up(sock.as_fd(), assigned).map_err(|source| TunError::Ioctl {
            op: "SIOCSIFFLAGS",
            source,
        })?;

        Ok(Self {
            dev,
            name,
            mtu: cfg.mtu,
            offload,
            multi_queue,
            nonblocking: cfg.nonblocking,
            // 1 rather than 0: netlink treats sequence 0 as unsolicited, which
            // would make an ack indistinguishable from a broadcast.
            route_seq: std::sync::atomic::AtomicU32::new(1),
        })
    }

    /// Whether segmentation offload is active on this device.
    #[must_use]
    pub fn offload(&self) -> bool {
        self.offload
    }

    /// Whether this handle can grow a second queue via [`Tun::open_queue`].
    #[must_use]
    pub fn multi_queue(&self) -> bool {
        self.multi_queue
    }

    /// Open one more queue on the interface this handle already created.
    ///
    /// Each open of `/dev/net/tun` naming the same interface with
    /// `IFF_MULTI_QUEUE` set is an independent queue the kernel load-balances
    /// packets across — karst-net/karst#118's sharded datapath. Which queue a
    /// given packet lands on is the kernel's own flow hash of the packet
    /// being read here, not a choice this crate makes — it does not steer by
    /// peer, so more queues raise aggregate throughput across peers and flows
    /// rather than any single flow's ceiling.
    ///
    /// **Offload cannot be requested independently per queue.** Confirmed
    /// against a live kernel while implementing this: `IFF_VNET_HDR` is
    /// negotiated once, for the whole device, at [`Tun::create`] time, and
    /// `/sys/class/net/<if>/tun_flags` does not change on a later
    /// `TUNSETIFF` regardless of what it asks for. So the new handle simply
    /// inherits this one's [`Tun::offload`] rather than re-negotiating it —
    /// asking for anything else would silently not happen anyway.
    ///
    /// # Errors
    /// [`TunError::Unsupported`] if this handle did not itself negotiate
    /// `IFF_MULTI_QUEUE` at creation — most likely a kernel or container old
    /// enough to decline the flag entirely, in which case no queue on this
    /// interface can ever have a sibling. [`TunError::OpenDevice`] if
    /// `/dev/net/tun` cannot be reopened; [`TunError::Ioctl`] if the kernel
    /// refuses the attach, including a name mismatch if the interface was
    /// removed and recreated by something else between the two opens.
    pub fn open_queue(&self) -> Result<Self, TunError> {
        if !self.multi_queue {
            return Err(TunError::Unsupported(
                "this interface was not created with IFF_MULTI_QUEUE",
            ));
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        if self.nonblocking {
            opts.custom_flags(libc::O_NONBLOCK);
        }
        let dev = opts.open(DEV_NET_TUN).map_err(TunError::OpenDevice)?;

        let flags = sys::IFF_TUN
            | sys::IFF_NO_PI
            | sys::IFF_MULTI_QUEUE
            | if self.offload { sys::IFF_VNET_HDR } else { 0 };
        sys::set_iff(dev.as_fd(), self.encoded_name()?, flags).map_err(|source| {
            TunError::Ioctl {
                op: "TUNSETIFF (additional queue)",
                source,
            }
        })?;

        Ok(Self {
            dev,
            name: self.name.clone(),
            mtu: self.mtu,
            offload: self.offload,
            multi_queue: true,
            nonblocking: self.nonblocking,
            // Independent from the primary's: each queue only ever uses this
            // to tag its own route/address requests against its own fresh
            // netlink socket, so nothing compares one queue's counter with
            // another's.
            route_seq: std::sync::atomic::AtomicU32::new(1),
        })
    }

    /// The interface name the kernel assigned.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The interface MTU.
    #[must_use]
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// Kernel interface index, for services such as systemd-resolved that
    /// scope their configuration to an interface rather than its name.
    ///
    /// The value is looked up when requested instead of cached: an interface
    /// may be deleted and recreated with the same name by an external manager.
    ///
    /// # Errors
    ///
    /// Returns [`TunError::Ioctl`] when the kernel rejects the interface
    /// lookup, including when the interface disappeared concurrently.
    pub fn ifindex(&self) -> Result<u32, TunError> {
        let ctl = sys::control_socket().map_err(|source| TunError::Ioctl {
            op: "socket(AF_INET)",
            source,
        })?;
        sys::interface_index(ctl.as_fd(), self.encoded_name()?).map_err(|source| TunError::Ioctl {
            op: "SIOCGIFINDEX",
            source,
        })
    }

    /// The raw descriptor, for registering with an event loop.
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.dev.as_raw_fd()
    }

    /// Assign an IPv4 address with a prefix length.
    ///
    /// # Errors
    /// [`TunError::Ioctl`] if the assignment is refused.
    pub fn set_ipv4(&self, addr: Ipv4Addr, prefix_len: u8) -> Result<(), TunError> {
        let mask = Ipv4Addr::from(
            u32::MAX
                .checked_shl(32 - u32::from(prefix_len))
                .unwrap_or(0),
        );
        let sock = sys::control_socket().map_err(|source| TunError::Ioctl {
            op: "socket(AF_INET)",
            source,
        })?;
        sys::set_ipv4(sock.as_fd(), self.encoded_name()?, addr, mask).map_err(|source| {
            TunError::Ioctl {
                op: "SIOCSIFADDR",
                source,
            }
        })
    }

    /// Assign an IPv6 address with a prefix length.
    ///
    /// # Errors
    /// [`TunError::Ioctl`] if the assignment is refused.
    pub fn set_ipv6(&self, addr: Ipv6Addr, prefix_len: u8) -> Result<(), TunError> {
        let sock4 = sys::control_socket().map_err(|source| TunError::Ioctl {
            op: "socket(AF_INET)",
            source,
        })?;
        let sock6 = sys::control_socket_v6().map_err(|source| TunError::Ioctl {
            op: "socket(AF_INET6)",
            source,
        })?;
        sys::set_ipv6(
            sock6.as_fd(),
            sock4.as_fd(),
            self.encoded_name()?,
            addr,
            u32::from(prefix_len),
        )
        .map_err(|source| TunError::Ioctl {
            op: "SIOCSIFADDR (IPv6)",
            source,
        })
    }

    /// Assign either family.
    ///
    /// # Errors
    /// As [`Tun::set_ipv4`] and [`Tun::set_ipv6`].
    pub fn set_address(&self, addr: IpAddr, prefix_len: u8) -> Result<(), TunError> {
        match addr {
            IpAddr::V4(a) => self.set_ipv4(a, prefix_len),
            IpAddr::V6(a) => self.set_ipv6(a, prefix_len),
        }
    }

    /// Route `dst/prefix_len` over this interface.
    ///
    /// # Why this is needed at all
    ///
    /// Assigning an address gives the kernel a connected route for that address
    /// and its on-link prefix, and nothing else. A peer inside the prefix is
    /// therefore reachable for free — but a peer outside it is not, and a subnet
    /// router advertising, say, `192.168.1.0/24` is exactly that case. Without
    /// a route the kernel never hands those packets to the tunnel: they go to
    /// the default gateway instead, which is worse than dropping them.
    ///
    /// The route is **on-link** — scope `RT_SCOPE_LINK`, no gateway. A tunnel
    /// peer is not behind a next hop; it is the far end of the interface.
    ///
    /// Adding a route that already exists succeeds rather than failing, so a
    /// daemon restart does not come up missing routes it left behind.
    ///
    /// # Errors
    /// [`TunError::Netlink`] if the kernel refuses the request. `EPERM` means
    /// the process lacks `CAP_NET_ADMIN`.
    pub fn add_route(&self, dst: IpAddr, prefix_len: u8) -> Result<(), TunError> {
        self.route(sys::RouteOp::Add, dst, prefix_len, "RTM_NEWROUTE")
    }

    /// Stop routing `dst/prefix_len` over this interface.
    ///
    /// Used when a peer leaves the netmap. Leaving the route behind would send
    /// that peer's traffic into a tunnel that no longer has anywhere to put it
    /// — a black hole rather than the "no route to host" the host stack would
    /// otherwise report.
    ///
    /// # Errors
    /// [`TunError::Netlink`] if the kernel refuses. A route that is already
    /// absent is **not** an error: the desired state is what matters, and
    /// something else having removed it first is not a failure.
    pub fn remove_route(&self, dst: IpAddr, prefix_len: u8) -> Result<(), TunError> {
        match self.route(sys::RouteOp::Delete, dst, prefix_len, "RTM_DELROUTE") {
            Err(TunError::Netlink { source, .. }) if sys::is_absent(&source) => Ok(()),
            other => other,
        }
    }

    fn route(
        &self,
        op: sys::RouteOp,
        dst: IpAddr,
        prefix_len: u8,
        what: &'static str,
    ) -> Result<(), TunError> {
        let max = if dst.is_ipv4() { 32 } else { 128 };
        if prefix_len > max {
            return Err(TunError::Netlink {
                op: what,
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("prefix length /{prefix_len} exceeds /{max} for this family"),
                ),
            });
        }

        let ctl = sys::control_socket().map_err(|source| TunError::Ioctl {
            op: "socket(AF_INET)",
            source,
        })?;
        let index = sys::interface_index(ctl.as_fd(), self.encoded_name()?).map_err(|source| {
            TunError::Ioctl {
                op: "SIOCGIFINDEX",
                source,
            }
        })?;

        let nl = sys::netlink_socket().map_err(|source| TunError::Netlink {
            op: "socket(AF_NETLINK)",
            source,
        })?;
        // A per-request sequence number, so a reply can be matched to the
        // request that caused it rather than assumed to be the right one.
        let seq = self.next_seq();
        sys::route(nl.as_fd(), op, seq, dst, prefix_len, index)
            .map_err(|source| TunError::Netlink { op: what, source })
    }

    /// A fresh netlink sequence number.
    fn next_seq(&self) -> u32 {
        self.route_seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// Add `addr/prefix_len` to this interface **without** displacing
    /// whatever address [`Tun::set_address`] already assigned it.
    ///
    /// # Why this exists separately from `set_address`
    ///
    /// `set_address` assigns through `SIOCSIFADDR`, the classic ioctl that
    /// *replaces* an interface's address — calling it a second time for a
    /// different address leaves only the second one behind, silently. The
    /// `KarstDNS` stub host address must coexist with the node's own overlay
    /// address on the same kernel TUN device, so it needs the same additive
    /// rtnetlink path `add_route` already uses for routes: `RTM_NEWADDR`
    /// adds an address alongside any others already present, rather than
    /// replacing them.
    ///
    /// # Errors
    /// [`TunError::Netlink`] if the kernel refuses the request.
    pub fn add_secondary_address(&self, addr: IpAddr, prefix_len: u8) -> Result<(), TunError> {
        let ctl = sys::control_socket().map_err(|source| TunError::Ioctl {
            op: "socket(AF_INET)",
            source,
        })?;
        let index = sys::interface_index(ctl.as_fd(), self.encoded_name()?).map_err(|source| {
            TunError::Ioctl {
                op: "SIOCGIFINDEX",
                source,
            }
        })?;

        let nl = sys::netlink_socket().map_err(|source| TunError::Netlink {
            op: "RTM_NEWADDR",
            source,
        })?;
        let seq = self.next_seq();
        sys::new_address(nl.as_fd(), seq, addr, prefix_len, index).map_err(|source| {
            TunError::Netlink {
                op: "RTM_NEWADDR",
                source,
            }
        })
    }

    /// Add `addr/prefix_len` alongside the addresses already assigned — how a
    /// node takes a new overlay address before dropping the old one. The
    /// kernel adds the connected prefix route itself.
    ///
    /// # Errors
    /// As [`Tun::add_secondary_address`].
    pub fn add_address(&self, addr: IpAddr, prefix_len: u8) -> Result<(), TunError> {
        self.add_secondary_address(addr, prefix_len)
    }

    /// Remove `addr/prefix_len` from this interface — the inverse of
    /// [`Tun::add_secondary_address`], used when the control server moves this
    /// node to a new overlay address. The kernel withdraws the address's
    /// connected route with it.
    ///
    /// `prefix_len` must be the one the address was assigned with: the kernel
    /// matches on it. An address that is already gone is **not** an error.
    ///
    /// # Errors
    /// [`TunError::Netlink`] if the kernel refuses for any other reason.
    pub fn remove_address(&self, addr: IpAddr, prefix_len: u8) -> Result<(), TunError> {
        let ctl = sys::control_socket().map_err(|source| TunError::Ioctl {
            op: "socket(AF_INET)",
            source,
        })?;
        let index = sys::interface_index(ctl.as_fd(), self.encoded_name()?).map_err(|source| {
            TunError::Ioctl {
                op: "SIOCGIFINDEX",
                source,
            }
        })?;
        let nl = sys::netlink_socket().map_err(|source| TunError::Netlink {
            op: "RTM_DELADDR",
            source,
        })?;
        let seq = self.next_seq();
        match sys::del_address(nl.as_fd(), seq, addr, prefix_len, index) {
            Err(source) if sys::is_absent_address(&source) => Ok(()),
            other => other.map_err(|source| TunError::Netlink {
                op: "RTM_DELADDR",
                source,
            }),
        }
    }

    /// Read one outbound IP packet from the host.
    ///
    /// Returns the packet length. `buf` must be at least [`Tun::mtu`] bytes: a
    /// short buffer makes the kernel truncate silently, which would corrupt
    /// traffic with no error anywhere to explain it.
    ///
    /// # Errors
    /// [`TunError::BufferTooSmall`] for an undersized buffer; [`TunError::Io`]
    /// on a read failure, including `WouldBlock` on a non-blocking device.
    pub fn recv(&self, buf: &mut [u8]) -> Result<usize, TunError> {
        if buf.len() < self.mtu {
            return Err(TunError::BufferTooSmall {
                len: buf.len(),
                mtu: self.mtu,
            });
        }
        // `&self`, not `&mut self`: a character device handles concurrent reads
        // and writes, and each syscall carries exactly one packet, so there is
        // no interleaving to protect against. A `&mut self` here would force a
        // daemon to hold a lock across a *blocking* read — which would stall
        // every inbound packet waiting to be written for as long as the host
        // sent nothing.
        if !self.offload {
            return (&self.dev).read(buf).map_err(TunError::Io);
        }
        // With offload the device prefixes a header even for a single packet,
        // so it has to be read and stripped.
        let n = (&self.dev).read(buf).map_err(TunError::Io)?;
        let hdr = VnetHdr::parse(buf.get(..n).unwrap_or_default())
            .ok_or(TunError::Io(std::io::Error::other("short virtio_net_hdr")))?;
        if hdr.is_segmented() {
            // A caller using the single-packet API cannot receive a coalesced
            // buffer; saying so is better than silently handing back something
            // that is not a packet.
            return Err(TunError::Io(std::io::Error::other(
                "coalesced segment on the single-packet path; use recv_segments",
            )));
        }
        buf.copy_within(VNET_HDR_LEN..n, 0);
        Ok(n.saturating_sub(VNET_HDR_LEN))
    }

    /// Read from the device, splitting a coalesced segment if there is one.
    ///
    /// `out` receives one entry per wire-legal packet — usually one, and many
    /// when the kernel has coalesced a TCP stream. This is the path that makes
    /// offload worth having: one syscall can yield tens of packets.
    ///
    /// # Errors
    /// [`TunError::BufferTooSmall`] if `buf` cannot hold a coalesced read;
    /// [`TunError::Io`] on a read failure or a segment that cannot be split.
    pub fn recv_segments(&self, buf: &mut [u8], out: &mut Vec<Vec<u8>>) -> Result<usize, TunError> {
        out.clear();
        if !self.offload {
            let n = self.recv(buf)?;
            out.push(buf.get(..n).unwrap_or_default().to_vec());
            return Ok(out.len());
        }
        if buf.len() < self.mtu + VNET_HDR_LEN {
            return Err(TunError::BufferTooSmall {
                len: buf.len(),
                mtu: self.mtu + VNET_HDR_LEN,
            });
        }

        let n = (&self.dev).read(buf).map_err(TunError::Io)?;
        let read = buf.get(..n).unwrap_or_default();
        let hdr = VnetHdr::parse(read)
            .ok_or_else(|| TunError::Io(std::io::Error::other("short virtio_net_hdr")))?;
        let packet = read.get(VNET_HDR_LEN..).unwrap_or_default();

        let segments = vnet::split_gso(packet, &hdr, MAX_SEGMENTS)
            .map_err(|e| TunError::Io(std::io::Error::other(format!("{e:?}"))))?;
        *out = segments;
        Ok(out.len())
    }

    /// Write one inbound IP packet to the host.
    ///
    /// Takes `&self` for the reason given on [`Tun::recv`].
    ///
    /// # Errors
    /// [`TunError::PacketTooLarge`] if the packet exceeds the MTU;
    /// [`TunError::Io`] on a write failure.
    pub fn send(&self, packet: &[u8]) -> Result<usize, TunError> {
        if packet.len() > self.mtu {
            return Err(TunError::PacketTooLarge {
                len: packet.len(),
                mtu: self.mtu,
            });
        }
        if !self.offload {
            return (&self.dev).write(packet).map_err(TunError::Io);
        }
        // With offload the device expects a header on every write. An all-zero
        // one means "one packet, no segmentation, checksum already valid",
        // which is exactly what a decrypted tunnel packet is.
        //
        // `write_vectored` rather than building a joined buffer: the kernel
        // gathers the two pieces itself, so this costs no allocation and no
        // copy per packet. It is also plain safe Rust — `IoSlice` is the
        // standard library's own wrapper over `iovec`.
        let header = VnetHdr::default().encode();
        let written = (&self.dev)
            .write_vectored(&[IoSlice::new(&header), IoSlice::new(packet)])
            .map_err(TunError::Io)?;
        Ok(written.saturating_sub(VNET_HDR_LEN))
    }

    fn encoded_name(&self) -> Result<[u8; 16], TunError> {
        encode_name(&self.name)
    }
}

impl AsFd for Tun {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.dev.as_fd()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    /// A handle standing in for one that failed to negotiate
    /// `IFF_MULTI_QUEUE` — no `CAP_NET_ADMIN` needed, since it never calls
    /// `TUNSETIFF` at all. `/dev/null` only has to be *some* open file; its
    /// contents are never read or written on this path.
    fn non_multi_queue_handle() -> Tun {
        Tun {
            dev: File::open("/dev/null").expect("/dev/null always exists"),
            name: "karst-fake".to_owned(),
            mtu: karst_proto::consts::TUNNEL_MTU,
            offload: false,
            multi_queue: false,
            nonblocking: false,
            route_seq: std::sync::atomic::AtomicU32::new(1),
        }
    }

    /// **`open_queue` must refuse before it opens anything**, on a handle
    /// that never negotiated `IFF_MULTI_QUEUE` in the first place — there is
    /// no flag combination a second `TUNSETIFF` could send that would attach
    /// a queue to a device that was never made multi-queue-capable (§sys's
    /// own doc comment on `IFF_MULTI_QUEUE`, confirmed against a live
    /// kernel). Asking the kernel anyway would fail too, but with an `EINVAL`
    /// that names no cause; refusing here names the actual one.
    #[test]
    fn open_queue_refuses_a_handle_that_is_not_multi_queue() {
        let tun = non_multi_queue_handle();
        let err = tun.open_queue().expect_err("must refuse");
        assert!(
            matches!(err, TunError::Unsupported(_)),
            "got {err:?}, expected TunError::Unsupported"
        );
    }
}
