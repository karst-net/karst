<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Karst

**A post-quantum mesh VPN with self-hosted coordination, an admin console, and
user management.**

**[karst-net.github.io](https://karst-net.github.io)** has the project
overview for a non-technical read; this README is the technical one.

> **Status: beta.** Karst is being tested with design partners across every
> product feature and supported client platform. It is not a production or
> general-availability release: interoperability, upgrade behavior, platform
> integration, and operational workflows remain under active validation. Wire
> formats may change without compatibility guarantees. No external
> cryptographic review has happened yet; a self-service external
> penetration-test toolkit and runbook are available
> ([`deploy/compose/prod/pentest`](deploy/compose/prod/pentest)) in place of a
> commissioned engagement. Start with
> the [install guide](docs/GETTING-STARTED.md), then use the
> [operations manual](docs/OPERATIONS.md),
> [security whitepaper](docs/SECURITY-WHITEPAPER.md), and
> [WireGuard/Tailscale migration guide](docs/MIGRATING-FROM-WIREGUARD-TAILSCALE.md).

Karst is a Tailscale-equivalent overlay network in which every long-term
cryptographic dependency is post-quantum. The driving threat is
**harvest-now-decrypt-later**: traffic recorded today, decrypted years from now
by a quantum computer. That deadline has already passed for anything you send
over a classical VPN — which is the reason this project exists.

## Beta scope: what we are testing

The headline: **two `karstd` daemons, a real estavelle and a real coordination
server, in separate network namespaces with real TUN devices, reaching a direct
encrypted path and exchanging TCP under a port-scoped ACL.** Including when both
nodes are behind their own NATs, which is the ordinary home-to-home case.

```
A: endpoint = "-"                 state = "connecting"   transport = "estavelle"
B: endpoint = "-"                 state = "established"  transport = "estavelle"
...
A: endpoint = "10.99.0.2:51820"   state = "established"  transport = "direct"
B: endpoint = "10.99.0.1:51820"   state = "established"  transport = "direct"
```

| Area | Status |
|---|---|
| **PHREATIC** — handshake and datapath ([spec](spec/phreatic-v1.md)) | Draft 0.2. ML-KEM-1024, fragmentation, stateless-under-load responder, rekey |
| **KARST-CONTROL** — control channel ([spec](spec/karst-control-v1.md)) | Draft 0.1. Enrollment, netmap, per-pair PSKs and disco keys, encrypted cache |
| **Ponor** — estavelle ([spec](spec/ponor-v1.md)) | Draft 0.1. TLS 1.3 with `X25519MLKEM768` enforced, ML-DSA-87 estavelle identity, structural admission |
| **Resurgence** — NAT traversal ([spec](spec/aven-v1.md)) | Draft 0.1. Probing, path selection with hysteresis, candidate exchange, server-reflexive discovery |
| `karstd` — node agent | TUN or userspace datapath, stateful packet filter, discovery, estavelle client |
| `karst-estavelle` — estavelle server | Forwarding, presence, rate limiting, Resurgence reflector |
| `karst-portmap` — NAT-PMP and PCP | Codec for both, verified against `miniupnpd` rather than against itself; wired into `karstd` |
| `karst-control` — coordination server (Go) | Enrollment, netmap, policy, audit, estavelle registry, SSO and SCIM 2.0 |
| Console / portal (TypeScript) | Administration, invitations, device lifecycle, policy and self-service downloads |
| **KarstDNS** — mesh name resolution ([spec](spec/karstdns-v1.md)) | Resolver, split DNS and host integration: Linux (`systemd-resolved`/NetworkManager/`resolv.conf`), macOS (`/etc/resolver`) and Windows (NRPT) |
| Windows client | TUN adapter and session I/O, IP Helper addressing, SCM service integration, protected key storage, and MSI installer are built; Wintun signer verification and adapter creation run in Windows CI. Unsigned Karst executables/MSI and release validation remain beta work |
| **Bedrock** network lock | Root bootstrap, offline `karst-bedrock` signer, hash-chained audit log, client enforcement, and automated audit anchoring through [ADR-0016](docs/adr/0016-capability-scoped-anchor-authorities.md)'s capability-scoped authority tier — implemented in both languages against shared vectors |
| Aven (subnet and exit behavior) and ACL-gated SSH | Managed route distribution, exit-node consent and forwarding, plus a separately authorized SSH admission gate |
| Operations | Prometheus metrics, diagnostics/bug reports, HA engineering drills and deployment artifacts |

### Supported beta clients

| Platform | Client experience under test |
|---|---|
| **Linux** (x86-64, arm64) | Debian/RHEL packages, systemd service, desktop setup, TUN or userspace networking, and mesh DNS integration |
| **macOS** (Apple Silicon, Intel) | Signed/notarized `.pkg`, LaunchDaemon, menu-bar status app, TUN or userspace networking, and mesh DNS integration |
| **Windows** (x64) | MSI, Windows service, userspace networking and NRPT DNS integration; Wintun distribution and release-signing validation remain beta work |

Mobile clients (iOS and Android), FreeBSD, and other platforms are not
supported beta targets.

**About 2,000 Rust tests** and **over 3,000 Go tests** run unprivileged on Linux; a
further suite runs under `sudo` with real network namespaces
(`just test-privileged`), including a thirteen-check NAT matrix and
**thirteen end-to-end aquifer topologies** — each one a whole aquifer, and each
ending in a TCP conversation under an ACL. (Counted in December 2026: `#[test]`
functions in the workspace, less the `#[ignore]`d privileged ones and those
that build only on macOS or Windows; `go test -list` across `server/`, about
1,350 of them in Karst's own `internals/karst` packages; and the `run(Shape::…)`
cases in `bins/karstd/tests/aquifer.rs`, 13 of the 36 tests there.) That suite
also carries ADR-0012's userspace release gate, which runs its daemon with **no
capabilities at all** and reads the kernel's record back to prove it.

| Node A is behind | Node B is behind | Result |
|---|---|---|
| *(nothing)* | *(nothing)* | direct |
| **same NAT, one LAN** | **same NAT, one LAN** | **direct** — over private addresses |
| port-restricted cone | *(nothing)* | direct |
| port-restricted cone | port-restricted cone | direct |
| symmetric | *(nothing)* | direct |
| symmetric | address-restricted cone | direct |
| symmetric **with a port mapping** | symmetric | **direct** — PCP/NAT-PMP |
| symmetric | port-restricted cone **with a port mapping** | **direct** — PCP/NAT-PMP |
| symmetric | port-restricted cone | estavelle — no mapping to ask for |
| symmetric | symmetric | estavelle — not winnable; see below |
| all UDP dropped | *(nothing)* | estavelle, and correctly so |

**Eight of eleven, and the three that stay relayed are asserted to stay
relayed.** The two *symmetric → port-restricted cone* rows are one pairing —
a CGNAT subscriber talking to somebody on a home router, the commonest hard case
there is — and the only difference between them is whether that router
answers PCP. They are kept as a pair because neither is honest alone: the
relayed one reads as a limit of the protocol, and the direct one hides that the
capability comes from the far end's router rather than from Karst.

A node that advertises an address it is not reachable at is worse than one that
admits it is relayed, so those rows fail if either end ever reports `direct`.

### Formal models

Nine ProVerif models run in CI, including the ones that **must fail** — gated on
the number of failing queries, so a change that quietly stopped a demonstration
demonstrating anything would break the build.

| Model | Result |
|---|---|
| `phreatic.pv`, `karst-control.pv`, `ponor.pv`, `aven.pv` | ✅ 4/4 each |
| `phreatic-dh-broken.pv` — classical break | ✅ 4/4 |
| `phreatic-kem-broken.pv` — lattice break | ❌ **does not terminate** |
| `karst-control-nofs.pv`, `ponor-norelayid.pv`, `aven-headeronly.pv` | must-fail, and do |

Two of those found real defects before the code shipped: `aven.pv` produced a
**reflector** in draft 0.1 of Resurgence (a `Ping` is authenticated, which is not the
same as saying a genuine one cannot be *replayed*), and `ponor-norelayid.pv`
shows a rogue estavelle replaying a client's authentication to the real one.

### Beta caveats stated plainly

A security project that advertises only its wins is not trustworthy.

- **No external cryptographic or security review has happened.** Symbolic models
  check a design, not an implementation. The beta program tests features; it
  is not a substitute for independent assessment.
- **ADR-0002's "secure if either cryptographic family holds" is not fully
  proved.** The classical-break direction is proved in ProVerif; the
  lattice-break direction has bounded Verifpal verification only, because
  `phreatic-kem-broken.pv` does not terminate. See
  [spec/models/README.md](spec/models/README.md), which explains why and what
  was tried.
- **Ponor derives no session key** (`ponor-v1.md` §13.3), so the estavelle's frame
  stream is protected by TLS alone. Bounded — payloads are already end-to-end
  ciphertext — but it is a TLS dependency the other two protocols do not have.
- **`CallMeMaybe` bodies are not encrypted** (`aven-v1.md` §12.3), so an estavelle
  operator sees the local interface addresses a node advertises.
- **A symmetric NAT connects to some peers and not others.** Facing a
  publicly-reachable peer or an address-restricted cone, it goes direct. Facing
  a *port-restricted* cone or another symmetric NAT, it stays relayed — unless
  one side's aven offers an explicit port mapping (PCP or NAT-PMP), which
  makes even symmetric-to-symmetric direct. Random port search was specified,
  built and measured for the first of those pairings and then **deliberately
  not adopted**: 64% after eight minutes, for a pair already connected over the
  estavelle, at the cost of a datapath change. `aven-v1.md` §7.7 records why.
- **One topology that should connect directly still does not.** A symmetric
  NAT facing a port-restricted cone — a CGNAT subscriber talking to somebody on
  a home router — is reachable in principle (`aven-v1.md` §7.7) and unbuilt in
  the daemon. Eight of the eleven pairings in the table above go direct; of the
  three that do not, two have no direct path to find at all.
- **Wire formats are not stable.** Adding the estavelle's reflector was a flag day
  (`ponor-v1.md` §13.10), and there will be others before 1.0.

Everything found by review and not yet fixed is in
[GitHub issues](https://github.com/karst-net/karst/issues?q=is%3Aissue) — open findings included, with severities.

## Design

The plan is decision-complete and every significant choice is recorded with its
rationale, its alternatives, and its costs.

- **[PLAN.md](PLAN.md)** — the implementation plan, phases 0–7, with what each
  phase actually produced rather than what it intended to
- **[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)** — assets, adversaries, trust
  boundaries, and a compromise-yield matrix. **§7 lists what Karst deliberately
  does not defend**, which is the section worth reading first
- **[docs/adr/](docs/adr/)** — architecture decision records
- **[docs/USE-CASE-ANALYSIS.md](docs/USE-CASE-ANALYSIS.md)** — actors,
  components, and the formal use cases (UC-01–UC-10) they drive
- **[docs/CUSTOMER-SCENARIOS.md](docs/CUSTOMER-SCENARIOS.md)** — the same
  system from the requester's side: day-in-the-life scenarios (SC-01–SC-09),
  each traced to a use case and stating plainly where Karst doesn't (yet) do
  what's being asked

Notable decisions, each with an ADR:

| | |
|---|---|
| CNSA 2.0 only: ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384 | [0018](docs/adr/0018-cnsa-2-0-as-the-sole-suite.md) |
| Greenfield Rust datapath — a 3210-byte handshake breaks WireGuard's framing | [0003](docs/adr/0003-greenfield-rust-datapath.md) |
| Fragmentation with a stateless-under-load responder; per-pair PSK hedge | [0004](docs/adr/0004-handshake-mtu-and-kem-selection.md) |
| MIT/Apache clients, AGPL server, DCO not CLA, no commercial license | [0007](docs/adr/0007-licensing.md) |
| Estavelle co-located with control; standalone TURN support dropped (Estavelle-only), per ADR-0056's addendum | [0008](docs/adr/0008-estavelle-infrastructure-and-funding.md), [0056](docs/adr/0056-four-component-families.md) |
| Control plane forked from NetBird rather than greenfield | [0009](docs/adr/0009-control-plane-fork-vs-greenfield.md) |
| NAT64 synthesis at the socket boundary; RFC 7050 over RFC 8781 | [0013](docs/adr/0013-nat64-address-synthesis.md) |

## Components

[ADR-0056](docs/adr/0056-four-component-families.md) defines four conceptual
families. A family can span programs or hosts; protocols and node capabilities
are not additional families.

| Family | Programs and capabilities | Main responsibility |
|---|---|---|
| Node agent | `karstd`, `karst`, platform UI; optional **Aven** | Encrypted sessions, local policy, Resurgence path selection, KarstDNS and routing; Aven serves specific-prefix subnet access and default-route exit egress |
| Transport infrastructure | One **Estavelle** (Ponor) | Presence/bootstrap, discovery assistance and ciphertext forwarding; `karst-estavelle` only — standalone TURN support dropped |
| Control services | `karst-control`, console and portal | Enrollment, users/groups, policy, peer maps, routes/DNS, Estavelle registry/credentials, administration and audit |
| Trust tooling | `karst-bedrock`, Bedrock verifiers and scoped anchor signer | Independent membership approval, revocation, chain verification and audit anchoring |

The family model is accepted. Unified Aven and Estavelle configuration, APIs,
UI and lifecycle are pending [#404](https://github.com/karst-net/karst/issues/404).
Existing commands and the Ponor registry still apply.
See [component architecture](docs/COMPONENT-ARCHITECTURE.md) for ownership,
current interfaces, migration requirements and platform limits.

The handshake is **PHREATIC**; the estavelle protocol is **Ponor**; NAT traversal is
**Resurgence**; the network lock is **Bedrock**; the name service is **KarstDNS**. All
named for karst hydrology — see
[ADR-0010](docs/adr/0010-project-name-and-component-naming.md).

## What Karst does not claim

Stated here rather than buried, because a security product that only advertises
its strengths is not trustworthy:

- **Metadata is not protected.** Estavelles learn who talks to whom, when, and how
  much.
- **Endpoint compromise is total.** Root on a node yields that node's keys.
- **Coordination-server compromise plus a full lattice break is a total
  break**, because the server derives the per-pair PSKs. Server compromise
  alone is not — it cannot decrypt traffic.
- **No WireGuard interoperability.** A post-quantum handshake cannot talk to a
  WireGuard peer.

Full list: [THREAT-MODEL.md §7](docs/THREAT-MODEL.md).

## Building

```sh
just                   # list targets
just check             # the Rust gate: fmt, clippy, tests, cargo-deny, licenses
just go-test go-lint   # the coordination server
just test-privileged   # namespaces, TUN devices, the NAT matrix — needs sudo
just verify            # Verifpal ×3 + every ProVerif model, must-fail ones included
```

Requires Rust 1.100.1+, Go 1.27+, Node 26.13+ (26.x LTS) and `pnpm`.
Run `nvm install` and `nvm use` from the repository root to select the Node
version used by CI; `web/package.json` pins pnpm through Corepack.
The privileged tests need Linux, `nft` and root. Go 1.27 is a hard floor: the control plane uses the
standard library's `crypto/mldsa`, which replaced a third-party shim in
[ADR-0011](docs/adr/0011-control-channel-authentication.md).

## Running it

[**docs/GETTING-STARTED.md**](docs/GETTING-STARTED.md) builds every component
from this tree and stands it up on Linux: two nodes with a static roster and no
server at all, the co-located estavelle and coordination server, the same three
services under systemd, the console and portal, and the offline Bedrock signer.
It also names the failure modes that do not announce themselves — the roster
lease, the estavelle registry, and default-deny — and says plainly where the
walk-through stops.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md). Sign off your commits (`git commit -s`) —
we use the DCO. **There is no CLA and no copyright assignment**, which is
deliberate and means the project cannot unilaterally relicense.

Security reports: [SECURITY.md](SECURITY.md), which includes an explicit safe
harbor for good-faith research. Review is actively wanted — the specifications
carry a royalty-free implementation grant precisely so that a second
implementation can exist to disagree with this one.

## License

| Path | License |
|---|---|
| `crates/`, `bins/` | `MIT OR Apache-2.0` |
| `server/`, `web/` | `AGPL-3.0-or-later` |
| `spec/`, `docs/` | `CC-BY-4.0` + royalty-free implementation grant |

The AGPL on the server does **not** affect your use of the client — they are
separate programs communicating over a network protocol. Full texts are in
[`LICENSES/`](LICENSES/), the authoritative summary is [LICENSE](LICENSE), and
the reasoning is in [LICENSING.md](LICENSING.md).

## Prior art

Karst borrows ideas from work we did not write. Tailscale's **DERP** shaped the
estavelle design (mesh presence, home-estavelle selection, estavelle-first-then-upgrade) and
its `disco` shaped Resurgence; we borrow the designs and deliberately not the
protocols or the fleet. The handshake builds on **PQNoise** and
**PQ-WireGuard**, and owes **Rosenpass** its approach to DoS resistance and
stateless responders. The coordination server is a fork of **NetBird** under
their BSD-3 license ([ADR-0009](docs/adr/0009-control-plane-fork-vs-greenfield.md)),
with generic improvements offered upstream.

*Karst* is a trademark of the project. Anyone may fork the code; nobody may
call their fork Karst.
