// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Validated subnet and exit-route offers from the authenticated netmap.

use std::net::IpAddr;

use karst_control_client::{netmap::RouteView, transport::pb};

use crate::routing::Prefix;

pub const MIN_METRIC: u32 = 1;
pub const MAX_METRIC: u32 = 9_999;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Subnet,
    Exit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Recipient,
    Aven,
}

/// Groups an offer with its HA candidates — see [`Offer::group_key`]. Owned
/// rather than borrowed: both call sites use it only as a map key built and
/// consumed within one function, so there is no lifetime worth threading
/// through for it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RouteKey {
    Prefix(String),
    Zone(String),
    /// A default-route (exit) offer, grouped by its route rather than its
    /// prefix (#591): two exit routes are two exits a client may choose
    /// between, not two HA candidates for one.
    Exit(String),
}

/// Canonicalize a `dns_zone`: ASCII lower-case, no trailing root dot, and
/// reject anything that is not a plausible DNS name. Deliberately a local,
/// minimal check rather than a dependency on `karst-dns`'s own
/// `canonical_name` (`pub(crate)` there, and route-offer validation has no
/// other reason to depend on that crate) — the zone's actual DNS semantics
/// are `zone_route`'s concern, not this wire-validation layer's.
fn canonical_zone(raw: &str) -> Option<String> {
    let name = raw.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return None;
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return None;
        }
    }
    Some(name.to_ascii_lowercase())
}

// The bools are the wire offer's own scalars, kept one to one with it.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub route_id: String,
    pub prefix: Prefix,
    prefix_text: String,
    pub aven_id: Vec<u8>,
    pub metric: u32,
    pub kind: Kind,
    pub masquerade: bool,
    pub keep_route: bool,
    pub role: Role,
    /// ADR-0068: binds this offer to a DNS zone rather than to `prefix` by
    /// longest-prefix match alone. `None` (the wire's empty string) is every
    /// offer as it worked before this field existed — ordinary, unambiguous
    /// prefix-based routing. `Some` means `prefix` is an authorized bound, not
    /// a claim inserted into `AllowedIps`: see `zone_route`'s module doc for
    /// why a zone-scoped offer's prefix must never reach `AllowedIps::build`.
    pub dns_zone: Option<String>,
    /// The exact wire text `dns_zone` was parsed from (empty when absent) —
    /// kept verbatim, unlike `dns_zone` itself, which is lower-cased and
    /// dot-trimmed by [`canonical_zone`]. The Go server hashes the raw
    /// string it stored (`route.DnsZone`, never canonicalized server-side)
    /// into the netmap version (`control/netmap.go`'s `NetmapVersion`), so
    /// [`Offer::view`] must push this text, not the canonicalized form, or
    /// the two implementations disagree the moment an operator's zone isn't
    /// already all-lowercase.
    dns_zone_text: String,
    /// ADR-0068: the stable address a legacy network's own firewall is
    /// expected to allowlist for this gateway candidate. `None` (the wire's
    /// empty string) is an ordinary, unpinned offer. This field is a
    /// consistency-checked declaration, not a verified fact — see this
    /// struct's `from_wire`/`parse_all` for the one thing it actually does:
    /// reject HA candidates for the same route that disagree about it.
    pub pinned_egress_ip: Option<IpAddr>,
    /// The exact wire text `pinned_egress_ip` was parsed from (empty when
    /// absent) — kept verbatim for [`Offer::view`], the same reason
    /// `dns_zone_text` exists: the Go server hashes the string it stored,
    /// not a round-tripped `IpAddr::to_string()`, which need not format
    /// identically (most visibly for IPv6).
    pinned_egress_ip_text: String,
    /// ADR-0074 (issue #629): true when every candidate aven behind this
    /// EXIT/RECIPIENT route currently holds no control session, and control
    /// kept offering it anyway rather than withdrawing it -- a selected
    /// offline exit must still keep failing closed, not go dormant.
    /// `false` for every other offer (a subnet route, an AVEN-role offer,
    /// or one from a server that has not shipped this field).
    pub aven_offline: bool,
    /// ADR-0080 (#682): this candidate still serves but is being replaced.
    /// Ranked below every candidate of its route that is not, in both
    /// [`select_effective`] and [`exit_owners`]; still used when it is the
    /// only one. `false` from a server that has not shipped the field.
    pub retiring: bool,
    /// The route's operator-facing name, for labelling the offer in a
    /// client (`KarstRouteOffer.name`): every exit shares `0.0.0.0/0`, so
    /// without it two exits cannot be told apart. A display label only:
    /// not validated and not compared between HA candidates, but part of
    /// [`Offer::view`] (hashed only when set), so a rename reaches the node.
    /// Empty from a server that has not shipped the field.
    pub name: String,
}

impl Offer {
    /// Validate one authenticated wire offer for this node.
    ///
    /// # Errors
    /// A description when any identity, prefix, metric, kind, or role is invalid.
    pub fn from_wire(wire: pb::KarstRouteOffer, self_id: &[u8]) -> Result<Self, String> {
        if wire.route_id.is_empty() {
            return Err("route_id is empty".to_owned());
        }
        if wire.aven_id.is_empty() {
            return Err(format!("route {:?} has no gateway", wire.route_id));
        }
        if !(MIN_METRIC..=MAX_METRIC).contains(&wire.metric) {
            return Err(format!(
                "route {:?} has invalid metric {}",
                wire.route_id, wire.metric
            ));
        }

        let prefix: Prefix = wire
            .prefix
            .parse()
            .map_err(|e| format!("route {:?}: {e}", wire.route_id))?;
        if prefix.to_string() != wire.prefix {
            return Err(format!("route {:?} prefix is not canonical", wire.route_id));
        }

        let kind = match pb::KarstRouteKind::try_from(wire.kind) {
            Ok(pb::KarstRouteKind::Subnet) if prefix.len() != 0 => Kind::Subnet,
            Ok(pb::KarstRouteKind::Exit) if prefix.len() == 0 => Kind::Exit,
            Ok(pb::KarstRouteKind::Subnet | pb::KarstRouteKind::Exit) => {
                return Err(format!(
                    "route {:?} kind contradicts its prefix",
                    wire.route_id
                ));
            }
            _ => return Err(format!("route {:?} has an unknown kind", wire.route_id)),
        };
        let role = match pb::KarstRouteRole::try_from(wire.role) {
            Ok(pb::KarstRouteRole::Recipient) if wire.aven_id != self_id => Role::Recipient,
            Ok(pb::KarstRouteRole::Aven) if wire.aven_id == self_id => Role::Aven,
            Ok(pb::KarstRouteRole::Recipient | pb::KarstRouteRole::Aven) => {
                return Err(format!(
                    "route {:?} role contradicts its gateway",
                    wire.route_id
                ));
            }
            _ => return Err(format!("route {:?} has an unknown role", wire.route_id)),
        };

        let dns_zone = if wire.dns_zone.is_empty() {
            None
        } else {
            let zone = canonical_zone(&wire.dns_zone)
                .ok_or_else(|| format!("route {:?} has an invalid dns_zone", wire.route_id))?;
            if kind != Kind::Subnet {
                return Err(format!(
                    "route {:?} is dns_zone-scoped but not a subnet offer",
                    wire.route_id
                ));
            }
            Some(zone)
        };
        let pinned_egress_ip = if wire.pinned_egress_ip.is_empty() {
            None
        } else {
            Some(wire.pinned_egress_ip.parse::<IpAddr>().map_err(|_| {
                format!("route {:?} has an invalid pinned_egress_ip", wire.route_id)
            })?)
        };

        Ok(Self {
            route_id: wire.route_id,
            prefix,
            prefix_text: wire.prefix,
            dns_zone,
            dns_zone_text: wire.dns_zone,
            pinned_egress_ip,
            pinned_egress_ip_text: wire.pinned_egress_ip,
            aven_id: wire.aven_id,
            metric: wire.metric,
            kind,
            masquerade: wire.masquerade,
            keep_route: wire.keep_route,
            role,
            aven_offline: wire.aven_offline,
            retiring: wire.retiring,
            name: wire.name,
        })
    }

    #[must_use]
    pub fn to_wire(&self) -> pb::KarstRouteOffer {
        pb::KarstRouteOffer {
            route_id: self.route_id.clone(),
            prefix: self.prefix_text.clone(),
            aven_id: self.aven_id.clone(),
            metric: self.metric,
            kind: match self.kind {
                Kind::Subnet => pb::KarstRouteKind::Subnet as i32,
                Kind::Exit => pb::KarstRouteKind::Exit as i32,
            },
            masquerade: self.masquerade,
            keep_route: self.keep_route,
            role: match self.role {
                Role::Recipient => pb::KarstRouteRole::Recipient as i32,
                Role::Aven => pb::KarstRouteRole::Aven as i32,
            },
            dns_zone: self.dns_zone_text.clone(),
            pinned_egress_ip: self.pinned_egress_ip_text.clone(),
            aven_offline: self.aven_offline,
            retiring: self.retiring,
            name: self.name.clone(),
        }
    }

    /// The key that groups this offer with its HA candidates: by `dns_zone`
    /// when it is zone-scoped, by `prefix` otherwise. Two zone-scoped offers
    /// are allowed to declare the same (or an overlapping) `prefix`, so
    /// grouping a zone-scoped offer by `prefix` the way an ordinary offer is
    /// would wrongly fold two distinct zones' candidates into one HA family
    /// and silently discard one zone's gateway entirely.
    fn group_key(&self) -> (RouteKey, Role) {
        let key = match &self.dns_zone {
            Some(zone) => RouteKey::Zone(zone.clone()),
            None if self.kind == Kind::Exit => RouteKey::Exit(self.route_id.clone()),
            None => RouteKey::Prefix(self.prefix_text.clone()),
        };
        (key, self.role)
    }

    #[must_use]
    pub fn view(&self) -> RouteView<'_> {
        RouteView {
            route_id: &self.route_id,
            prefix: &self.prefix_text,
            aven_id: &self.aven_id,
            metric: self.metric,
            kind: match self.kind {
                Kind::Subnet => 1,
                Kind::Exit => 2,
            },
            masquerade: self.masquerade,
            keep_route: self.keep_route,
            role: match self.role {
                Role::Recipient => 1,
                Role::Aven => 2,
            },
            dns_zone: &self.dns_zone_text,
            pinned_egress_ip: &self.pinned_egress_ip_text,
            aven_offline: self.aven_offline,
            retiring: self.retiring,
            name: &self.name,
        }
    }

    /// The order HA candidates are preferred in, best first: one that is not
    /// retiring (ADR-0080) before one that is, then the lowest metric, then
    /// the smallest gateway id. A pure function of the offer, so every node
    /// given the same candidates picks the same winner.
    fn rank(&self) -> (bool, u32, &[u8]) {
        (self.retiring, self.metric, &self.aven_id)
    }
}

/// Validate a complete offer set from the wire.
///
/// The result is hashed byte-for-byte against the server's own
/// `content_version` (`netmap.rs`'s `Netmap::content_version`, pinned by
/// `spec/vectors/karst-control-v1.json`), so this **must** preserve every
/// offer the server sent, in wire order — it validates and rejects
/// genuinely conflicting definitions, but it does not drop or reorder
/// anything else. In particular, a route advertised through a gateway
/// *group* legitimately produces one offer per group member (confirmed
/// against `getRoutesToSync`/`routesByPeer` in
/// `server/shared/management/types/networkmap_components.go`: the inherited
/// netbird network-map builder does not select a single gateway
/// server-side, the same as any other netbird HA route), and all of them
/// belong in the result. Picking *one effective* candidate to actually route
/// through is a separate, later, unauthenticated step — see
/// [`select_effective`] — precisely so it can never affect this hash.
///
/// # Errors
/// A description of the first malformed offer, or of two offers sharing a
/// `(prefix, role)` — or, for a zone-scoped offer, a `(dns_zone, role)` — that
/// disagree on kind, masquerade, `keep_route`, or `pinned_egress_ip` —
/// genuinely conflicting route definitions, not one HA family (plan §3.4
/// still fails closed on that ambiguity). Two zone-scoped offers that share
/// an overlapping or identical `prefix` are never a conflict on that basis
/// alone — see [`Offer::group_key`].
pub fn parse_all(wire: Vec<pb::KarstRouteOffer>, self_id: &[u8]) -> Result<Vec<Offer>, String> {
    // The fields an HA family must agree on: kind, masquerade, keep_route,
    // and (ADR-0068) pinned_egress_ip.
    type AgreedFields = (Kind, bool, bool, Option<IpAddr>);
    let mut seen: std::collections::BTreeMap<(RouteKey, Role), AgreedFields> =
        std::collections::BTreeMap::new();
    let mut offers = Vec::with_capacity(wire.len());
    for route in wire {
        let offer = Offer::from_wire(route, self_id)?;
        let seen_key = offer.group_key();
        let fields = (
            offer.kind,
            offer.masquerade,
            offer.keep_route,
            offer.pinned_egress_ip,
        );
        if let Some(first) = seen.get(&seen_key) {
            if *first != fields {
                return Err(format!(
                    "duplicate effective route {} with conflicting definitions",
                    offer.prefix
                ));
            }
        } else {
            seen.insert(seen_key, fields);
        }
        offers.push(offer);
    }
    Ok(offers)
}

/// Reduce an authenticated offer set to one effective offer per
/// `(prefix, role)` — or, for a zone-scoped offer, per `(dns_zone, role)`,
/// see [`Offer::group_key`] — for actually building the local
/// routing/forwarding configuration from — never for hashing (see
/// [`parse_all`]'s doc comment).
///
/// This is load-bearing beyond tidiness: `routing.rs`'s `AllowedIps::build`
/// hard-rejects two peers claiming the same prefix, by design, so handing
/// `config.rs` more than one candidate for the same prefix would only move
/// the old whole-netmap rejection one layer deeper into a config-build
/// failure. Exit offers are the exception (#591): they are grouped by route,
/// not prefix, because distinct exit routes are distinct exits a client
/// chooses between; [`exit_owners`] then picks the one that owns the default
/// prefix. Candidates that agree on kind, masquerade, and `keep_route`
/// (already enforced by `parse_all`) are one HA family: a candidate that is
/// not retiring (ADR-0080) beats one that is, then the lowest metric wins,
/// tied by the lexicographically smallest gateway id — a pure
/// function of the candidate set, so every recipient presented with the
/// same candidates picks the same winner and no two of them can disagree
/// about who the effective gateway is.
///
/// This selection is a pure function of the current candidate set, not of
/// live reachability — it does not know whether the winning gateway's
/// session is actually established. A route stays assigned to it until the
/// server stops offering it (the route is disabled/deleted, or the gateway
/// leaves the group), not merely because that gateway's process died. There
/// is no automatic client-side failover for that case yet; see the
/// discussion on GitHub issue #109.
#[must_use]
pub fn select_effective(offers: &[Offer]) -> Vec<Offer> {
    select_effective_inner(offers)
}

/// The route IDs whose gateway owns each default prefix in cryptokey routing
/// (#591), given `effective` from [`select_effective`].
///
/// `select_effective` keeps every distinct exit route so a node can choose
/// between them, but `AllowedIps::build` allows one owner per prefix. Per
/// exit prefix, the owner is `selected` when it names one of the offered
/// recipient exits for that prefix, and otherwise the lowest metric, tied by
/// the smallest gateway id: exactly the winner a single HA family has always
/// had, so a node with one exit, or no selection, routes as before.
#[must_use]
pub fn exit_owners(
    effective: &[Offer],
    selected: Option<&str>,
) -> std::collections::BTreeSet<String> {
    let mut owners: std::collections::BTreeMap<&str, &Offer> = std::collections::BTreeMap::new();
    let exits = effective
        .iter()
        .filter(|o| o.kind == Kind::Exit && o.role == Role::Recipient && o.dns_zone.is_none());
    for offer in exits {
        let prefer = |candidate: &Offer, current: &Offer| {
            let chosen = |o: &Offer| Some(o.route_id.as_str()) == selected;
            match (chosen(candidate), chosen(current)) {
                (true, false) => true,
                (false, true) => false,
                _ => candidate.rank() < current.rank(),
            }
        };
        owners
            .entry(offer.prefix_text.as_str())
            .and_modify(|best| {
                if prefer(offer, best) {
                    *best = offer;
                }
            })
            .or_insert(offer);
    }
    owners.into_values().map(|o| o.route_id.clone()).collect()
}

fn select_effective_inner(offers: &[Offer]) -> Vec<Offer> {
    let mut winners: std::collections::BTreeMap<(RouteKey, Role), &Offer> =
        std::collections::BTreeMap::new();
    for offer in offers {
        winners
            .entry(offer.group_key())
            .and_modify(|best| {
                if offer.rank() < best.rank() {
                    *best = offer;
                }
            })
            .or_insert(offer);
    }
    let mut out: Vec<Offer> = winners.into_values().cloned().collect();
    out.sort_by(|a, b| {
        a.route_id
            .cmp(&b.route_id)
            .then_with(|| a.prefix_text.cmp(&b.prefix_text))
    });
    out
}
#[cfg(test)]
mod tests {
    #![allow(
        clippy::panic,
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::indexing_slicing
    )]

    use super::*;

    fn wire(
        prefix: &str,
        kind: pb::KarstRouteKind,
        role: pb::KarstRouteRole,
    ) -> pb::KarstRouteOffer {
        pb::KarstRouteOffer {
            route_id: "route-a".to_owned(),
            prefix: prefix.to_owned(),
            aven_id: b"gateway".to_vec(),
            metric: 100,
            kind: kind as i32,
            masquerade: true,
            keep_route: false,
            role: role as i32,
            dns_zone: String::new(),
            pinned_egress_ip: String::new(),
            aven_offline: false,
            retiring: false,
            name: String::new(),
        }
    }

    /// `KarstRouteOffer.name` is carried through for clients to label an
    /// offer with, survives the wire round trip, and reaches the hashed
    /// view, so a rename moves the netmap version.
    #[test]
    fn name_round_trips_and_reaches_the_hashed_view() {
        let mut named = wire(
            "0.0.0.0/0",
            pb::KarstRouteKind::Exit,
            pb::KarstRouteRole::Recipient,
        );
        named.name = "aven-demo-exit-or".to_owned();
        let unnamed = wire(
            "0.0.0.0/0",
            pb::KarstRouteKind::Exit,
            pb::KarstRouteRole::Recipient,
        );

        let offer = Offer::from_wire(named.clone(), b"self").expect("named offer");
        assert_eq!(offer.name, "aven-demo-exit-or");
        assert_eq!(offer.to_wire(), named);

        let plain = Offer::from_wire(unnamed, b"self").expect("unnamed offer");
        assert!(plain.name.is_empty());
        assert_eq!(offer.view().name, "aven-demo-exit-or");
        assert_eq!(plain.view().name, "");
    }

    #[test]
    fn accepts_canonical_subnet_and_exit_offers() {
        let subnet = Offer::from_wire(
            wire(
                "10.20.0.0/16",
                pb::KarstRouteKind::Subnet,
                pb::KarstRouteRole::Recipient,
            ),
            b"client",
        )
        .unwrap();
        assert_eq!(subnet.kind, Kind::Subnet);
        assert_eq!(subnet.role, Role::Recipient);

        let exit = Offer::from_wire(
            wire(
                "0.0.0.0/0",
                pb::KarstRouteKind::Exit,
                pb::KarstRouteRole::Recipient,
            ),
            b"client",
        )
        .unwrap();
        assert_eq!(exit.kind, Kind::Exit);
    }

    #[test]
    fn rejects_noncanonical_contradictory_and_unknown_offers() {
        for mut bad in [
            wire(
                "10.20.0.9/16",
                pb::KarstRouteKind::Subnet,
                pb::KarstRouteRole::Recipient,
            ),
            wire(
                "10.20.0.0/16",
                pb::KarstRouteKind::Exit,
                pb::KarstRouteRole::Recipient,
            ),
            wire(
                "10.20.0.0/16",
                pb::KarstRouteKind::Subnet,
                pb::KarstRouteRole::Aven,
            ),
        ] {
            assert!(Offer::from_wire(bad.clone(), b"client").is_err());
            bad.kind = 99;
            assert!(Offer::from_wire(bad, b"client").is_err());
        }
    }

    #[test]
    fn gateway_role_requires_this_nodes_handle() {
        let gateway = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Aven,
        );
        assert!(Offer::from_wire(gateway.clone(), b"client").is_err());
        assert_eq!(
            Offer::from_wire(gateway, b"gateway").unwrap().role,
            Role::Aven
        );
    }

    /// An exact repeated wire entry (same route, same gateway) is the
    /// degenerate case of one HA family with one member: it must dedupe to
    /// a single offer, not be treated as a conflict.
    /// `parse_all` must preserve every offer — including an exact repeat —
    /// in wire order: its output is hashed against the server's own
    /// `content_version`, so dropping or reordering anything here would
    /// desync that hash from a server that legitimately sent duplicates
    /// (a gateway *group* route sends one per member).
    #[test]
    fn parse_all_preserves_every_offer_for_hashing() {
        let route = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        let offers = parse_all(vec![route.clone(), route], b"client").unwrap();
        assert_eq!(offers.len(), 2, "the exact wire shape must survive parsing");
    }

    /// A route advertised through a gateway *group* arrives as one offer per
    /// member, all agreeing on `kind`/`masquerade`/`keep_route` — the netbird-
    /// inherited HA shape (see `select_effective`'s doc comment). The lowest
    /// metric must win, and the loser must not appear in `select_effective`'s
    /// result: passing both through to `config.rs` would hand
    /// `AllowedIps::build` two peers claiming the same prefix, which it
    /// hard-rejects by design.
    #[test]
    fn ha_candidates_resolve_to_the_lowest_metric() {
        let mut low = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        low.route_id = "route-a:gw-primary".to_owned();
        low.aven_id = b"gw-primary".to_vec();
        low.metric = 100;
        let mut high = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        high.route_id = "route-a:gw-standby".to_owned();
        high.aven_id = b"gw-standby".to_vec();
        high.metric = 200;

        let parsed = parse_all(vec![high, low], b"client").unwrap();
        assert_eq!(
            parsed.len(),
            2,
            "parse_all itself must keep both candidates"
        );
        let effective = select_effective(&parsed);
        assert_eq!(
            effective.len(),
            1,
            "only the effective candidate is used for routing"
        );
        assert_eq!(effective[0].aven_id, b"gw-primary");
    }

    /// Candidates tied on metric (the common case for a route created
    /// through one gateway *group*, where every member inherits the same
    /// route-level metric) must still resolve deterministically, and to the
    /// same winner regardless of wire order — every recipient that sees the
    /// same candidates must agree on who the effective gateway is.
    #[test]
    fn ha_candidates_tied_on_metric_resolve_by_gateway_id_and_order_independently() {
        let mut a = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        a.route_id = "route-a:gw-a".to_owned();
        a.aven_id = b"gw-a".to_vec();
        let mut z = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        z.route_id = "route-a:gw-z".to_owned();
        z.aven_id = b"gw-z".to_vec();

        for wire_order in [vec![a.clone(), z.clone()], vec![z, a]] {
            let effective = select_effective(&parse_all(wire_order, b"client").unwrap());
            assert_eq!(effective.len(), 1);
            assert_eq!(
                effective[0].aven_id, b"gw-a",
                "the lexicographically first id must win regardless of wire order"
            );
        }
    }

    /// Two different route definitions that happen to claim the same prefix
    /// but disagree on masquerade are a real conflict, not an HA family —
    /// this must still fail closed (plan §3.4), at `parse_all` itself so the
    /// whole netmap is distrusted rather than silently picking a winner.
    #[test]
    fn conflicting_definitions_for_the_same_prefix_are_rejected() {
        let mut masqueraded = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        masqueraded.aven_id = b"gw-a".to_vec();
        let mut not_masqueraded = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        not_masqueraded.aven_id = b"gw-b".to_vec();
        not_masqueraded.masquerade = false;

        assert!(parse_all(vec![masqueraded, not_masqueraded], b"client").is_err());
    }

    // ── ADR-0068: dns_zone / pinned_egress_ip ───────────────────────────────

    #[test]
    fn a_zone_scoped_offer_with_a_pinned_egress_ip_is_accepted() {
        let mut offer = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        offer.dns_zone = "legacy.example".to_owned();
        offer.pinned_egress_ip = "203.0.113.9".to_owned();
        let parsed = Offer::from_wire(offer, b"client").unwrap();
        assert_eq!(parsed.dns_zone.as_deref(), Some("legacy.example"));
        assert_eq!(
            parsed.pinned_egress_ip,
            Some("203.0.113.9".parse().unwrap())
        );
    }

    #[test]
    fn a_zone_scoped_exit_offer_is_rejected() {
        let mut offer = wire(
            "0.0.0.0/0",
            pb::KarstRouteKind::Exit,
            pb::KarstRouteRole::Recipient,
        );
        offer.dns_zone = "legacy.example".to_owned();
        assert!(
            Offer::from_wire(offer, b"client").is_err(),
            "a zone-scoped offer binds a destination to a Gateway; an exit \
             offer has no destination for it to bind"
        );
    }

    #[test]
    fn a_malformed_pinned_egress_ip_is_rejected() {
        let mut offer = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        offer.pinned_egress_ip = "not-an-address".to_owned();
        assert!(Offer::from_wire(offer, b"client").is_err());
    }

    /// Two HA candidates that genuinely share one externally-visible address
    /// (a floating IP over an active/standby pair, say) are still one HA
    /// family and still fail over between themselves by the existing
    /// metric/gateway-id tiebreak — `pinned_egress_ip` does not turn off HA,
    /// it only forbids *disagreeing* about the pinned address.
    #[test]
    fn ha_candidates_agreeing_on_pinned_egress_ip_still_resolve() {
        let mut low = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        low.aven_id = b"gw-primary".to_vec();
        low.metric = 100;
        low.pinned_egress_ip = "203.0.113.9".to_owned();
        let mut high = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        high.aven_id = b"gw-standby".to_vec();
        high.metric = 200;
        high.pinned_egress_ip = "203.0.113.9".to_owned();

        let parsed = parse_all(vec![high, low], b"client").unwrap();
        let effective = select_effective(&parsed);
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].aven_id, b"gw-primary");
    }

    // ── ADR-0074: aven_offline (issue #629) ─────────────────────────────────

    #[test]
    fn an_offline_exit_offer_is_accepted_and_round_trips() {
        let mut offer = wire(
            "0.0.0.0/0",
            pb::KarstRouteKind::Exit,
            pb::KarstRouteRole::Recipient,
        );
        offer.aven_offline = true;
        let parsed = Offer::from_wire(offer, b"client").unwrap();
        assert!(parsed.aven_offline);
        assert!(parsed.to_wire().aven_offline);
        assert!(parsed.view().aven_offline);
    }

    #[test]
    fn an_ordinary_offer_defaults_to_not_offline() {
        let offer = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        let parsed = Offer::from_wire(offer, b"client").unwrap();
        assert!(!parsed.aven_offline);
    }

    /// The failure mode ADR-0068 exists to close: two HA candidates for the
    /// same route that declare *different* pinned addresses must never be
    /// silently resolved by metric — a legacy firewall only allows one of
    /// them, and a silent winner means traffic sometimes goes somewhere that
    /// firewall was never told to trust.
    #[test]
    fn ha_candidates_disagreeing_on_pinned_egress_ip_are_rejected() {
        let mut a = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        a.aven_id = b"gw-a".to_vec();
        a.pinned_egress_ip = "203.0.113.9".to_owned();
        let mut b = wire(
            "10.20.0.0/16",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        b.aven_id = b"gw-b".to_vec();
        b.pinned_egress_ip = "203.0.113.10".to_owned();

        assert!(parse_all(vec![a, b], b"client").is_err());
    }

    /// The other failure mode ADR-0068 exists to close: two *different*
    /// zones that happen to declare the same (or an overlapping) `prefix`
    /// bound must never be folded into one HA family by `prefix` alone —
    /// that would silently discard one zone's Gateway entirely, which is
    /// exactly the ambiguity letting zones share a prefix is supposed to
    /// allow, not create.
    #[test]
    fn two_zones_sharing_a_prefix_both_survive_select_effective() {
        let mut site_a = wire(
            "10.0.0.0/8",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        site_a.route_id = "route:site-a".to_owned();
        site_a.aven_id = b"gw-a".to_vec();
        site_a.dns_zone = "site-a.legacy".to_owned();
        let mut site_b = wire(
            "10.0.0.0/8",
            pb::KarstRouteKind::Subnet,
            pb::KarstRouteRole::Recipient,
        );
        site_b.route_id = "route:site-b".to_owned();
        site_b.aven_id = b"gw-b".to_vec();
        site_b.dns_zone = "site-b.legacy".to_owned();

        let parsed = parse_all(vec![site_a, site_b], b"client").unwrap();
        let effective = select_effective(&parsed);
        assert_eq!(
            effective.len(),
            2,
            "two different zones sharing a prefix must both survive, not \
             collapse into one HA family"
        );
    }

    fn exit_offer(route_id: &str, gateway: &[u8], metric: u32) -> Offer {
        let mut w = wire(
            "0.0.0.0/0",
            pb::KarstRouteKind::Exit,
            pb::KarstRouteRole::Recipient,
        );
        w.route_id = route_id.to_owned();
        w.aven_id = gateway.to_vec();
        w.metric = metric;
        Offer::from_wire(w, b"self").expect("valid")
    }

    /// #591: distinct exit routes stay distinct; gateways of one route are
    /// still one HA family.
    #[test]
    fn exit_routes_are_grouped_by_route_not_prefix() {
        let effective = select_effective(&[
            exit_offer("denver", b"gw-d2", 100),
            exit_offer("denver", b"gw-d1", 100),
            exit_offer("oregon", b"gw-o", 50),
        ]);
        let picked: Vec<(&str, &[u8])> = effective
            .iter()
            .map(|o| (o.route_id.as_str(), o.aven_id.as_slice()))
            .collect();
        assert_eq!(
            picked,
            [("denver", &b"gw-d1"[..]), ("oregon", &b"gw-o"[..])]
        );
    }

    #[test]
    fn the_default_prefix_owner_follows_the_selection_then_the_old_rule() {
        let effective = select_effective(&[
            exit_offer("denver", b"gw-d", 100),
            exit_offer("oregon", b"gw-o", 50),
        ]);
        let owners = |selected| {
            exit_owners(&effective, selected)
                .into_iter()
                .collect::<Vec<_>>()
        };
        assert_eq!(owners(None), ["oregon"], "lowest metric, as before");
        assert_eq!(owners(Some("denver")), ["denver"]);
        assert_eq!(owners(Some("unknown")), ["oregon"]);
    }

    // ── ADR-0080: retiring candidates (issue #682) ──────────────────────────

    fn exit_candidate(aven: &[u8], metric: u32, retiring: bool) -> pb::KarstRouteOffer {
        let mut offer = wire(
            "0.0.0.0/0",
            pb::KarstRouteKind::Exit,
            pb::KarstRouteRole::Recipient,
        );
        offer.route_id = "exit-one".to_owned();
        offer.aven_id = aven.to_vec();
        offer.metric = metric;
        offer.retiring = retiring;
        offer
    }

    #[test]
    fn retiring_survives_parsing_the_round_trip_and_the_view() {
        let parsed = Offer::from_wire(exit_candidate(b"old", 100, true), b"client").unwrap();
        assert!(parsed.retiring);
        assert!(parsed.to_wire().retiring);
        assert!(parsed.view().retiring);
    }

    /// The acceptance case: a route whose candidate is retiring switches to
    /// its other candidate, and the route (so the exit the user selected) is
    /// the same one. The retiring candidate loses even with the better metric.
    #[test]
    fn a_retiring_candidate_gives_way_and_the_selected_exit_stays_the_same_route() {
        let offers = parse_all(
            vec![
                exit_candidate(b"old", 10, true),
                exit_candidate(b"new", 100, false),
            ],
            b"client",
        )
        .unwrap();
        let effective = select_effective(&offers);
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].aven_id, b"new");
        assert_eq!(effective[0].route_id, "exit-one");
        let owners: Vec<String> = exit_owners(&effective, Some("exit-one"))
            .into_iter()
            .collect();
        assert_eq!(owners, ["exit-one"]);
    }

    /// With no alternative, a retiring candidate is still used.
    #[test]
    fn a_retiring_candidate_with_no_alternative_is_still_used() {
        let offers = parse_all(vec![exit_candidate(b"old", 10, true)], b"client").unwrap();
        let effective = select_effective(&offers);
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].aven_id, b"old");
    }

    /// Between exits, with no selection, one whose winner is retiring gives
    /// way to one that is not; a selected exit still wins regardless.
    #[test]
    fn an_unselected_default_exit_avoids_a_retiring_one() {
        let mut a = exit_candidate(b"aven-a", 10, true);
        a.route_id = "exit-a".to_owned();
        let mut b = exit_candidate(b"aven-b", 100, false);
        b.route_id = "exit-b".to_owned();
        let effective = select_effective(&parse_all(vec![a, b], b"client").unwrap());
        let owners =
            |selected| -> Vec<String> { exit_owners(&effective, selected).into_iter().collect() };
        assert_eq!(owners(None), ["exit-b"]);
        assert_eq!(owners(Some("exit-a")), ["exit-a"]);
    }
}
