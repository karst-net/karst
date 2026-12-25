// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.
//
// A copy of packaging/macos/KarstStatus/Sources/KarstStatus/StatusParser.swift
// — including `exitOffers`/`selectedExit`/`controlSynchronized` and their
// parsing (#499) — since the underlying status-json shape this reads is
// unchanged by which NetworkExtension packaging produced it.

import Foundation

/// One peer entry from `status_json`'s `peers` array.
struct PeerStatus {
    var name = ""
    var hint = ""
    var endpoint = "-"
    var state = "connecting"
    var pskFallback = false
    var transport = "none"
    var txBytes: UInt64 = 0
    var rxBytes: UInt64 = 0
}

/// Everything from one `status_json`-shaped reply that this app reads.
struct DaemonStatus {
    // These identify the responding agent, independently of the app bundle.
    // Older agents omit these fields; never substitute the app's version.
    var version = "Unknown"
    var revision = "Unknown"
    var interface = ""
    var mtu = 0
    var peers: [PeerStatus] = []
    var refusal: String?
    /// Exit routes offered to this device as a recipient, from
    /// `control.routing.routes` (ADR-0036's Exit node menu).
    var exitOffers: [ExitOffer] = []
    /// The route ID the local user has consented to, if any
    /// (`control.routing.selected_exit`) — kept even while that offer is
    /// withdrawn, which is how consent stays dormant.
    var selectedExit: String?
    /// Whether the control-plane sync that actually populates `exitOffers`
    /// has completed at least once since start — `control.control_synchronized`.
    /// `true` when the field is absent, so neither reads as "stale" on a guess.
    var controlSynchronized = true
    /// When control sync last succeeded — `control.last_synchronized_unix`
    /// (#657); `nil` if never, or from an agent too old to report it.
    var lastSynchronized: Date?
    /// Networks where an Aven may record which destinations this device
    /// reaches (ADR-0082, #813) — top-level `destinations_may_be_recorded_in`.
    /// Empty when the field is absent: the agent leaves it out when there
    /// are none, and an agent that predates it cannot say. "May": the device
    /// knows that recording was asked for, not whether an Aven there reports.
    var destinationsMayBeRecordedIn: [String] = []
}

/// One exit route offered to this device.
struct ExitOffer: Equatable {
    var routeID = ""
    var prefix = ""
    /// Whether this device currently routes through it (consented and
    /// installed).
    var active = false
    /// Every candidate aven behind this route currently holds no control
    /// session, and control kept the offer instead of withdrawing it —
    /// ADR-0074 (issue #629), `control.routing.routes[].offline`.
    var offline = false
    /// The route's operator-facing name (`control.routing.routes[].name`,
    /// `KarstRouteOffer.name`), for example `aven-demo-exit-or`; nil from an
    /// agent or control that predates it. Every exit shares `0.0.0.0/0`, so
    /// this is what tells one apart from another.
    var name: String?
    /// The gateway peer's name, when it can be told for certain: a peer
    /// carries the offer's prefix in its allowed IPs, and either no other
    /// exit shares that prefix or this offer is the active one. Several
    /// exits all share `0.0.0.0/0`, and only the selected one's gateway
    /// carries it, so the bare prefix lookup would name that one gateway for
    /// every exit offered.
    var gatewayName: String?
    /// An Aven may record which destinations this device reaches through
    /// this exit (ADR-0082, #813) —
    /// `control.routing.routes[].destinations_may_be_recorded`. Shown
    /// before consent.
    var destinationsMayBeRecorded = false
}

/// Parses `status_json`'s body — the same JSON
/// `PacketTunnelProvider.handleAppMessage`'s `"status"` verb answers with.
enum StatusParser {
    static func parseJSON(_ text: String) -> DaemonStatus {
        var status = DaemonStatus()
        guard
            let data = text.data(using: .utf8),
            let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            status.refusal = "malformed status-json reply: not a JSON object"
            return status
        }

        if let error = object["error"] as? String {
            status.refusal = error
            return status
        }

        if let version = object["version"] as? String, !version.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            status.version = version
        }
        if let revision = object["revision"] as? String, !revision.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            status.revision = revision
        }
        status.interface = object["interface"] as? String ?? ""
        status.mtu = object["mtu"] as? Int ?? 0
        status.destinationsMayBeRecordedIn = (object["destinations_may_be_recorded_in"] as? [Any] ?? [])
            .compactMap { $0 as? String }
            .filter { !$0.isEmpty }

        // An exit offer's gateway is the peer whose allowed IPs carry the
        // offer's prefix (karstd routes it there before any consent).
        var gatewayByPrefix: [String: String] = [:]
        for case let peerObject as [String: Any] in object["peers"] as? [Any] ?? [] {
            var peer = PeerStatus()
            peer.name = peerObject["name"] as? String ?? ""
            peer.hint = peerObject["hint"] as? String ?? ""
            peer.endpoint = peerObject["endpoint"] as? String ?? "-"
            peer.pskFallback = peerObject["psk_fallback"] as? Bool ?? false
            peer.transport = peerObject["transport"] as? String ?? "none"
            peer.txBytes = (peerObject["tx_bytes"] as? NSNumber)?.uint64Value ?? 0
            peer.rxBytes = (peerObject["rx_bytes"] as? NSNumber)?.uint64Value ?? 0

            let established = peerObject["established"] as? Bool ?? false
            let rekeying = peerObject["rekeying"] as? Bool ?? false
            peer.state = !established ? "connecting" : (rekeying ? "established (rekeying)" : "established")

            status.peers.append(peer)
            let allowed = peerObject["allowed_ips"] as? [String] ?? []
            for prefix in allowed where gatewayByPrefix[prefix] == nil {
                gatewayByPrefix[prefix] = peer.name
            }
        }

        let control = object["control"] as? [String: Any]
        status.controlSynchronized = control?["control_synchronized"] as? Bool ?? true
        if let secs = control?["last_synchronized_unix"] as? NSNumber {
            status.lastSynchronized = Date(timeIntervalSince1970: secs.doubleValue)
        }
        let routing = control?["routing"] as? [String: Any]
        status.selectedExit = routing?["selected_exit"] as? String
        for case let route as [String: Any] in routing?["routes"] as? [Any] ?? [] {
            guard route["kind"] as? String == "exit", route["role"] as? String == "recipient" else { continue }
            var offer = ExitOffer()
            offer.routeID = route["route_id"] as? String ?? ""
            offer.prefix = route["prefix"] as? String ?? ""
            offer.active = route["active"] as? Bool ?? false
            offer.offline = route["offline"] as? Bool ?? false
            offer.destinationsMayBeRecorded = route["destinations_may_be_recorded"] as? Bool ?? false
            if let name = route["name"] as? String, !name.isEmpty {
                offer.name = name
            }
            if !offer.routeID.isEmpty {
                status.exitOffers.append(offer)
            }
        }
        let sharedPrefixes = Dictionary(grouping: status.exitOffers, by: \.prefix).filter { $0.value.count > 1 }.keys
        for index in status.exitOffers.indices {
            let offer = status.exitOffers[index]
            if offer.active || !sharedPrefixes.contains(offer.prefix) {
                status.exitOffers[index].gatewayName = gatewayByPrefix[offer.prefix]
            }
        }
        return status
    }
}
