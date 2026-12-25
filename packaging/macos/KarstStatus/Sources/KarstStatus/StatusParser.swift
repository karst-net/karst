// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

import Foundation

/// One peer entry from `status_json`'s `peers` array.
///
/// Field names and shapes mirror `PeerStatus`
/// (`bins/karstd/src/engine.rs`) and its JSON form in `run.rs`'s
/// `PeerJson` deliberately, not coincidentally — this struct exists to stay
/// a mechanical translation of that output, not to reinterpret it.
struct PeerStatus {
    var name = ""
    var hint = ""
    var endpoint = "-"
    /// One of `"connecting"`, `"established"`, `"established (rekeying)"` —
    /// `run.rs`'s `state` line, not re-derived from `established`/`rekeying`
    /// separately.
    var state = "connecting"
    var pskFallback = false
    /// `"direct"`, `"relay"`, `"turn"`, or `"none"` — `Transport`'s
    /// `Display` impl (`engine.rs`), verbatim.
    var transport = "none"
    /// Cumulative, not a rate — `PeerStatus::tx_bytes`'s own doc comment.
    /// `AppDelegate` differences successive polls.
    var txBytes: UInt64 = 0
    var rxBytes: UInt64 = 0
}

/// Everything from one `status_json`-shaped reply that this app reads.
///
/// Deliberately not a full model of the format: `portmap`, `stats` and
/// `policy` all appear in the real JSON and are ignored, not parsed into
/// anything, because nothing here shows them yet. Add fields as the UI grows
/// rather than up front.
struct DaemonStatus {
    // These identify the responding agent, independently of the app bundle.
    // Older agents omit these fields; never substitute the app's version.
    var version = "Unknown"
    var revision = "Unknown"
    var interface = ""
    var mtu = 0
    var peers: [PeerStatus] = []
    /// Set when the extension answered but refused the request — the
    /// `{"error": "..."}` shape `status_json`'s own `Serialize`-failure
    /// fallback uses, and the same shape `PacketTunnelProvider.handleAppMessage`
    /// falls back to when the tunnel is not running at all (`engine == nil`)
    /// — the far more common way this actually gets set in practice, since
    /// enrollment alone does not start the tunnel.
    var refusal: String?
    /// Exit routes offered to this device as a recipient, from
    /// `control.routing.routes` (ADR-0036's Exit node menu).
    var exitOffers: [ExitOffer] = []
    /// The route ID the local administrator has consented to, if any
    /// (`control.routing.selected_exit`) — kept even while that offer is
    /// withdrawn, which is how consent stays dormant.
    var selectedExit: String?
    /// Whether the control-plane sync that actually populates `exitOffers`
    /// has completed at least once since start — `control.control_synchronized`
    /// (`bins/karstd/src/run.rs`'s `ControlJson`). `true` when the field is
    /// absent (an older agent, or the unprivileged status socket, which has
    /// no `control` section at all) so neither is shown as "stale" on a
    /// guess — see #481: a confirmed-empty exit-offer list must read
    /// differently from one this app cannot yet vouch for.
    var controlSynchronized = true
    /// When control sync last succeeded — `control.last_synchronized_unix`
    /// (#657). `nil` when the agent has not synced since it started, and
    /// when it is too old to report the field at all. Kept at the last
    /// success while `controlSynchronized` is false: that is how long the
    /// device has been out of sync.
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
    /// ADR-0074 (issue #629), `control.routing.routes[].offline`. A
    /// selected offline exit still keeps failing closed (`active` stays
    /// false, the default route stays in the tunnel); this is only why.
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

/// Parses `karst status --json`'s body (`ipc::Command::StatusJson`,
/// `bins/karstd/src/run.rs`'s `status_json`) — the same JSON
/// `PacketTunnelProvider.handleAppMessage`'s `"status"` verb answers with
/// on the NetworkExtension build, which is what `NetworkExtensionStatusClient`
/// actually calls this on. Verified end to end on real hardware (#159), not
/// just reviewed against the Rust `Serialize` impl — a text/TOML-ish parser
/// for the LaunchDaemon build's now-removed status socket protocol used to
/// live here too; dropped once NetworkExtension became the sole macOS
/// backend and nothing called it anymore.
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

        // `status_json`'s own fallback path emits `{"error": "..."}` on a
        // `Serialize` failure; the unprivileged status socket's refusal for
        // any command but `status`/`status-json` is the same shape in
        // spirit as the text form's `error = "..."` line — one field to
        // check either way.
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
            // JSON numbers decode as `NSNumber` through `Any`; `uint64Value`
            // rather than `as? UInt64`, which fails on every plain JSON
            // integer literal because `JSONSerialization` never hands back
            // that exact Swift type.
            peer.txBytes = (peerObject["tx_bytes"] as? NSNumber)?.uint64Value ?? 0
            peer.rxBytes = (peerObject["rx_bytes"] as? NSNumber)?.uint64Value ?? 0

            // `status_json`'s `PeerJson` carries `established`/`rekeying`
            // booleans rather than the text form's pre-rendered `state`
            // string — rebuilt here to the identical three values `run.rs`'s
            // `report` writes, so `AppDelegate`'s `stateSymbolName(for:)`
            // (which matches on `state.hasPrefix("established")`) needs no
            // changes to read either transport's result.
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
