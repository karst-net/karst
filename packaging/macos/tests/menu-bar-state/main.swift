// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

// Compile against KarstStatus's production StatusParser.swift and
// MenuBarState.swift — GitHub issue #657: not running, no peers configured,
// none reachable, connected, and lost control sync must each look different,
// and lost sync must show even while peers still work.
import Foundation

func status(peers: [String], synced: Bool = true, lastSynced: Int? = nil) -> DaemonStatus {
    let peerJSON = peers.enumerated().map { index, state in
        #"{"name":"p\#(index)","hint":"h\#(index)","established":\#(state != "connecting"),"rekeying":\#(state == "rekeying")}"#
    }.joined(separator: ",")
    let last = lastSynced.map(String.init) ?? "null"
    return StatusParser.parseJSON(
        #"{"interface":"karst0","peers":[\#(peerJSON)],"control":{"control_synchronized":\#(synced),"last_synchronized_unix":\#(last)}}"#
    )
}

let utc = TimeZone(identifier: "UTC")!
// 2026-12-11 15:00:00 UTC
let now = Date(timeIntervalSince1970: 1_797_001_200)
func summary(_ s: DaemonStatus?) -> MenuBarSummary { MenuBarSummary.make(s, now: now, timeZone: utc) }

// Not running.
precondition(summary(nil).mark == .notRunning)
precondition(summary(StatusParser.parseJSON(#"{"error":"tunnel is not running"}"#)).mark == .notRunning)

// Running, no peers configured: its own mark, not "connected".
let alone = summary(status(peers: []))
precondition(alone.mark == .noPeers, "\(alone)")
precondition(alone.label == "no peers configured")
precondition(alone.syncLines == nil)

// Peers configured, none reachable: its own mark, not "not running".
let unreachable = summary(status(peers: ["connecting", "connecting"]))
precondition(unreachable.mark == .unreachable, "\(unreachable)")
precondition(unreachable.label == "not connected")
precondition(unreachable.peerLine == "2 peers configured, none connected")
precondition(!unreachable.connected)

// Connected and in sync.
let connected = summary(status(peers: ["established", "rekeying", "connecting"]))
precondition(connected.mark == .direct)
precondition(connected.label == "2 connected")
precondition(connected.peerLine == "2 of 3 peers connected")
precondition(connected.connected)
precondition(summary(status(peers: ["established"])).peerLine == "1 peer connected")

// Lost sync wins over "connected" — the early warning — and over "no peers".
let stale = summary(status(peers: ["established"], synced: false, lastSynced: 1_796_940_900))
precondition(stale.mark == .outOfSync, "\(stale)")
precondition(stale.label == "1 connected, not synced")
precondition(stale.syncLines?.first == "Not synced with the control server since yesterday 22:15", "\(String(describing: stale.syncLines))")
precondition(summary(status(peers: [], synced: false)).mark == .outOfSync)

// ...and combines with "none reachable".
let both = summary(status(peers: ["connecting"], synced: false))
precondition(both.mark == .outOfSyncUnreachable)
precondition(both.syncLines?.first == "Not synced with the control server since the tunnel started")

// An older agent reports no sync state at all: never shown as out of sync.
let legacy = summary(StatusParser.parseJSON(#"{"interface":"karst0","peers":[{"established":true}]}"#))
precondition(legacy.mark == .direct)

// Times: today, yesterday, earlier.
precondition(MenuBarSummary.describe(Date(timeIntervalSince1970: 1_796_993_700), now: now, timeZone: utc) == "12:55")
precondition(MenuBarSummary.describe(Date(timeIntervalSince1970: 1_796_789_700), now: now, timeZone: utc) == "9 Dec 04:15")

// Every state has its own asset name, so no two can render alike.
precondition(Set(MarkState.all.map(\.rawValue)).count == MarkState.all.count)

print("Menu bar state checks passed")
