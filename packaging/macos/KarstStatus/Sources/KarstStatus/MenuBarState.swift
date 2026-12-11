// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

import Foundation

/// The menu-bar states. Each names a bundled
/// `Contents/Resources/menu-<state>.png` (`scripts/build-macos-pkg.sh`
/// stages them — not a SwiftPM `resources:` entry, since `Bundle.module`'s
/// lookup differs depending on whether this is running from inside an .app
/// bundle or a bare `swift build` binary, and this way sidesteps that
/// entirely). A code-drawn version of the mark (composited SF Symbols, then
/// hand-built vector shapes) was tried and rejected on real hardware — neither
/// read cleanly at menu bar size — so these are flat image files. The first
/// three are hand-drawn; the rest are derived from them by
/// `scripts/macos-menu-marks.swift` (#657).
///
/// **Every state is its own shape, never only a colour** (`render`'s rule).
/// `.notRunning` used to double as "running, but no peer established", and
/// `.direct` as "running, no peers configured" and "connected, but control
/// sync lost" — #657 found a device out of sync for 44 hours behind a solid
/// mark, so each of those now has a mark of its own.
enum MarkState: String {
    case loading = "menu-loading"
    case notRunning = "menu-not-running"
    /// Up, with no peers configured: a lone device. Normal, not an error,
    /// but not "connected" either.
    case noPeers = "menu-no-peers"
    /// Peers configured, none established.
    case unreachable = "menu-unreachable"
    /// At least one peer established, control in sync.
    case direct = "menu-direct"
    /// Control sync lost while peers still work — the early warning, which is
    /// why it wins over `.noPeers` and `.direct`.
    case outOfSync = "menu-out-of-sync"
    /// Control sync lost, and no peer established either.
    case outOfSyncUnreachable = "menu-out-of-sync-unreachable"

    /// Every mark `build-macos-pkg.sh` must stage.
    static let all: [MarkState] = [
        .loading, .notRunning, .noPeers, .unreachable, .direct, .outOfSync, .outOfSyncUnreachable,
    ]
}

/// What the menu bar and the menu's summary lines say about one status —
/// computed once, so the mark, the title and the menu cannot disagree.
struct MenuBarSummary: Equatable {
    var mark: MarkState
    /// The words after "karst: " in the menu-bar title, which is also the
    /// mark's accessibility description.
    var label: String
    /// The menu's peer line — one aggregate line, never one item per peer
    /// (#207).
    var peerLine: String
    /// Whether `peerLine` gets the filled circle (something connected).
    var connected: Bool
    /// The menu's control-sync warning, when sync is lost (#657); `nil` while
    /// in sync.
    var syncLines: [String]?

    /// `status` is nil, or has no interface, when the tunnel is not running;
    /// `render` handles that case's text itself. `now` and `timeZone` are
    /// parameters only so tests can pin them.
    static func make(_ status: DaemonStatus?, now: Date = Date(), timeZone: TimeZone = .current) -> MenuBarSummary {
        guard let status, !status.interface.isEmpty else {
            return MenuBarSummary(
                mark: .notRunning, label: "not running", peerLine: "", connected: false, syncLines: nil
            )
        }
        let peers = status.peers
        let established = peers.filter { $0.state.hasPrefix("established") }.count
        let synced = status.controlSynchronized

        let mark: MarkState
        var label: String
        let peerLine: String
        if peers.isEmpty {
            mark = synced ? .noPeers : .outOfSync
            label = "no peers configured"
            peerLine = "No peers configured"
        } else if established == 0 {
            mark = synced ? .unreachable : .outOfSyncUnreachable
            label = "not connected"
            peerLine = peers.count == 1
                ? "1 peer configured, not connected"
                : "\(peers.count) peers configured, none connected"
        } else {
            mark = synced ? .direct : .outOfSync
            label = "\(established) connected"
            peerLine = established == peers.count
                ? "\(established) \(established == 1 ? "peer" : "peers") connected"
                : "\(established) of \(peers.count) peers connected"
        }
        if !synced {
            label += ", not synced"
        }
        return MenuBarSummary(
            mark: mark,
            label: label,
            peerLine: peerLine,
            connected: established > 0,
            syncLines: synced ? nil : syncWarning(since: status.lastSynchronized, now: now, timeZone: timeZone)
        )
    }

    /// What lost sync means and what to do about it. Deliberately no
    /// deadline: when the next PSK rotation falls is the control server's
    /// schedule, not something this app can derive from `psk_epoch` (#657),
    /// so it says what happens, not when.
    private static func syncWarning(since: Date?, now: Date, timeZone: TimeZone) -> [String] {
        let first: String
        if let since {
            first = "Not synced with the control server since \(describe(since, now: now, timeZone: timeZone))"
        } else {
            first = "Not synced with the control server since the tunnel started"
        }
        return [
            first,
            "Connections keep working until the next key rotation, then stop.",
            "Reconnect to resync.",
        ]
    }

    /// "21:15" today, "yesterday 21:15", else "9 Dec 21:15" — short enough
    /// for a menu line, and never ambiguous about the day.
    static func describe(_ date: Date, now: Date, timeZone: TimeZone) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = timeZone
        let time = DateFormatter()
        time.locale = Locale(identifier: "en_GB_POSIX")
        time.timeZone = timeZone
        time.dateFormat = "HH:mm"
        if calendar.isDate(date, inSameDayAs: now) {
            return time.string(from: date)
        }
        if let yesterday = calendar.date(byAdding: .day, value: -1, to: now),
           calendar.isDate(date, inSameDayAs: yesterday) {
            return "yesterday \(time.string(from: date))"
        }
        time.dateFormat = "d MMM HH:mm"
        return time.string(from: date)
    }
}
