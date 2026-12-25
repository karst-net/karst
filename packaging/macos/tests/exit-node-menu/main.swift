// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

import AppKit
import Foundation

// Compile against KarstStatus's production `StatusParser`/`ExitNodeMenu` —
// #481's third and fourth requirements: a confirmed-empty exit-offer list
// must read differently from one the control-plane has not yet
// synchronized, and the section must render even when there is nothing to
// offer (the "shannon-exit absence" bug this issue names).

final class DummyMenuTarget: NSObject {
    @objc func doNothing() {}
}

try MainActor.assumeIsolated {
    func titles(_ status: DaemonStatus, exitManaged: Bool = false) -> [String] {
        let menu = NSMenu()
        ExitNodeMenu.addItems(
            to: menu,
            status: status,
            exitManaged: exitManaged,
            target: nil,
            useAction: #selector(DummyMenuTarget.doNothing),
            disableAction: #selector(DummyMenuTarget.doNothing)
        )
        return menu.items.flatMap { item -> [String] in
            var all = [item.title]
            if let submenu = item.submenu { all += submenu.items.map(\.title) }
            return all
        }
    }

    // Parsing: `control_synchronized` defaults `true` for an older agent
    // or the unprivileged status socket, neither of which should read as
    // "stale" on a guess.
    let legacy = StatusParser.parseJSON(#"{"interface":"karst0","peers":[]}"#)
    precondition(legacy.controlSynchronized, "a reply with no control section must not be treated as unsynchronized")

    let synced = StatusParser.parseJSON(#"""
    {"interface":"karst0","peers":[],"control":{"control_synchronized":true,"control_peers":0,
     "routing":{"offers":0,"selected_exit":null,"exit_route_active":false,"gateway_active":false,
     "gateway_forwarding":false,"gateway_error":null,"routes":[]}}}
    """#)
    precondition(synced.controlSynchronized)
    precondition(synced.exitOffers.isEmpty)

    let unsynced = StatusParser.parseJSON(#"""
    {"interface":"karst0","peers":[],"control":{"control_synchronized":false,"control_peers":0,
     "routing":{"offers":0,"selected_exit":null,"exit_route_active":false,"gateway_active":false,
     "gateway_forwarding":false,"gateway_error":null,"routes":[]}}}
    """#)
    precondition(!unsynced.controlSynchronized, "a real control_synchronized=false must parse through, not default away")

    // Menu rendering: the four states this issue distinguishes.
    let noOffersTitles = titles(synced)
    precondition(noOffersTitles.contains(ExitNodeMenu.emptyMessage(controlSynchronized: true)))
    precondition(noOffersTitles.contains("Exit node: Off"), "the section still renders with nothing offered (#481)")

    let staleTitles = titles(unsynced)
    precondition(staleTitles.contains(ExitNodeMenu.emptyMessage(controlSynchronized: false)))
    precondition(
        !staleTitles.contains(ExitNodeMenu.emptyMessage(controlSynchronized: true)),
        "a confirmed-empty list and an unsynchronized one must not share their text"
    )

    var offered = DaemonStatus()
    offered.interface = "karst0"
    offered.exitOffers = [ExitOffer(routeID: "internet", prefix: "0.0.0.0/0", active: true, gatewayName: "gatewayA")]
    offered.selectedExit = "internet"
    let offeredTitles = titles(offered)
    precondition(offeredTitles.contains("Via gatewayA (0.0.0.0/0)"))
    precondition(offeredTitles.contains("Exit node: gatewayA"))
    precondition(!offeredTitles.contains(ExitNodeMenu.emptyMessage(controlSynchronized: true)))

    var managedNoOffers = DaemonStatus()
    managedNoOffers.interface = "karst0"
    let managedTitles = titles(managedNoOffers, exitManaged: true)
    precondition(managedTitles.contains("Managed by your organization"))
    precondition(
        managedTitles.contains(ExitNodeMenu.emptyMessage(controlSynchronized: true)),
        "a managed device with nothing offered still gets the explanatory line, not silence"
    )

    precondition(ExitNodeMenu.emptyMessage(controlSynchronized: true) != ExitNodeMenu.emptyMessage(controlSynchronized: false))

    // ADR-0074 (issue #629): a selected exit whose offer is present but
    // flagged offline must read "— offline", not "— connecting" — the two
    // are both `!active`, but the operator-visible reason differs.
    let parsedOffline = StatusParser.parseJSON(#"""
    {"interface":"karst0","peers":[],"control":{"control_synchronized":true,"control_peers":0,
     "routing":{"offers":1,"selected_exit":"internet","exit_route_active":false,"gateway_active":false,
     "gateway_forwarding":false,"gateway_error":null,
     "routes":[{"route_id":"internet","prefix":"0.0.0.0/0","kind":"exit","role":"recipient","active":false,"offline":true}]}}}
    """#)
    precondition(parsedOffline.exitOffers.first?.offline == true, "offline must parse through from status_json")

    var offline = DaemonStatus()
    offline.interface = "karst0"
    offline.exitOffers = [ExitOffer(routeID: "internet", prefix: "0.0.0.0/0", active: false, offline: true, gatewayName: "gatewayA")]
    offline.selectedExit = "internet"
    let offlineTitles = titles(offline)
    precondition(
        offlineTitles.contains("Via gatewayA (0.0.0.0/0) — offline"),
        "an offline selected exit must say so in the menu; got: \(offlineTitles)"
    )
    precondition(!offlineTitles.contains("Via gatewayA (0.0.0.0/0) — connecting"))

    var connecting = DaemonStatus()
    connecting.interface = "karst0"
    connecting.exitOffers = [ExitOffer(routeID: "internet", prefix: "0.0.0.0/0", active: false, offline: false, gatewayName: "gatewayA")]
    connecting.selectedExit = "internet"
    let connectingTitles = titles(connecting)
    precondition(
        connectingTitles.contains("Via gatewayA (0.0.0.0/0) — connecting"),
        "a merely-connecting selected exit (not offline) must keep its existing label; got: \(connectingTitles)"
    )

    // Several exits, as on a VM offered shannon's exit and three avens: all
    // share 0.0.0.0/0, and only the selected exit's gateway carries it in its
    // allowed IPs. Before route names, every entry read "Via shannon".
    let several = StatusParser.parseJSON(#"""
    {"interface":"karst0","peers":[
      {"name":"shannon","allowed_ips":["100.93.107.8/32","0.0.0.0/0"]},
      {"name":"ip-10-61-0-181","allowed_ips":["100.93.167.201/32"]},
      {"name":"ip-10-63-0-104","allowed_ips":["100.93.41.78/32"]}],
     "control":{"routing":{"selected_exit":"shannon-exit","routes":[
      {"route_id":"shannon-exit","prefix":"0.0.0.0/0","kind":"exit","role":"recipient","active":true,"offline":false},
      {"route_id":"or","name":"aven-demo-exit-or","prefix":"0.0.0.0/0","kind":"exit","role":"recipient","active":false,"offline":false},
      {"route_id":"va","prefix":"0.0.0.0/0","kind":"exit","role":"recipient","active":false,"offline":false}]}}}
    """#)
    precondition(several.exitOffers.map(\.name) == [nil, "aven-demo-exit-or", nil])
    precondition(
        several.exitOffers.map(\.gatewayName) == ["shannon", nil, nil],
        "only the active exit's gateway is known for certain; got: \(several.exitOffers.map(\.gatewayName))"
    )
    let severalTitles = titles(several)
    for expected in ["Via shannon (0.0.0.0/0)", "aven-demo-exit-or (0.0.0.0/0)", "Exit route va (0.0.0.0/0)", "Exit node: shannon"] {
        precondition(severalTitles.contains(expected), "missing \(expected); got: \(severalTitles)")
    }
    precondition(
        severalTitles.filter { $0.hasPrefix("Via shannon") }.count == 1,
        "no exit may borrow another's gateway label; got: \(severalTitles)"
    )

    // A named exit is titled by its name once active.
    var namedActive = DaemonStatus()
    namedActive.interface = "karst0"
    namedActive.exitOffers = [ExitOffer(routeID: "or", prefix: "0.0.0.0/0", active: true, name: "aven-demo-exit-or", gatewayName: "ip-10-61-0-181")]
    namedActive.selectedExit = "or"
    precondition(titles(namedActive).contains("Exit node: aven-demo-exit-or"))

    // ADR-0082 (#813): an exit that may record says so on its own item,
    // before consent, and the networks stay listed in the menu itself.
    let recording = StatusParser.parseJSON(#"""
    {"interface":"karst0","peers":[],"destinations_may_be_recorded_in":["10.20.0.0/16","0.0.0.0/0","::/0"],
     "control":{"control_synchronized":true,"routing":{"selected_exit":null,"routes":[
      {"route_id":"or","name":"aven-demo-exit-or","prefix":"0.0.0.0/0","kind":"exit","role":"recipient","active":false,"offline":false,"destinations_may_be_recorded":true},
      {"route_id":"va","name":"aven-demo-exit-va","prefix":"0.0.0.0/0","kind":"exit","role":"recipient","active":false,"offline":false,"destinations_may_be_recorded":false}]}}}
    """#)
    precondition(recording.destinationsMayBeRecordedIn == ["10.20.0.0/16", "0.0.0.0/0", "::/0"])
    precondition(recording.exitOffers.map(\.destinationsMayBeRecorded) == [true, false])
    let recordingTitles = titles(recording)
    let notice = "Destinations may be recorded: 10.20.0.0/16, the internet"
    precondition(ExitNodeMenu.recordingNotice(networks: recording.destinationsMayBeRecordedIn) == notice)
    for expected in [
        "aven-demo-exit-or (0.0.0.0/0)" + ExitNodeMenu.recordedSuffix,
        "aven-demo-exit-va (0.0.0.0/0)",
        notice,
    ] {
        precondition(recordingTitles.contains(expected), "missing \(expected); got: \(recordingTitles)")
    }
    precondition(
        !recordingTitles.contains("aven-demo-exit-va (0.0.0.0/0)" + ExitNodeMenu.recordedSuffix),
        "only the exit that may record says so; got: \(recordingTitles)"
    )

    // The notice sits in the menu itself, not only in the exit submenu, so it
    // stays in view after consent.
    let recordingMenu = NSMenu()
    ExitNodeMenu.addItems(
        to: recordingMenu, status: recording, exitManaged: false, target: nil,
        useAction: #selector(DummyMenuTarget.doNothing), disableAction: #selector(DummyMenuTarget.doNothing)
    )
    let noticeItem = recordingMenu.items.first { $0.title == notice }
    precondition(noticeItem != nil, "the notice must be a top-level menu item")
    precondition(noticeItem?.action == nil, "the notice is information, not a command")
    precondition(noticeItem?.toolTip == ExitNodeMenu.recordingExplanation)

    // Active and connecting exits keep their state, then the notice.
    var activeRecorded = DaemonStatus()
    activeRecorded.interface = "karst0"
    activeRecorded.exitOffers = [ExitOffer(routeID: "or", prefix: "0.0.0.0/0", active: false, name: "aven-demo-exit-or", destinationsMayBeRecorded: true)]
    activeRecorded.selectedExit = "or"
    activeRecorded.destinationsMayBeRecordedIn = ["0.0.0.0/0"]
    let activeRecordedTitles = titles(activeRecorded)
    precondition(activeRecordedTitles.contains("aven-demo-exit-or (0.0.0.0/0) — connecting" + ExitNodeMenu.recordedSuffix), "got: \(activeRecordedTitles)")
    precondition(activeRecordedTitles.contains("Destinations may be recorded: the internet"))

    // Recording in a subnet with no exit at all is still shown, and a
    // managed device shows it too.
    var subnetOnly = DaemonStatus()
    subnetOnly.interface = "karst0"
    subnetOnly.destinationsMayBeRecordedIn = ["10.20.0.0/16"]
    precondition(titles(subnetOnly).contains("Destinations may be recorded: 10.20.0.0/16"))
    precondition(titles(subnetOnly, exitManaged: true).contains("Destinations may be recorded: 10.20.0.0/16"))

    // Nothing is said when nothing may be recorded, or by an older agent.
    precondition(ExitNodeMenu.recordingNotice(networks: []) == nil)
    precondition(legacy.destinationsMayBeRecordedIn.isEmpty)
    precondition(several.exitOffers.allSatisfy { !$0.destinationsMayBeRecorded })
    precondition(
        !severalTitles.contains { $0.hasPrefix("Destinations may be recorded") || $0.hasSuffix(ExitNodeMenu.recordedSuffix) },
        "got: \(severalTitles)"
    )

    // The question before consent adds the notice only for an exit that may
    // record, and keeps the disclosure every exit gets.
    let recordedText = ExitNodeMenu.consentText(for: recording.exitOffers[0])
    let plainText = ExitNodeMenu.consentText(for: recording.exitOffers[1])
    precondition(recordedText.message.contains("Destinations may be recorded."))
    precondition(!plainText.message.contains("recorded"))
    precondition(recordedText.message.hasPrefix(plainText.message))
    precondition(plainText.message.contains("which can see the destinations it reaches"))

    print("exit-node menu distinguishes confirmed-empty, unsynchronized, offered, and offline states, labels each exit apart, and says where destinations may be recorded")
}
