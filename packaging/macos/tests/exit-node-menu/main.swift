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

    print("exit-node menu distinguishes confirmed-empty, unsynchronized, offered, and offline states, and labels each exit apart")
}
