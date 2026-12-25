// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

import AppKit
import Foundation

/// The Exit node submenu (ADR-0036 §3) — factored out of `AppDelegate` so
/// its text can be exercised without an `NSApplication`, the same shape
/// `SoftwareVersionMenu` already uses.
///
/// Always shown once a status exists (#481): omitting the whole section
/// when there is nothing to choose used to make "enrolled, zero exit
/// nodes offered" indistinguishable from "this device was never enrolled"
/// — exactly the ambiguity reported enrolling the macOS VM into Shannon,
/// where the absence of `shannon-exit` could not readily be told apart
/// from missing enrollment.
enum ExitNodeMenu {
    static func addItems(
        to menu: NSMenu,
        status: DaemonStatus,
        exitManaged: Bool,
        target: AnyObject?,
        useAction: Selector,
        disableAction: Selector
    ) {
        let submenu = NSMenu()
        if exitManaged {
            submenu.addItem(withTitle: "Managed by your organization", action: nil, keyEquivalent: "")
            if status.exitOffers.count > 1, !status.exitOffers.contains(where: { $0.routeID == status.selectedExit }) {
                submenu.addItem(
                    withTitle: "Several exits offered — none chosen until exactly one is",
                    action: nil, keyEquivalent: ""
                )
            }
            submenu.addItem(NSMenuItem.separator())
        }
        if status.exitOffers.isEmpty, status.selectedExit == nil {
            // Confirmed-empty and "cannot currently tell" are different
            // claims (#481's third requirement): the control-plane sync
            // that would populate this list may simply not have landed
            // yet, which is not the same as the account having offered
            // this device nothing.
            submenu.addItem(withTitle: emptyMessage(controlSynchronized: status.controlSynchronized), action: nil, keyEquivalent: "")
        } else {
            // Managed: shown, not changeable (no action grays the item out).
            let off = NSMenuItem(title: "Off", action: exitManaged ? nil : disableAction, keyEquivalent: "")
            off.target = target
            off.state = status.selectedExit == nil ? .on : .off
            submenu.addItem(off)
            submenu.addItem(NSMenuItem.separator())
            for offer in status.exitOffers {
                let via = label(for: offer)
                // ADR-0074 (issue #629): a selected offer that is offline
                // (every candidate aven behind it is) keeps failing closed
                // the same as one still connecting -- `active` is false
                // either way -- but the operator-visible reason differs,
                // so the label must too.
                let pending = status.selectedExit == offer.routeID && !offer.active
                    ? (offer.offline ? " — offline" : " — connecting")
                    : ""
                // ADR-0082 (#813): said on the item itself, so it is seen
                // before consent, not only after.
                let recorded = offer.destinationsMayBeRecorded ? recordedSuffix : ""
                let item = NSMenuItem(
                    title: "\(via) (\(offer.prefix))\(pending)\(recorded)",
                    action: exitManaged ? nil : useAction,
                    keyEquivalent: ""
                )
                item.target = target
                item.representedObject = offer
                item.state = status.selectedExit == offer.routeID ? .on : .off
                submenu.addItem(item)
            }
            if let selected = status.selectedExit, !status.exitOffers.contains(where: { $0.routeID == selected }) {
                submenu.addItem(withTitle: "Chosen exit is not currently offered", action: nil, keyEquivalent: "")
            }
        }
        let active = status.exitOffers.first(where: \.active)
        let title = active.map { "Exit node: \($0.name ?? $0.gatewayName ?? $0.prefix)" } ?? "Exit node: Off"
        let parent = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        parent.submenu = submenu
        menu.addItem(NSMenuItem.separator())
        menu.addItem(parent)
        // ADR-0082 (#813): in the menu itself rather than the submenu, on
        // every redraw while it applies, because an administrator can ask for
        // recording after the user consented, and in a subnet with no exit.
        if let notice = recordingNotice(networks: status.destinationsMayBeRecordedIn) {
            let item = NSMenuItem(title: notice, action: nil, keyEquivalent: "")
            item.toolTip = recordingExplanation
            menu.addItem(item)
        }
    }

    /// Added to an offered exit's title when an Aven may record which
    /// destinations this device reaches through it.
    static let recordedSuffix = " — destinations may be recorded"

    /// The longer form, shown as the notice's tooltip.
    static let recordingExplanation = """
        Your network's administrator has asked for the destinations this Mac \
        reaches in these networks to be recorded. Where an Aven reports them, the account's \
        owners and administrators can see each address, port and time, and \
        through an exit the names of the sites and services used. Contents are \
        not recorded.
        """

    /// The line that stays in the menu while an Aven may record this
    /// device's destinations, or nil when none may. "May": the device knows
    /// that recording was asked for, not whether an Aven there reports.
    /// `0.0.0.0/0` and `::/0` are named once, as the internet.
    static func recordingNotice(networks: [String]) -> String? {
        var names: [String] = []
        for network in networks {
            let name = network == "0.0.0.0/0" || network == "::/0" ? "the internet" : network
            if !names.contains(name) { names.append(name) }
        }
        guard !names.isEmpty else { return nil }
        return "Destinations may be recorded: \(names.joined(separator: ", "))"
    }

    /// The question asked before consenting to `offer` — the disclosure
    /// docs/subnet-routers-and-exit-nodes.md §3 requires, in the words that
    /// section uses, and the recording notice when it applies (#813).
    static func consentText(for offer: ExitOffer) -> (title: String, message: String) {
        var message = """
            All of this Mac's internet traffic will leave through the exit node, \
            which can see the destinations it reaches (and the contents of anything \
            not encrypted).
            """
        if offer.destinationsMayBeRecorded {
            message += """
                \n\nDestinations may be recorded. Your network's administrator has \
                asked for the destinations this Mac reaches through this exit to be \
                recorded. Where the exit node reports them, the account's owners and \
                administrators can see each address, port and time, and the names of \
                the sites and services used.
                """
        }
        return ("Send this Mac's traffic through \(offer.gatewayName ?? "the exit node")?", message)
    }

    /// What an offer is called in the submenu: the route's own name when
    /// control sends one, else its gateway when that is known for certain,
    /// else its route ID -- never a label two different exits could share,
    /// which left every exit reading "Via <the selected exit's gateway>".
    static func label(for offer: ExitOffer) -> String {
        if let name = offer.name { return name }
        if let gateway = offer.gatewayName { return "Via \(gateway)" }
        return "Exit route \(offer.routeID)"
    }

    /// The line shown in place of an offer list when there is nothing to
    /// offer or withdraw — never silence, which read as "this feature
    /// doesn't exist" rather than "nothing is offered right now."
    static func emptyMessage(controlSynchronized: Bool) -> String {
        controlSynchronized
            ? "No exit nodes are currently offered to this device"
            : "Exit node availability unknown — control-plane state is not yet synchronized"
    }
}
