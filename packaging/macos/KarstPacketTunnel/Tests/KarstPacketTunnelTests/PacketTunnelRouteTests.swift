import Foundation
import NetworkExtension
import XCTest
@testable import KarstPacketTunnel

final class PacketTunnelRouteTests: XCTestCase {
    private func status(
        addresses: [String] = ["100.64.0.1/10"],
        allowedIPs: [[String]] = [],
        // Mirrors `PeerJson.established`. The provider no longer reads it
        // (a selected exit fails closed, #609); it stays in the fixture so
        // the tests show the default route does not wait on it.
        established: [Bool] = [],
        routes: [[String: Any]] = [],
        selectedExit: String? = nil
    ) throws -> String {
        let object: [String: Any] = [
            "addresses": addresses,
            "mtu": 1280,
            "peers": allowedIPs.enumerated().map { index, ips in
                ["allowed_ips": ips, "established": index < established.count ? established[index] : true]
            },
            "control": ["routing": ["routes": routes, "selected_exit": selectedExit ?? NSNull()] as [String: Any]],
        ]
        return String(data: try JSONSerialization.data(withJSONObject: object), encoding: .utf8)!
    }

    private func ipv4Routes(_ settings: NEPacketTunnelNetworkSettings) -> [String] {
        (settings.ipv4Settings?.includedRoutes ?? []).map {
            "\($0.destinationAddress)/\($0.destinationSubnetMask)"
        }.sorted()
    }

    private func ipv6Routes(_ settings: NEPacketTunnelNetworkSettings) -> [String] {
        (settings.ipv6Settings?.includedRoutes ?? []).map {
            "\($0.destinationAddress)/\($0.destinationNetworkPrefixLength)"
        }.sorted()
    }

    func testPeerRoutesAndTheSelectedRecipientExitBecomeTunnelRoutes() throws {
        // The exit's backing peer carries the default prefix in its own
        // allowed_ips, the same way a real gateway peer's offer does — see
        // testUnconsentedExitOfferInAllowedIPsDoesNotCaptureTheDefaultRoute
        // below.
        let settings = try PacketTunnelProvider.networkSettings(fromStatusJSON: status(
            addresses: ["100.64.0.1/10", "fd00::1/64"],
            allowedIPs: [["100.64.0.0/10", "fd00::/64", "0.0.0.0/0", "::/0"]],
            routes: [
                ["route_id": "exit-1", "prefix": "0.0.0.0/0", "kind": "exit", "role": "recipient", "active": true],
                ["route_id": "exit-1", "prefix": "::/0", "kind": "exit", "role": "recipient", "active": true],
                ["route_id": "exit-1", "prefix": "198.51.100.0/24", "kind": "exit", "role": "gateway", "active": true],
                ["route_id": "exit-2", "prefix": "203.0.113.0/24", "kind": "exit", "role": "recipient", "active": false],
            ],
            selectedExit: "exit-1"
        ))

        XCTAssertEqual(settings.tunnelRemoteAddress, "100.64.0.1")
        XCTAssertEqual(settings.mtu?.intValue, 1280)
        XCTAssertEqual(
            ipv4Routes(settings),
            ["0.0.0.0/0.0.0.0", "100.64.0.0/255.192.0.0"]
        )
        XCTAssertEqual(ipv6Routes(settings), ["::/0", "fd00::/64"])
    }

    /// Found on the lab hardware: an exit offer's default prefix appears in
    /// the gateway peer's `allowed_ips` before any consent. Mapped into an
    /// included route it captured the Mac's default route and black-holed
    /// its internet. Only a *selected* recipient exit may add one.
    func testUnconsentedExitOfferInAllowedIPsDoesNotCaptureTheDefaultRoute() throws {
        let offered = try status(
            addresses: ["100.64.0.1/10", "fd00::1/64"],
            allowedIPs: [["100.64.0.2/32", "10.203.0.0/24", "0.0.0.0/0", "::/0"]],
            routes: [
                ["prefix": "0.0.0.0/0", "kind": "exit", "role": "recipient", "active": false],
                ["prefix": "::/0", "kind": "exit", "role": "recipient", "active": false],
            ]
        )
        let settings = try PacketTunnelProvider.networkSettings(fromStatusJSON: offered)

        XCTAssertEqual(
            ipv4Routes(settings),
            ["10.203.0.0/255.255.255.0", "100.64.0.2/255.255.255.255"]
        )
        XCTAssertEqual(ipv6Routes(settings), [])

        let withoutOffer = try status(
            addresses: ["100.64.0.1/10", "fd00::1/64"],
            allowedIPs: [["100.64.0.2/32", "10.203.0.0/24"]]
        )
        XCTAssertEqual(
            PacketTunnelProvider.routeSignature(fromStatusJSON: offered),
            PacketTunnelProvider.routeSignature(fromStatusJSON: withoutOffer)
        )
    }

    /// GitHub issue #609: a selected exit fails closed. Its default route is
    /// in place from the moment it is selected, while its peer is still
    /// connecting (`active == false` until the session is up), so traffic
    /// waits for the exit instead of leaving through the Mac's own uplink.
    func testASelectedExitCapturesTheDefaultRouteBeforeItsPeerConnects() throws {
        let connecting = try status(
            addresses: ["100.64.0.1/10"],
            allowedIPs: [["100.64.0.2/32", "0.0.0.0/0"]],
            established: [false],
            routes: [["route_id": "exit-1", "prefix": "0.0.0.0/0", "kind": "exit", "role": "recipient", "active": false]],
            selectedExit: "exit-1"
        )
        let settings = try PacketTunnelProvider.networkSettings(fromStatusJSON: connecting)
        XCTAssertEqual(ipv4Routes(settings), ["0.0.0.0/0.0.0.0", "100.64.0.2/255.255.255.255"])
    }

    /// A selection whose offer is no longer in the netmap captures nothing.
    func testASelectedExitThatIsNoLongerOfferedDoesNotCaptureTheDefaultRoute() throws {
        let vanished = try status(
            addresses: ["100.64.0.1/10"],
            allowedIPs: [["100.64.0.2/32"]],
            routes: [["route_id": "exit-2", "prefix": "0.0.0.0/0", "kind": "exit", "role": "recipient", "active": false]],
            selectedExit: "exit-1"
        )
        let settings = try PacketTunnelProvider.networkSettings(fromStatusJSON: vanished)
        XCTAssertEqual(ipv4Routes(settings), ["100.64.0.2/255.255.255.255"])
    }

    func testRouteSignatureIgnoresOrderButChangesOnWithdrawal() throws {
        let exit: [[String: Any]] = [["route_id": "exit-1", "prefix": "0.0.0.0/0", "kind": "exit", "role": "recipient", "active": true]]
        let active = try status(
            addresses: ["fd00::1/64", "100.64.0.1/10"],
            allowedIPs: [["fd00::/64", "100.64.0.0/10"]],
            routes: exit,
            selectedExit: "exit-1"
        )
        let reordered = try status(
            addresses: ["100.64.0.1/10", "fd00::1/64"],
            allowedIPs: [["100.64.0.0/10", "fd00::/64"]],
            routes: exit,
            selectedExit: "exit-1"
        )
        let withdrawn = try status(
            addresses: ["100.64.0.1/10", "fd00::1/64"],
            allowedIPs: [["100.64.0.0/10", "fd00::/64"]],
            routes: exit
        )

        XCTAssertEqual(
            PacketTunnelProvider.routeSignature(fromStatusJSON: active),
            PacketTunnelProvider.routeSignature(fromStatusJSON: reordered)
        )
        XCTAssertNotEqual(
            PacketTunnelProvider.routeSignature(fromStatusJSON: active),
            PacketTunnelProvider.routeSignature(fromStatusJSON: withdrawn)
        )
    }

    func testMalformedPrefixesAreRejectedWithoutConstructingRoutes() throws {
        XCTAssertNil(PacketTunnelProvider.splitCIDR("100.64.0.0/33"))
        XCTAssertNil(PacketTunnelProvider.splitCIDR("fd00::/129"))
        XCTAssertNil(PacketTunnelProvider.splitCIDR("100.64.0.0/nope"))

        let settings = try PacketTunnelProvider.networkSettings(fromStatusJSON: status(
            allowedIPs: [["100.64.0.0/33", "fd00::/129", "100.64.0.0/10"]]
        ))
        XCTAssertEqual(ipv4Routes(settings), ["100.64.0.0/255.192.0.0"])
        XCTAssertTrue(ipv6Routes(settings).isEmpty)
    }
}
