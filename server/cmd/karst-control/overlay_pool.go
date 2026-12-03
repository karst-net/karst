// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package main

import (
	"fmt"
	"net/netip"
	"os"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/shared/management/types"
)

// karstOverlayIPv4PoolEnv chooses where new accounts' IPv4 overlay networks
// come from: a comma-separated list of IPv4 CIDRs, each /16 or wider. Every
// new account gets one random /16 from it. Unset means
// types.DefaultOverlayIPv4Pool (100.64.0.0/10), which suits a host running no
// other overlay. A deployment whose hosts also run Tailscale, Headscale,
// NetBird or another CGNAT-range VPN should set a range outside
// 100.64.0.0/10 before its first account exists (#585, ADR-0070).
//
// Only new accounts are affected. An existing account keeps the network it
// was created with, so changing this later is safe but does not move anyone.
//
// Fatal when malformed: an operator who set a pool meant to stay out of a
// range, and silently falling back to the default would put the first account
// exactly where they asked it not to go, and every device that enrolls
// before anyone notices would have to be re-addressed to move it.
const karstOverlayIPv4PoolEnv = "KARST_OVERLAY_IPV4_POOL"

// karstOverlayIPv4AllowedEnv bounds the IPv4 range an account admin may move
// their account's overlay network into, through the console's first-run step
// or the account settings API (#586): comma-separated IPv4 CIDRs, and the
// chosen range must lie entirely inside one of them. Unset means the pool
// above, as written. Without a bound an admin could pick public address space
// and shadow real hosts for every device in the account.
//
// Fatal when malformed, for the same reason the pool is.
const karstOverlayIPv4AllowedEnv = "KARST_OVERLAY_IPV4_ALLOWED"

func loadOverlayIPv4Pool() error {
	raw := strings.TrimSpace(os.Getenv(karstOverlayIPv4PoolEnv))
	allowedRaw := strings.TrimSpace(os.Getenv(karstOverlayIPv4AllowedEnv))
	if allowedRaw == "" {
		allowedRaw = raw
	}
	if allowedRaw == "" {
		allowedRaw = types.DefaultOverlayIPv4Pool
	}
	allowed, err := types.ParseIPv4CIDRList(allowedRaw)
	if err != nil {
		return fmt.Errorf("%s: %w", karstOverlayIPv4AllowedEnv, err)
	}

	var subnets []netip.Prefix
	if raw != "" {
		if subnets, err = types.ParseOverlayIPv4Pool(raw); err != nil {
			return fmt.Errorf("%s: %w", karstOverlayIPv4PoolEnv, err)
		}
	}

	// Validated in full before anything is applied, so a bad value leaves
	// both settings as they were.
	types.SetOverlayIPv4Allowed(allowed)
	log.Infof("karst: account admins may move their overlay network within %s", allowedRaw)
	if raw == "" {
		log.Infof("karst: new accounts draw IPv4 overlay networks from %s (default; set %s to change)", types.DefaultOverlayIPv4Pool, karstOverlayIPv4PoolEnv)
		return nil
	}
	types.SetOverlayIPv4Pool(subnets)
	log.Infof("karst: new accounts draw IPv4 overlay networks from %s (%d /%d subnet(s))", raw, len(subnets), types.SubnetSize)
	cgnat := netip.MustParsePrefix(types.DefaultOverlayIPv4Pool)
	for _, sub := range subnets {
		if cgnat.Overlaps(sub) {
			log.Warnf("karst: %s includes %s, inside 100.64.0.0/10; hosts that also run Tailscale may drop traffic from accounts placed there", karstOverlayIPv4PoolEnv, sub)
			break
		}
	}
	return nil
}
