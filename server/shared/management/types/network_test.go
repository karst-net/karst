package types

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewNetwork(t *testing.T) {
	network := NewNetwork()

	// generated net should be a subnet of a larger 100.64.0.0/10 net
	ipNet := net.IPNet{IP: net.ParseIP("100.64.0.0"), Mask: net.IPMask{255, 192, 0, 0}}
	assert.Equal(t, ipNet.Contains(network.Net.IP), true)
	assert.False(t, subnetContainsKarstDNSStub(network.Net))
	ones, bits := network.Net.Mask.Size()
	assert.Equal(t, SubnetSize, ones)
	assert.Equal(t, 32, bits)
}

func TestTheDefaultPoolOffersEveryCGNATSlashSixteenButTheStubs(t *testing.T) {
	pool := OverlayIPv4Pool()
	assert.Len(t, pool, 63)
	assert.NotContains(t, pool, netip.MustParsePrefix("100.100.0.0/16"))
}

func TestNewNetworkDrawsFromTheConfiguredPool(t *testing.T) {
	subnets, err := ParseOverlayIPv4Pool("10.20.0.0/15, 172.29.0.0/16")
	require.NoError(t, err)
	restore := OverlayIPv4Pool()
	SetOverlayIPv4Pool(subnets)
	t.Cleanup(func() { SetOverlayIPv4Pool(restore) })

	want := map[string]bool{"10.20.0.0/16": false, "10.21.0.0/16": false, "172.29.0.0/16": false}
	for i := 0; i < 500; i++ {
		network := NewNetwork()
		key := network.Net.String()
		_, ok := want[key]
		require.True(t, ok, "allocated %s outside the configured pool", key)
		want[key] = true
		assert.Len(t, network.Net.IP, 4, "IPv4 overlay must serialize as a 4-byte address")
	}
	for subnet, hit := range want {
		assert.True(t, hit, "%s was never allocated", subnet)
	}
}

func TestParseOverlayIPv4Pool(t *testing.T) {
	t.Run("splits wide prefixes into account-sized subnets and merges overlaps", func(t *testing.T) {
		subnets, err := ParseOverlayIPv4Pool("10.0.0.0/14,10.2.0.0/16,,  10.9.0.0/16 ")
		require.NoError(t, err)
		assert.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/16"),
			netip.MustParsePrefix("10.1.0.0/16"),
			netip.MustParsePrefix("10.2.0.0/16"),
			netip.MustParsePrefix("10.3.0.0/16"),
			netip.MustParsePrefix("10.9.0.0/16"),
		}, subnets)
	})

	t.Run("never offers the DNS stub's subnet", func(t *testing.T) {
		subnets, err := ParseOverlayIPv4Pool("100.100.0.0/15")
		require.NoError(t, err)
		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.101.0.0/16")}, subnets)
	})

	for name, raw := range map[string]string{
		"empty":                 "",
		"only the stub":         "100.100.0.0/16",
		"narrower than /16":     "10.0.0.0/24",
		"host bits set":         "100.60.0.0/10",
		"IPv6":                  "fd00::/8",
		"not a prefix":          "10.0.0.0",
		"garbage after a comma": "10.0.0.0/16,nope",
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			_, err := ParseOverlayIPv4Pool(raw)
			assert.Error(t, err)
		})
	}
}

func TestAllocatePeerIPReservesKarstDNSStub(t *testing.T) {
	prefix := netip.MustParsePrefix("100.100.0.0/16")
	stub := karstDNSStubAddress
	for i := 0; i < 100; i++ {
		ip, err := AllocatePeerIP(prefix, []netip.Addr{stub})
		require.NoError(t, err)
		assert.NotEqual(t, stub, ip)
	}
}

func TestAllocatePeerIP(t *testing.T) {
	prefix := netip.MustParsePrefix("100.64.0.0/24")
	var ips []netip.Addr
	for i := 0; i < 252; i++ {
		ip, err := AllocatePeerIP(prefix, ips)
		if err != nil {
			t.Fatal(err)
		}
		ips = append(ips, ip)
	}

	assert.Len(t, ips, 252)

	uniq := make(map[string]struct{})
	for _, ip := range ips {
		if _, ok := uniq[ip.String()]; !ok {
			uniq[ip.String()] = struct{}{}
		} else {
			t.Errorf("found duplicate IP %s", ip.String())
		}
	}
}

func TestAllocatePeerIPSmallSubnet(t *testing.T) {
	// Test /27 network (10.0.0.0/27) - should only have 30 usable IPs (10.0.0.1 to 10.0.0.30)
	prefix := netip.MustParsePrefix("10.0.0.0/27")
	var ips []netip.Addr

	// Allocate all available IPs in the /27 network
	for i := 0; i < 30; i++ {
		ip, err := AllocatePeerIP(prefix, ips)
		if err != nil {
			t.Fatal(err)
		}

		// Verify IP is within the correct range
		if !prefix.Contains(ip) {
			t.Errorf("allocated IP %s is not within network %s", ip.String(), prefix.String())
		}

		ips = append(ips, ip)
	}

	assert.Len(t, ips, 30)

	// Verify all IPs are unique
	uniq := make(map[string]struct{})
	for _, ip := range ips {
		if _, ok := uniq[ip.String()]; !ok {
			uniq[ip.String()] = struct{}{}
		} else {
			t.Errorf("found duplicate IP %s", ip.String())
		}
	}

	// Try to allocate one more IP - should fail as network is full
	_, err := AllocatePeerIP(prefix, ips)
	if err == nil {
		t.Error("expected error when network is full, but got none")
	}
}

func TestAllocatePeerIPVariousCIDRs(t *testing.T) {
	testCases := []struct {
		name           string
		cidr           string
		expectedUsable int
	}{
		{"/30 network", "192.168.1.0/30", 2},   // 4 total - 2 reserved = 2 usable
		{"/29 network", "192.168.1.0/29", 6},   // 8 total - 2 reserved = 6 usable
		{"/28 network", "192.168.1.0/28", 14},  // 16 total - 2 reserved = 14 usable
		{"/27 network", "192.168.1.0/27", 30},  // 32 total - 2 reserved = 30 usable
		{"/26 network", "192.168.1.0/26", 62},  // 64 total - 2 reserved = 62 usable
		{"/25 network", "192.168.1.0/25", 126}, // 128 total - 2 reserved = 126 usable
		{"/16 network", "10.0.0.0/16", 65534},  // 65536 total - 2 reserved = 65534 usable
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			prefix, err := netip.ParsePrefix(tc.cidr)
			require.NoError(t, err)
			prefix = prefix.Masked()

			var ips []netip.Addr

			// For larger networks, test only a subset to avoid long test runs
			testCount := tc.expectedUsable
			if testCount > 1000 {
				testCount = 1000
			}

			// Allocate IPs and verify they're within the correct range
			for i := 0; i < testCount; i++ {
				ip, err := AllocatePeerIP(prefix, ips)
				require.NoError(t, err, "failed to allocate IP %d", i)

				// Verify IP is within the correct range
				assert.True(t, prefix.Contains(ip), "allocated IP %s is not within network %s", ip.String(), prefix.String())

				// Verify IP is not network or broadcast address
				networkAddr := prefix.Masked().Addr()
				hostBits := 32 - prefix.Bits()
				b := networkAddr.As4()
				baseIP := binary.BigEndian.Uint32(b[:])
				broadcastIP := uint32ToIP(baseIP + (1 << hostBits) - 1)

				assert.NotEqual(t, networkAddr, ip, "allocated network address %s", ip.String())
				assert.NotEqual(t, broadcastIP, ip, "allocated broadcast address %s", ip.String())

				ips = append(ips, ip)
			}

			assert.Len(t, ips, testCount)

			// Verify all IPs are unique
			uniq := make(map[string]struct{})
			for _, ip := range ips {
				ipStr := ip.String()
				assert.NotContains(t, uniq, ipStr, "found duplicate IP %s", ipStr)
				uniq[ipStr] = struct{}{}
			}
		})
	}
}

func TestGenerateIPs(t *testing.T) {
	ipNet := net.IPNet{IP: net.ParseIP("100.64.0.0"), Mask: net.IPMask{255, 255, 255, 0}}
	ips, ipsLen := generateIPs(&ipNet, map[string]struct{}{"100.64.0.0": {}})
	if ipsLen != 252 {
		t.Errorf("expected 252 ips, got %d", len(ips))
		return
	}
	if ips[len(ips)-1].String() != "100.64.0.253" {
		t.Errorf("expected last ip to be: 100.64.0.253, got %s", ips[len(ips)-1].String())
	}
}

func TestNewNetworkHasIPv6(t *testing.T) {
	network := NewNetwork()

	assert.NotNil(t, network.NetV6.IP, "v6 subnet should be allocated")
	assert.True(t, network.NetV6.IP.To4() == nil, "v6 subnet should be IPv6")
	assert.Equal(t, byte(0xfd), network.NetV6.IP[0], "v6 subnet should be ULA (fd prefix)")

	ones, bits := network.NetV6.Mask.Size()
	assert.Equal(t, 64, ones, "v6 subnet should be /64")
	assert.Equal(t, 128, bits)
}

func TestAllocateIPv6SubnetUniqueness(t *testing.T) {
	seen := make(map[string]struct{})
	for i := 0; i < 100; i++ {
		network := NewNetwork()
		key := network.NetV6.IP.String()
		_, duplicate := seen[key]
		assert.False(t, duplicate, "duplicate v6 subnet: %s", key)
		seen[key] = struct{}{}
	}
}

func TestAllocateRandomPeerIPv6(t *testing.T) {
	prefix := netip.MustParsePrefix("fd12:3456:7890:abcd::/64")

	ip, err := AllocateRandomPeerIPv6(prefix)
	require.NoError(t, err)

	assert.True(t, ip.Is6(), "should be IPv6")
	assert.True(t, prefix.Contains(ip), "should be within subnet")
	// First 8 bytes (network prefix) should match
	b := ip.As16()
	prefixBytes := prefix.Addr().As16()
	assert.Equal(t, prefixBytes[:8], b[:8], "prefix should match")
	// Interface ID should not be all zeros
	allZero := true
	for _, v := range b[8:] {
		if v != 0 {
			allZero = false
			break
		}
	}
	assert.False(t, allZero, "interface ID should not be all zeros")
}

func TestAllocateRandomPeerIPv6_VariousPrefixes(t *testing.T) {
	tests := []struct {
		name   string
		cidr   string
		prefix int
	}{
		{"standard /64", "fd00:1234:5678:abcd::/64", 64},
		{"small /112", "fd00:1234:5678:abcd::/112", 112},
		{"large /48", "fd00:1234::/48", 48},
		{"non-boundary /60", "fd00:1234:5670::/60", 60},
		{"non-boundary /52", "fd00:1230::/52", 52},
		{"minimum /120", "fd00:1234:5678:abcd::100/120", 120},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prefix, err := netip.ParsePrefix(tt.cidr)
			require.NoError(t, err)
			prefix = prefix.Masked()

			assert.Equal(t, tt.prefix, prefix.Bits())

			for i := 0; i < 50; i++ {
				ip, err := AllocateRandomPeerIPv6(prefix)
				require.NoError(t, err)
				assert.True(t, prefix.Contains(ip), "IP %s should be within %s", ip, prefix)
			}
		})
	}
}

func TestAllocateRandomPeerIPv6_PreservesNetworkBits(t *testing.T) {
	// For a /112, bytes 0-13 should be preserved, only bytes 14-15 should vary
	prefix := netip.MustParsePrefix("fd00:1234:5678:abcd:ef01:2345:6789:0/112")

	prefixBytes := prefix.Addr().As16()
	for i := 0; i < 20; i++ {
		ip, err := AllocateRandomPeerIPv6(prefix)
		require.NoError(t, err)
		// First 14 bytes (112 bits = 14 bytes) must match the network
		b := ip.As16()
		assert.Equal(t, prefixBytes[:14], b[:14], "network bytes should be preserved for /112")
	}
}

func TestAllocateRandomPeerIPv6_NonByteBoundary(t *testing.T) {
	// For a /60, the first 7.5 bytes are network, so byte 7 is partial
	prefix := netip.MustParsePrefix("fd00:1234:5678:abc0::/60")

	prefixBytes := prefix.Addr().As16()
	for i := 0; i < 50; i++ {
		ip, err := AllocateRandomPeerIPv6(prefix)
		require.NoError(t, err)
		b := ip.As16()
		assert.True(t, prefix.Contains(ip), "IP %s should be within %s", ip, prefix)
		// First 7 bytes must match exactly
		assert.Equal(t, prefixBytes[:7], b[:7], "full network bytes should match for /60")
		// Byte 7: top 4 bits (0xc = 1100) must be preserved
		assert.Equal(t, prefixBytes[7]&0xf0, b[7]&0xf0, "partial byte network bits should be preserved for /60")
	}
}

func TestCheckOverlayIPv4Range(t *testing.T) {
	restore := OverlayIPv4Allowed()
	t.Cleanup(func() { SetOverlayIPv4Allowed(restore) })

	t.Run("the default allows ranges inside CGNAT and nothing else", func(t *testing.T) {
		SetOverlayIPv4Allowed(restore)
		assert.NoError(t, CheckOverlayIPv4Range(netip.MustParsePrefix("100.73.0.0/16")))
		assert.NoError(t, CheckOverlayIPv4Range(netip.MustParsePrefix("100.64.0.0/10")))
		assert.Error(t, CheckOverlayIPv4Range(netip.MustParsePrefix("10.16.0.0/16")))
		assert.Error(t, CheckOverlayIPv4Range(netip.MustParsePrefix("100.0.0.0/8")), "wider than every allowed range")
		assert.Error(t, CheckOverlayIPv4Range(netip.MustParsePrefix("8.8.0.0/16")), "public space")
		assert.Error(t, CheckOverlayIPv4Range(netip.MustParsePrefix("fd00::/64")))
	})

	t.Run("a configured list is checked by containment, not by /16", func(t *testing.T) {
		allowed, err := ParseIPv4CIDRList("10.16.0.0/12, 172.29.0.0/16")
		require.NoError(t, err)
		SetOverlayIPv4Allowed(allowed)
		assert.NoError(t, CheckOverlayIPv4Range(netip.MustParsePrefix("10.16.0.0/14")))
		assert.NoError(t, CheckOverlayIPv4Range(netip.MustParsePrefix("10.31.255.0/24")))
		assert.NoError(t, CheckOverlayIPv4Range(netip.MustParsePrefix("172.29.4.0/24")))
		assert.Error(t, CheckOverlayIPv4Range(netip.MustParsePrefix("10.32.0.0/16")))
		assert.Error(t, CheckOverlayIPv4Range(netip.MustParsePrefix("100.73.0.0/16")))
	})
}

func TestParseIPv4CIDRList(t *testing.T) {
	got, err := ParseIPv4CIDRList(" 10.16.0.0/12,,100.64.0.0/10 ")
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.16.0.0/12"), netip.MustParsePrefix("100.64.0.0/10")}, got)
	for _, raw := range []string{"", "10.16.0.1/12", "fd00::/8", "nope"} {
		_, err := ParseIPv4CIDRList(raw)
		assert.Error(t, err, raw)
	}
}
