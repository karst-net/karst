// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package policy

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func auditGrant(change func(*Grant)) *Document {
	g := Grant{ID: "g", Name: "Payroll", SourceGroups: []string{"staff"}, Networks: []string{"10.0.0.7/24"}, Ports: "443", Audit: true}
	if change != nil {
		change(&g)
	}
	return &Document{Grants: []Grant{g}}
}

func TestAuditIsCompiledForAvensAndDisclosedToSources(t *testing.T) {
	staff, other, aven := Node{Handle: "s", GroupIDs: []string{"staff"}}, Node{Handle: "o"}, Node{Handle: "a"}
	all := []Node{staff, other, aven}

	record, recorded, err := auditGrant(nil).CompileAudit(aven, all)
	require.NoError(t, err)
	require.Equal(t, []AuditScope{{Srcs: []string{"s"}, DstCidrs: []string{"10.0.0.0/24"}, Ports: []PortRange{{First: 443, Last: 443}}}}, record)
	require.Empty(t, recorded)

	_, recorded, err = auditGrant(nil).CompileAudit(staff, all)
	require.NoError(t, err)
	require.Equal(t, []AuditedNetwork{{Prefix: netip.MustParsePrefix("10.0.0.0/24")}}, recorded)
	_, recorded, err = auditGrant(nil).CompileAudit(other, all)
	require.NoError(t, err)
	require.Empty(t, recorded)

	record, _, err = auditGrant(func(g *Grant) { g.Aven = "another" }).CompileAudit(aven, all)
	require.NoError(t, err)
	require.Empty(t, record, "a grant naming one aven concerns only that one")
	_, recorded, err = auditGrant(func(g *Grant) { g.Aven = "another" }).CompileAudit(staff, all)
	require.NoError(t, err)
	require.Equal(t, "another", recorded[0].Aven)

	record, recorded, err = auditGrant(func(g *Grant) { g.Audit = false }).CompileAudit(staff, all)
	require.NoError(t, err)
	require.Empty(t, record)
	require.Empty(t, recorded, "off unless asked for")
}

func TestAuditDoesNotChangeWhatIsPermitted(t *testing.T) {
	all := []Node{{Handle: "s", GroupIDs: []string{"staff"}}, {Handle: "a"}}
	scoped := func(audit bool) *Document {
		return auditGrant(func(g *Grant) { g.Aven, g.Audit = "a", audit })
	}
	with, err := scoped(true).Compile(all[1], all)
	require.NoError(t, err)
	without, err := scoped(false).Compile(all[1], all)
	require.NoError(t, err)
	require.Equal(t, without, with)
}

func TestAuditNeedsNetworks(t *testing.T) {
	require.NoError(t, auditGrant(nil).Validate())
	require.NoError(t, auditGrant(func(g *Grant) { g.Networks = []string{"0.0.0.0/0", "::/0"} }).Validate())
	require.ErrorIs(t, auditGrant(func(g *Grant) { g.Networks, g.TargetNodes = nil, []string{"a"} }).Validate(), ErrInvalid)
}

func TestQueryNamesAreRecordedOnlyForAdministratorResolversOnSubnets(t *testing.T) {
	staff := Node{Handle: "s", GroupIDs: []string{"staff", "dns-users"}}
	elsewhere := Node{Handle: "e", GroupIDs: []string{"staff"}}
	aven := Node{Handle: "a"}
	all := []Node{staff, elsewhere, aven}
	resolver := NamedResolver{Addr: netip.MustParseAddrPort("10.0.0.53:53"), Groups: []string{"dns-users"}}
	dnsGrant := func(change func(*Grant)) *Document {
		return auditGrant(func(g *Grant) {
			g.Ports = "53"
			if change != nil {
				change(g)
			}
		})
	}

	record, recorded, err := dnsGrant(nil).CompileDNSAudit(aven, all, []NamedResolver{resolver})
	require.NoError(t, err)
	require.Equal(t, []AuditScope{{Srcs: []string{"s"}, DstCidrs: []string{"10.0.0.53/32"}, Ports: []PortRange{{First: 53, Last: 53}}}}, record,
		"only sources that both the grant and the nameserver group name")
	require.Empty(t, recorded)

	_, recorded, err = dnsGrant(nil).CompileDNSAudit(staff, all, []NamedResolver{resolver})
	require.NoError(t, err)
	require.Equal(t, []RecordedResolver{{Addr: resolver.Addr, Prefix: netip.MustParsePrefix("10.0.0.0/24")}}, recorded)
	_, recorded, err = dnsGrant(nil).CompileDNSAudit(elsewhere, all, []NamedResolver{resolver})
	require.NoError(t, err)
	require.Empty(t, recorded, "a node the nameserver group does not serve sends it no queries")

	for name, change := range map[string]func(*Grant){
		"port not covered":  func(g *Grant) { g.Ports = "443" },
		"default route":     func(g *Grant) { g.Networks = []string{"0.0.0.0/0"} },
		"outside network":   func(g *Grant) { g.Networks = []string{"192.168.0.0/24"} },
		"audit off":         func(g *Grant) { g.Audit = false },
		"another aven only": func(g *Grant) { g.Aven = "other" },
	} {
		record, _, err := dnsGrant(change).CompileDNSAudit(aven, all, []NamedResolver{resolver})
		require.NoError(t, err, name)
		require.Empty(t, record, name)
	}

	record, _, err = dnsGrant(func(g *Grant) { g.Ports = "*" }).CompileDNSAudit(aven, all, nil)
	require.NoError(t, err)
	require.Empty(t, record, "nothing without a marked resolver")

	v6 := NamedResolver{Addr: netip.MustParseAddrPort("[fd00::53]:5353"), Groups: []string{"dns-users"}}
	record, _, err = dnsGrant(func(g *Grant) { g.Networks, g.Ports = []string{"fd00::/64"}, "*" }).CompileDNSAudit(aven, all, []NamedResolver{v6})
	require.NoError(t, err)
	require.Equal(t, []AuditScope{{Srcs: []string{"s"}, DstCidrs: []string{"fd00::53/128"}, Ports: []PortRange{{First: 5353, Last: 5353}}}}, record)
}
