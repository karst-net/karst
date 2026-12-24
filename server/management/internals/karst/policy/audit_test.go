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
