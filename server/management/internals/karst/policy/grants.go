// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Grant is the persisted, form-driven authorization contract. Group IDs refer
// to the account registry, not to legacy policy user lists. A grant is additive
// to preserved legacy rules until an administrator explicitly migrates them.
type Grant struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	SourceGroups []string `json:"source_groups"`
	TargetGroups []string `json:"target_groups,omitempty"`
	TargetNodes  []string `json:"target_nodes,omitempty"`
	Networks     []string `json:"networks,omitempty"`
	Ports        string   `json:"ports"`
	SSH          bool     `json:"ssh,omitempty"`
	// Aven scopes Networks to forwarded ingress through this node. It never
	// grants access to the Aven machine itself. Older controllers reject
	// this unknown persisted field rather than compiling a broader grant.
	Aven string `json:"aven,omitempty"`
	// Audit asks the Avens serving Networks to record which destinations in
	// them each source reaches (ADR-0082). It grants nothing. Recording also
	// needs the Aven operator's own opt-in.
	Audit bool `json:"audit,omitempty"`
}

func contains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

func (d *Document) UsesRegistryGroups() bool { return len(d.Grants) != 0 || len(d.GroupBindings) != 0 }

func (d *Document) RegistryGroupIDs() []string {
	var ids []string
	for _, id := range d.GroupBindings {
		ids = append(ids, id)
	}
	for _, grant := range d.Grants {
		ids = append(ids, grant.SourceGroups...)
		ids = append(ids, grant.TargetGroups...)
	}
	return ids
}

func (d *Document) validateGrants() error {
	ids := map[string]bool{}
	for name, id := range d.GroupBindings {
		if !strings.HasPrefix(name, "group:") || id == "" {
			return fmt.Errorf("%w: invalid group binding", ErrInvalid)
		}
		if _, ok := d.Groups[name]; !ok {
			return fmt.Errorf("%w: binding names an unknown legacy group", ErrInvalid)
		}
	}
	for _, g := range d.Grants {
		if g.ID == "" || ids[g.ID] || strings.TrimSpace(g.Name) == "" {
			return fmt.Errorf("%w: grant needs a unique ID and name", ErrInvalid)
		}
		ids[g.ID] = true
		if g.Aven != "" {
			if len(g.Networks) == 0 || len(g.TargetNodes)+len(g.TargetGroups) != 0 || g.SSH || strings.ContainsAny(g.Aven, ":*\n\r") {
				return fmt.Errorf("%w: Gateway grants require networks and cannot grant machine or SSH access", ErrInvalid)
			}
		}
		if len(g.SourceGroups) == 0 || len(g.TargetGroups)+len(g.TargetNodes)+len(g.Networks) == 0 {
			return fmt.Errorf("%w: grant needs source groups and a destination", ErrInvalid)
		}
		for _, id := range append(append([]string{}, g.SourceGroups...), g.TargetGroups...) {
			if strings.TrimSpace(id) == "" || strings.ContainsAny(id, ":*\n\r") {
				return fmt.Errorf("%w: invalid registry group ID", ErrInvalid)
			}
		}
		for _, node := range g.TargetNodes {
			if node == "" || strings.ContainsAny(node, ":*\n\r") {
				return fmt.Errorf("%w: invalid target node", ErrInvalid)
			}
		}
		for _, network := range g.Networks {
			if _, err := netip.ParsePrefix(network); err != nil {
				return fmt.Errorf("%w: invalid destination network", ErrInvalid)
			}
		}
		if g.Audit && len(g.Networks) == 0 {
			return fmt.Errorf("%w: only access to networks can be audited", ErrInvalid)
		}
		if _, err := parsePorts(g.Ports); err != nil {
			return fmt.Errorf("%w: invalid grant ports: %v", ErrInvalid, err)
		}
		if g.SSH && len(g.Networks) > 0 {
			return fmt.Errorf("%w: SSH gates apply to machines, not routed networks", ErrInvalid)
		}
	}
	return nil
}

func (d *Document) packetRules() []Rule {
	rules := append([]Rule{}, d.ACLs...)
	for _, g := range d.Grants {
		var src, dst []string
		for _, id := range g.SourceGroups {
			src = append(src, "group-id:"+id)
		}
		for _, id := range g.TargetGroups {
			dst = append(dst, "group-id:"+id+":"+g.Ports)
		}
		for _, id := range g.TargetNodes {
			dst = append(dst, id+":"+g.Ports)
		}
		for _, network := range g.Networks {
			prefix, _ := netip.ParsePrefix(network)
			dst = append(dst, prefix.Masked().String()+":"+g.Ports)
		}
		rules = append(rules, Rule{Action: "accept", Src: src, Dst: dst})
	}
	return rules
}

// ruleAven is the Aven that the i-th of packetRules is limited to, if any.
// Only a grant can name one, and grants follow the ACLs there.
func (d *Document) ruleAven(i int) string {
	if i < len(d.ACLs) {
		return ""
	}
	return d.Grants[i-len(d.ACLs)].Aven
}

func (d *Document) hasSSHGrants() bool {
	for _, g := range d.Grants {
		if g.SSH {
			return true
		}
	}
	return false
}
func (d *Document) sshRules() []SshRule {
	rules := append([]SshRule{}, d.Ssh...)
	for _, g := range d.Grants {
		if !g.SSH {
			continue
		}
		var src, dst []string
		for _, id := range g.SourceGroups {
			src = append(src, "group-id:"+id)
		}
		for _, id := range g.TargetGroups {
			dst = append(dst, "group-id:"+id)
		}
		dst = append(dst, g.TargetNodes...)
		rules = append(rules, SshRule{Action: "accept", Src: src, Dst: dst})
	}
	return rules
}

// MarshalJSON retains the empty SSH gate during automatic resource changes.
// Omitting an explicitly empty gate would turn deny-all SSH into ACL-only SSH.
func (d Document) MarshalJSON() ([]byte, error) {
	type documentAlias Document
	if d.Ssh == nil {
		return json.Marshal(documentAlias(d))
	}
	return json.Marshal(struct {
		documentAlias
		SSH []SshRule `json:"ssh"`
	}{documentAlias(d), d.Ssh})
}

// AuditScope is traffic whose destinations are to be recorded.
type AuditScope struct {
	Srcs     []string
	DstCidrs []string
	Ports    []PortRange
}

// AuditedNetwork is where a node's own destinations are to be recorded.
type AuditedNetwork struct {
	Prefix netip.Prefix
	// Aven is the only one that records them, or empty for every Aven.
	Aven string
}

// CompileAudit returns what target must record if it is an Aven, and the
// networks in which target's own traffic is recorded by some Aven. The second
// exists to tell the device's user.
func (d *Document) CompileAudit(target Node, all []Node) (record []AuditScope, recorded []AuditedNetwork, err error) {
	if target.Inactive {
		return nil, nil, nil
	}
	for _, grant := range d.Grants {
		if !grant.Audit {
			continue
		}
		selectors := make([]string, len(grant.SourceGroups))
		for i, id := range grant.SourceGroups {
			selectors[i] = "group-id:" + id
		}
		cidrs := make([]string, len(grant.Networks))
		audited := make([]AuditedNetwork, len(grant.Networks))
		for i, network := range grant.Networks {
			prefix, err := netip.ParsePrefix(network)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: invalid destination network", ErrInvalid)
			}
			cidrs[i] = prefix.Masked().String()
			audited[i] = AuditedNetwork{Prefix: prefix.Masked(), Aven: grant.Aven}
		}
		sort.Strings(cidrs)
		for _, selector := range selectors {
			if d.matches(selector, target) {
				recorded = append(recorded, audited...)
				break
			}
		}
		if grant.Aven != "" && grant.Aven != target.Handle {
			continue
		}
		srcs := d.resolveSources(selectors, all)
		if len(srcs) == 0 {
			continue
		}
		ports, err := parsePorts(grant.Ports)
		if err != nil {
			return nil, nil, err
		}
		record = append(record, AuditScope{Srcs: srcs, DstCidrs: cidrs, Ports: ports})
	}
	return record, recorded, nil
}
