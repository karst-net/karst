// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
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

// NamedResolver is a resolver an administrator marked as their own, whose
// query names an Aven may record (ADR-0082 §2). Groups are the distribution
// groups of its nameserver group: the nodes that send it their queries.
type NamedResolver struct {
	Addr   netip.AddrPort
	Groups []string
}

// RecordedResolver is a resolver to which a node's query names may be recorded,
// behind the audited network that covers it.
type RecordedResolver struct {
	Addr netip.AddrPort
	// Prefix is the audited network the resolver lies in.
	Prefix netip.Prefix
	// Aven is the only one that records them, or empty for every Aven.
	Aven string
}

// CompileDNSAudit returns the resolvers whose query names target must record
// if it is an Aven, and the resolvers to which target's own query names may be
// recorded, so that its user can be told. A resolver counts only inside an
// audited grant network that is not a default route, on a port the grant
// covers, and only for sources that both the grant names and the resolver's
// nameserver group serves. Names travelling through an exit are never recorded.
func (d *Document) CompileDNSAudit(target Node, all []Node, resolvers []NamedResolver) (record []AuditScope, recorded []RecordedResolver, err error) {
	if target.Inactive || len(resolvers) == 0 {
		return nil, nil, nil
	}
	for _, grant := range d.Grants {
		if !grant.Audit {
			continue
		}
		ports, err := parsePorts(grant.Ports)
		if err != nil {
			return nil, nil, err
		}
		selectors := make([]string, len(grant.SourceGroups))
		for i, id := range grant.SourceGroups {
			selectors[i] = "group-id:" + id
		}
		targetIsSource := false
		for _, selector := range selectors {
			if d.matches(selector, target) {
				targetIsSource = true
				break
			}
		}
		srcs := d.resolveSources(selectors, all)
		for _, network := range grant.Networks {
			prefix, err := netip.ParsePrefix(network)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: invalid destination network", ErrInvalid)
			}
			prefix = prefix.Masked()
			if prefix.Bits() == 0 {
				continue
			}
			for _, resolver := range resolvers {
				addr := resolver.Addr.Addr().Unmap()
				if !prefix.Contains(addr) || !portCovered(ports, resolver.Addr.Port()) {
					continue
				}
				if targetIsSource && inAnyGroup(target, resolver.Groups) {
					recorded = append(recorded, RecordedResolver{Addr: netip.AddrPortFrom(addr, resolver.Addr.Port()), Prefix: prefix, Aven: grant.Aven})
				}
				if grant.Aven != "" && grant.Aven != target.Handle {
					continue
				}
				users := resolverSources(srcs, all, resolver.Groups)
				if len(users) == 0 {
					continue
				}
				port := resolver.Addr.Port()
				record = append(record, AuditScope{
					Srcs:     users,
					DstCidrs: []string{netip.PrefixFrom(addr, addr.BitLen()).String()},
					Ports:    []PortRange{{First: port, Last: port}},
				})
			}
		}
	}
	return record, recorded, nil
}

func portCovered(ports []PortRange, port uint16) bool {
	for _, r := range ports {
		if r.First <= port && port <= r.Last {
			return true
		}
	}
	return false
}

func inAnyGroup(n Node, groups []string) bool {
	for _, id := range groups {
		if contains(n.GroupIDs, id) {
			return true
		}
	}
	return false
}

// resolverSources narrows a grant's sources to the nodes that use the
// resolver. A wildcard source becomes every node the resolver serves.
func resolverSources(srcs []string, all []Node, groups []string) []string {
	wildcard := len(srcs) == 1 && srcs[0] == Wildcard
	var out []string
	for _, n := range all {
		if n.Inactive || !inAnyGroup(n, groups) {
			continue
		}
		if wildcard || contains(srcs, n.Handle) {
			out = append(out, n.Handle)
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}
