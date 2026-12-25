// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package policy parses and compiles Karst access-control policy (PLAN.md
// §4.3) into the per-node packet filter shipped in the netmap.
//
// The document is Tailscale-compatible in shape so the concepts transfer:
// `groups` name sets of users, `tagOwners` say who may apply a tag, and `acls`
// grant traffic from a set of sources to a set of destination ports.
//
// # The server distributes policy, it does not enforce it
//
// §4.3: "The control server is a distributor of policy, not an enforcement
// point — a compromised server can misroute but cannot read traffic." So the
// output of this package is a *filter*, evaluated by the Rust datapath on both
// ingress and egress. Compiling per node rather than shipping the whole policy
// is what keeps one node from learning the shape of the rest of the network.
//
// # Default deny
//
// A policy with no matching rule denies. That is not a configuration choice; a
// filter that failed open would make a policy typo indistinguishable from an
// intentional grant, and the mistake would be invisible until someone looked
// for it.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Wildcard matches any source, destination or port.
const Wildcard = "*"

var (
	ErrParse   = errors.New("policy: cannot parse")
	ErrInvalid = errors.New("policy: invalid")
)

// Document is a policy as written.
type Document struct {
	// Grants use stable account group IDs, resolved against current membership.
	Grants []Grant `json:"grants,omitempty"`
	// GroupBindings explicitly migrate legacy policy names to registry groups.
	GroupBindings map[string]string `json:"groupBindings,omitempty"`
	// Groups maps "group:name" to a list of user identifiers.
	Groups map[string][]string `json:"groups,omitempty"`
	// TagOwners maps "tag:name" to the groups or users allowed to apply it.
	// Not consulted when compiling a filter — it governs who may *assign* a
	// tag, which is an admission-time check, not a packet-time one.
	TagOwners map[string][]string `json:"tagOwners,omitempty"`
	// ACLs are evaluated in order, though order does not currently matter:
	// every rule is an accept and there is no deny form, so the result is the
	// union. A deny form would make ordering significant and is deliberately
	// absent until someone needs it.
	ACLs []Rule `json:"acls,omitempty"`
	// Ssh is a second, independent admission gate for interactive SSH access
	// (TCP/22): a connection must be permitted by both ACLs and Ssh to reach
	// port 22 on a node (plans/phase-6/07-acl-gated-ssh.md §3.1). Nil (the
	// "ssh" key absent) leaves SSH reachability governed by ACLs alone,
	// unaffected by this gate — the pre-existing behavior exactly. A non-nil
	// but empty Ssh denies all SSH beyond what ACLs grant. Like ACLs, only
	// "accept" rules exist.
	Ssh []SshRule `json:"ssh,omitempty"`
}

// Rule is one accept entry.
type Rule struct {
	Action string   `json:"action"`
	Src    []string `json:"src"`
	Dst    []string `json:"dst"`
}

// SshRule is one accept entry gating interactive SSH access to a
// destination, independent of ACLs' general reachability grants. Dst
// selectors name nodes/tags/groups the same way ACLs' selectors do, but
// carry no port: SSH gating is always port 22 (§3.3).
type SshRule struct {
	Action string   `json:"action"`
	Src    []string `json:"src"`
	Dst    []string `json:"dst"`
}

// Node is what the compiler needs to know about a peer to decide whether a
// rule applies to it.
type Node struct {
	// Handle is the node's stable identifier and the value used in the filter.
	Handle   string
	Inactive bool
	GroupIDs []string
	// User owns the node, e.g. "alice@example.com". Empty for a tagged node,
	// which by convention has no user.
	User string
	// Tags applied to the node, each "tag:name".
	Tags []string
	// Addresses the node owns, as CIDR.
	Addresses []string
}

// Parse reads a policy document.
//
// The input is JSON. HuJSON — the commented, trailing-comma-tolerant superset
// §4.3 specifies — standardizes to JSON, so accepting it is a preprocessing
// step in front of this rather than a change here.
func Parse(data []byte) (*Document, error) {
	var d Document
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrParse, err)
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return &d, nil
}

// ErrorLocation returns the best editor location for a parse error. JSON's
// SyntaxError offset is byte-based and one-indexed; editors need a line and
// column. Semantic validation has no source span yet, so it is anchored at the
// start of the document rather than pretending to know a precise location.
func ErrorLocation(data []byte, err error) (line, column int) {
	var syntax *json.SyntaxError
	if !errors.As(err, &syntax) || syntax.Offset <= 0 {
		return 1, 1
	}
	line, column = 1, 1
	for _, b := range data[:min(int(syntax.Offset)-1, len(data))] {
		if b == '\n' {
			line, column = line+1, 1
		} else {
			column++
		}
	}
	return line, column
}

// Validate checks the document for the mistakes that would otherwise compile
// into a silently wrong filter.
func (d *Document) Validate() error {
	if err := d.validateGrants(); err != nil {
		return err
	}
	for name := range d.Groups {
		if !strings.HasPrefix(name, "group:") {
			return fmt.Errorf("%w: group %q must be named group:something", ErrInvalid, name)
		}
	}
	for name, owners := range d.TagOwners {
		if !strings.HasPrefix(name, "tag:") {
			return fmt.Errorf("%w: tag %q must be named tag:something", ErrInvalid, name)
		}
		if len(owners) == 0 {
			// A tag nobody owns can never be applied, so every rule mentioning
			// it is dead. Silently compiling to nothing is the failure mode
			// this catches.
			return fmt.Errorf("%w: tag %q has no owners", ErrInvalid, name)
		}
	}
	for i, r := range d.packetRules() {
		if r.Action != "accept" {
			return fmt.Errorf("%w: acl %d has action %q; only \"accept\" exists",
				ErrInvalid, i, r.Action)
		}
		if len(r.Src) == 0 || len(r.Dst) == 0 {
			return fmt.Errorf("%w: acl %d has an empty src or dst", ErrInvalid, i)
		}
		for _, dst := range r.Dst {
			if _, _, err := splitDst(dst); err != nil {
				return fmt.Errorf("%w: acl %d: %v", ErrInvalid, i, err)
			}
		}
		for _, src := range r.Src {
			if strings.HasPrefix(src, "group:") {
				if _, ok := d.Groups[src]; !ok {
					// A typo in a group name would otherwise match nothing and
					// compile to an empty filter — a policy that looks right
					// and grants nothing.
					return fmt.Errorf("%w: acl %d references undefined %s", ErrInvalid, i, src)
				}
			}
		}
	}
	for i, r := range d.sshRules() {
		if r.Action != "accept" {
			return fmt.Errorf("%w: ssh %d has action %q; only \"accept\" exists",
				ErrInvalid, i, r.Action)
		}
		if len(r.Src) == 0 || len(r.Dst) == 0 {
			return fmt.Errorf("%w: ssh %d has an empty src or dst", ErrInvalid, i)
		}
		for _, dst := range r.Dst {
			if err := validateSshDst(dst); err != nil {
				return fmt.Errorf("%w: ssh %d: %v", ErrInvalid, i, err)
			}
		}
		for _, src := range r.Src {
			if strings.HasPrefix(src, "group:") {
				if _, ok := d.Groups[src]; !ok {
					return fmt.Errorf("%w: ssh %d references undefined %s", ErrInvalid, i, src)
				}
			}
		}
	}
	return nil
}

// validateSshDst rejects an "ssh" destination that carries a trailing port
// specification, e.g. "tag:prod:22" copied from an "acls" entry. SSH gating
// is always port 22 (§3.3), so a port suffix here is almost certainly a
// mistake, and it gets a precise rejection naming that design rather than a
// confusing "selector not found" once compiled.
func validateSshDst(dst string) error {
	if i := strings.LastIndex(dst, ":"); i >= 0 && looksLikePortSpec(dst[i+1:]) {
		return fmt.Errorf("destination %q must not specify a port; ssh rules are "+
			"always port 22 and never take a port suffix", dst)
	}
	return nil
}

// splitDst separates "tag:prod:22,443" into its selector and its ports.
//
// The selector may itself contain colons, which is why this splits from the
// right rather than the left: "tag:prod:22" is the tag "tag:prod" on port 22,
// not the tag "tag" on "prod:22".
func splitDst(dst string) (selector string, ports []PortRange, err error) {
	i := strings.LastIndex(dst, ":")
	if i < 0 {
		return "", nil, fmt.Errorf("destination %q has no port specification", dst)
	}
	selector, portSpec := dst[:i], dst[i+1:]
	if selector == "" {
		return "", nil, fmt.Errorf("destination %q has an empty selector", dst)
	}
	// Distinguish "the ports are malformed" from "there are no ports at all".
	// Splitting from the right means a destination written without ports, like
	// "tag:prod", silently becomes the selector "tag" with the port "prod" —
	// which does fail, but with an error pointing at integer parsing rather
	// than at the missing port specification the author actually forgot.
	if !looksLikePortSpec(portSpec) {
		return "", nil, fmt.Errorf("destination %q has no port specification "+
			"(expected something like %q)", dst, dst+":22")
	}
	ports, err = parsePorts(portSpec)
	if err != nil {
		return "", nil, fmt.Errorf("destination %q: %w", dst, err)
	}
	return selector, ports, nil
}

// looksLikePortSpec reports whether s could be a port specification at all.
func looksLikePortSpec(s string) bool {
	if s == Wildcard {
		return true
	}
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && r != ',' && r != '-' && r != ' ' {
			return false
		}
	}
	return true
}

// PortRange is an inclusive range. A single port is a range of one.
type PortRange struct {
	First uint16 `json:"first"`
	Last  uint16 `json:"last"`
}

// AllPorts is the range a "*" port specification compiles to.
var AllPorts = PortRange{First: 0, Last: 65535}

func parsePorts(spec string) ([]PortRange, error) {
	if spec == Wildcard {
		return []PortRange{AllPorts}, nil
	}
	var out []PortRange
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, errors.New("empty port in list")
		}
		lo, hi, isRange := strings.Cut(part, "-")
		first, err := strconv.ParseUint(lo, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("port %q: %w", lo, err)
		}
		last := first
		if isRange {
			last, err = strconv.ParseUint(hi, 10, 16)
			if err != nil {
				return nil, fmt.Errorf("port %q: %w", hi, err)
			}
			if last < first {
				return nil, fmt.Errorf("port range %q is inverted", part)
			}
		}
		out = append(out, PortRange{First: uint16(first), Last: uint16(last)})
	}
	return out, nil
}

// FilterRule is one compiled rule in a node's packet filter: traffic from any
// of Srcs to this node is permitted on Ports.
type FilterRule struct {
	// Srcs are node handles, or "*".
	Srcs []string `json:"srcs"`
	// Nonempty DstCidrs require BOTH the source and forwarded destination to
	// match; these rules never authorize local machine services.
	DstCidrs []string    `json:"dst_cidrs,omitempty"`
	Ports    []PortRange `json:"ports"`
	// Provenance is retained for server-side explanation and deliberately is
	// not serialized into the node packet-filter contract.
	Provenance Provenance `json:"-"`
}

// Provenance identifies the policy source that emitted a compiled rule. Rule
// numbers are one-based because they are shown directly to people.
type Provenance struct {
	Rule            int
	SourceTerm      string
	DestinationTerm string
	// Aven is the only one that forwards this rule's networks, or empty for
	// every Aven. Set on egress rules: a sender's own filter does not enforce
	// it, the Aven's does.
	Aven string
}

// Filter is what a single node is shipped.
//
// It describes only what may reach *that* node. A node learns nothing about
// rules that do not involve it, which is the point of compiling per node.
type Filter struct {
	Node  string       `json:"node"`
	Rules []FilterRule `json:"rules"`
}

// Compile produces the packet filter for one node.
//
// `all` is every node in the network, needed to resolve group and tag
// selectors on the source side into concrete handles.
func (d *Document) Compile(target Node, all []Node) (*Filter, error) {
	f := &Filter{Node: target.Handle}

	for i, rule := range d.packetRules() {
		for _, dst := range rule.Dst {
			selector, ports, err := splitDst(dst)
			if err != nil {
				return nil, fmt.Errorf("%w: acl %d: %v", ErrInvalid, i, err)
			}
			if !d.matches(selector, target) {
				continue // this rule does not describe traffic to this node
			}

			srcs := d.resolveSources(rule.Src, all)
			if len(srcs) == 0 {
				// A rule whose sources resolve to nobody grants nothing. Not an
				// error — a group can legitimately be empty today — but it must
				// not produce a rule with an empty source list, which a
				// permissive evaluator might read as "any".
				continue
			}
			f.Rules = append(f.Rules, FilterRule{Srcs: srcs, Ports: ports, Provenance: Provenance{Rule: i + 1, SourceTerm: strings.Join(rule.Src, ","), DestinationTerm: selector}})
		}
	}

	for _, grant := range d.Grants {
		if target.Inactive || grant.Aven != target.Handle || grant.Aven == "" {
			continue
		}
		var selectors []string
		for _, id := range grant.SourceGroups {
			selectors = append(selectors, "group-id:"+id)
		}
		srcs := d.resolveSources(selectors, all)
		if len(srcs) == 0 {
			continue
		}
		ports, err := parsePorts(grant.Ports)
		if err != nil {
			return nil, err
		}
		var prefixes []string
		for _, network := range grant.Networks {
			prefix, err := netip.ParsePrefix(network)
			if err != nil {
				return nil, err
			}
			prefixes = append(prefixes, prefix.Masked().String())
		}
		sort.Strings(prefixes)
		f.Rules = append(f.Rules, FilterRule{Srcs: srcs, DstCidrs: prefixes, Ports: ports})
	}
	f.Rules = normalize(f.Rules)
	return f, nil
}

// CompileSSH produces the SSH-gate filter for one node: an independent,
// second admission check for TCP/22, never merged with the general ingress
// Filter (§3.1). A nil Ssh (the "ssh" key absent from the document) compiles
// to a nil *Filter — "no additional gate", SSH governed by ACLs alone. A
// non-nil but empty Ssh compiles to a non-nil, empty *Filter — deny all SSH
// beyond ACLs. This mirrors the nil-vs-empty distinction compileFilter
// already threads for "no policy loaded at all".
func (d *Document) CompileSSH(target Node, all []Node) (*Filter, error) {
	if d.Ssh == nil && !d.hasSSHGrants() {
		return nil, nil
	}

	f := &Filter{Node: target.Handle}
	for i, rule := range d.sshRules() {
		for _, dst := range rule.Dst {
			if !d.matches(dst, target) {
				continue // this rule does not grant ssh access to this node
			}

			srcs := d.resolveSources(rule.Src, all)
			if len(srcs) == 0 {
				continue // resolves to nobody, grants nothing
			}
			f.Rules = append(f.Rules, FilterRule{
				Srcs:  srcs,
				Ports: []PortRange{{First: 22, Last: 22}},
				Provenance: Provenance{
					Rule:            i + 1,
					SourceTerm:      strings.Join(rule.Src, ","),
					DestinationTerm: dst,
				},
			})
		}
	}

	f.Rules = normalize(f.Rules)
	return f, nil
}

// EgressRule is one compiled rule in a node's *outbound* filter: traffic from
// this node to any of Dsts, or into any of DstCidrs, is permitted on Ports.
//
// A rule from one "dst" selector populates exactly one of the two: a selector
// that parses as a network names DstCidrs and is never resolved against node
// identity (a routed subnet has no node of its own to be a Dsts entry), and
// every other selector still resolves through Dsts exactly as before.
type EgressRule struct {
	// Dsts are node handles, or "*".
	Dsts []string `json:"dsts,omitempty"`
	// DstCidrs are destination networks granted directly, in canonical CIDR
	// form. Matched by a packet's real destination address, independent of
	// which peer or gateway carries it — see karst_control.proto's
	// KarstEgressRule.dst_cidrs.
	DstCidrs   []string    `json:"dst_cidrs,omitempty"`
	Ports      []PortRange `json:"ports"`
	Provenance Provenance  `json:"-"`
}

// EgressFilter is what a node is shipped for the traffic it originates.
//
// It is the mirror of Filter, compiled from the same document: Filter answers
// "who may reach me", this answers "whom may I reach". Both are needed for
// §4.3's "enforced on both ends", and neither is derivable from the other —
// Karst's ACLs are unidirectional grants, so a node's inbound rules say nothing
// about what it may send.
//
// # Why enforce at the sender at all
//
// The receiver's check is the one that provides the security property: a
// compromised sender will ignore its own filter, and the receiver's ingress
// check is what stops it. Enforcing on egress buys two other things. A denied
// flow fails locally and immediately, rather than being silently dropped after
// a round trip — the difference between a diagnosable error and a black hole.
// And traffic that policy forbids never reaches a peer's crypto at all, so a
// misconfigured node cannot spend a peer's CPU discovering that.
type EgressFilter struct {
	Node  string       `json:"node"`
	Rules []EgressRule `json:"rules"`
}

// CompileEgress produces the outbound packet filter for one node.
//
// The structure mirrors Compile with the two sides swapped: there, a rule
// applies if its *destination* selector describes the target and the sources
// are resolved; here, a rule applies if the target is among its *sources* and
// the destinations are resolved.
func (d *Document) CompileEgress(target Node, all []Node) (*EgressFilter, error) {
	f := &EgressFilter{Node: target.Handle}

	for i, rule := range d.packetRules() {
		sourceTerm := d.matchingSource(rule.Src, target)
		if sourceTerm == "" {
			continue // this rule does not describe traffic from this node
		}
		for _, dst := range rule.Dst {
			selector, ports, err := splitDst(dst)
			if err != nil {
				return nil, fmt.Errorf("%w: acl %d: %v", ErrInvalid, i, err)
			}
			if cidr, ok := parseCIDRSelector(selector); ok {
				f.Rules = append(f.Rules, EgressRule{DstCidrs: []string{cidr}, Ports: ports, Provenance: Provenance{Rule: i + 1, SourceTerm: sourceTerm, DestinationTerm: selector, Aven: d.ruleAven(i)}})
				continue
			}
			dsts := d.resolveSources([]string{selector}, all)
			if len(dsts) == 0 {
				// Resolving to nobody grants nothing. Not an error — a group can
				// legitimately be empty today — but it must not become a rule
				// with an empty destination list, which a permissive evaluator
				// might read as "any".
				continue
			}
			f.Rules = append(f.Rules, EgressRule{Dsts: dsts, Ports: ports, Provenance: Provenance{Rule: i + 1, SourceTerm: sourceTerm, DestinationTerm: selector}})
		}
	}

	f.Rules = normalizeEgress(f.Rules)
	return f, nil
}

func (d *Document) matchingSource(selectors []string, n Node) string {
	for _, selector := range selectors {
		if d.matches(selector, n) {
			return selector
		}
	}
	return ""
}

// Permits reports whether the egress filter allows traffic to dst on port.
//
// Default deny, for the same reason Filter.Permits is: a policy typo must
// remove access rather than grant it.
//
// dst is either a node handle (matched against Dsts, as always) or an IP
// address (matched against DstCidrs) — whichever it parses as. A caller
// checking reachability to a routed subnet passes an address; one checking
// reachability to a peer passes its handle. The two never collide: a real
// node handle is never valid IP-address syntax.
func (f *EgressFilter) Permits(dst string, port uint16) bool {
	dstAddr, addrErr := netip.ParseAddr(dst)
	isAddr := addrErr == nil
	for _, r := range f.Rules {
		matched := false
		for _, s := range r.Dsts {
			if s == Wildcard || s == dst {
				matched = true
				break
			}
		}
		if !matched && isAddr {
			for _, cidr := range r.DstCidrs {
				if prefix, err := netip.ParsePrefix(cidr); err == nil && prefix.Contains(dstAddr) {
					matched = true
					break
				}
			}
		}
		if !matched {
			continue
		}
		for _, p := range r.Ports {
			if port >= p.First && port <= p.Last {
				return true
			}
		}
	}
	return false
}

// normalizeEgress is normalize for the outbound direction, and exists for the
// same reason: without a stable order, map iteration would make every
// recompilation look like a change and defeat the netmap's version hash.
func normalizeEgress(rules []EgressRule) []EgressRule {
	for i := range rules {
		sort.Slice(rules[i].Ports, func(a, b int) bool {
			if rules[i].Ports[a].First != rules[i].Ports[b].First {
				return rules[i].Ports[a].First < rules[i].Ports[b].First
			}
			return rules[i].Ports[a].Last < rules[i].Ports[b].Last
		})
	}
	sort.Slice(rules, func(a, b int) bool {
		key := func(r EgressRule) string {
			return strings.Join(r.Dsts, ",") + "\x00" + strings.Join(r.DstCidrs, ",")
		}
		if ka, kb := key(rules[a]), key(rules[b]); ka != kb {
			return ka < kb
		}
		return rules[a].Ports[0].First < rules[b].Ports[0].First
	})
	return rules
}

// parseCIDRSelector reports whether a "dst" selector names a network
// directly, as an alternative to resolving it against a node's identity — the
// only way a policy can grant reachability to a routed subnet, which has no
// node of its own to match. Only an explicit "address/prefix-length" is
// recognized, never a bare address: splitDst separates a selector from its
// trailing port at the *last* colon, and a bare IPv6 address is itself
// colon-separated — "fd00::5:22" cannot be told apart from the complete,
// valid address "fd00::5:22" by that rule alone. Requiring the "/" makes
// every such selector self-delimiting, for both address families, and the
// result is masked to its canonical form (the same convention `route.Network`
// already uses server-side, and karstd's own `Prefix` uses client-side).
func parseCIDRSelector(selector string) (string, bool) {
	if !strings.Contains(selector, "/") {
		return "", false
	}
	prefix, err := netip.ParsePrefix(selector)
	if err != nil {
		return "", false
	}
	return prefix.Masked().String(), true
}

// matches reports whether a selector describes the given node.
//
// A CIDR selector (see parseCIDRSelector) never reaches this function on the
// egress side — CompileEgress recognizes and routes it to DstCidrs before
// resolution — and on the ingress side (Compile) it safely falls through to
// the default "bare handle" case below and matches no real node, which is
// correct: a routed subnet is never the target of inbound traffic to *this*
// node, only ever a destination this node's own egress may reach.
func (d *Document) matches(selector string, n Node) bool {
	if n.Inactive {
		return false
	}
	switch {
	case selector == Wildcard:
		return true
	case strings.HasPrefix(selector, "tag:"):
		for _, t := range n.Tags {
			if t == selector {
				return true
			}
		}
		return false
	case strings.HasPrefix(selector, "group-id:"):
		return contains(n.GroupIDs, strings.TrimPrefix(selector, "group-id:"))
	case strings.HasPrefix(selector, "group:"):
		if id, bound := d.GroupBindings[selector]; bound {
			return contains(n.GroupIDs, id)
		}
		// A tagged node has no user, so it is never a member of a group. This
		// is deliberate and matches Tailscale: tags replace user ownership
		// rather than adding to it, so that a server's access does not follow
		// the person who happened to enroll it.
		if n.User == "" {
			return false
		}
		for _, member := range d.Groups[selector] {
			if member == n.User {
				return true
			}
		}
		return false
	default:
		// A bare user identifier, or the node's own handle.
		return selector == n.User || selector == n.Handle
	}
}

// resolveSources turns selectors into the concrete node handles they name.
func (d *Document) resolveSources(selectors []string, all []Node) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, sel := range selectors {
		if sel == Wildcard {
			return []string{Wildcard}
		}
		for _, n := range all {
			if !d.matches(sel, n) {
				continue
			}
			if _, dup := seen[n.Handle]; dup {
				continue
			}
			seen[n.Handle] = struct{}{}
			out = append(out, n.Handle)
		}
	}
	sort.Strings(out)
	return out
}

// normalize sorts and deduplicates so that an unchanged policy compiles to a
// byte-identical filter. Without it, map iteration order would make every
// recompilation look like a change and defeat the netmap's version hash.
func normalize(rules []FilterRule) []FilterRule {
	for i := range rules {
		sort.Slice(rules[i].Ports, func(a, b int) bool {
			if rules[i].Ports[a].First != rules[i].Ports[b].First {
				return rules[i].Ports[a].First < rules[i].Ports[b].First
			}
			return rules[i].Ports[a].Last < rules[i].Ports[b].Last
		})
	}
	sort.Slice(rules, func(a, b int) bool {
		if s := strings.Join(rules[a].Srcs, ","); s != strings.Join(rules[b].Srcs, ",") {
			return s < strings.Join(rules[b].Srcs, ",")
		}
		if aCIDRs, bCIDRs := strings.Join(rules[a].DstCidrs, ","), strings.Join(rules[b].DstCidrs, ","); aCIDRs != bCIDRs {
			return aCIDRs < bCIDRs
		}
		return rules[a].Ports[0].First < rules[b].Ports[0].First
	})
	return rules
}

// Permits reports whether the filter allows traffic from src on port.
//
// This is the reference evaluator. The Rust datapath enforces the same rules;
// this exists so policy can be tested server-side and so `karst policy test`
// (§4.3) has something to run against.
func (f *Filter) Permits(src string, port uint16) bool {
	return f.permits(src, port, netip.Addr{}, false)
}

// PermitsForward checks a packet classified as forwarded rather than local delivery.
func (f *Filter) PermitsForward(src string, destination netip.Addr, port uint16) bool {
	return f.permits(src, port, destination, true)
}

func (f *Filter) permits(src string, port uint16, destination netip.Addr, forwarded bool) bool {
	for _, r := range f.Rules {
		if len(r.DstCidrs) != 0 {
			matched := false
			if forwarded && destination.IsValid() {
				for _, cidr := range r.DstCidrs {
					prefix, err := netip.ParsePrefix(cidr)
					if err == nil && prefix.Contains(destination) {
						matched = true
						break
					}
				}
			}
			if !matched {
				continue
			}
		}
		matched := false
		for _, s := range r.Srcs {
			if s == Wildcard || s == src {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		for _, p := range r.Ports {
			if port >= p.First && port <= p.Last {
				return true
			}
		}
	}
	// Default deny. A filter with no matching rule denies, so a policy typo
	// removes access rather than granting it.
	return false
}
