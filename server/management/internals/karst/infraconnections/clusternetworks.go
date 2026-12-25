// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"
)

// Cluster network kinds.
const (
	ClusterNetworkPod     = "pod"
	ClusterNetworkService = "service"
)

// ClusterNetwork is one address range a Kubernetes cluster uses for pods or
// Services, and where it was read from.
type ClusterNetwork struct {
	CIDR   string `json:"cidr"`
	Kind   string `json:"kind"`
	Source string `json:"source"`
}

// ClusterNetworks is what KubernetesNetworks found: the ranges an aven in
// the cluster would offer as subnets so clients can reach pods and Services,
// plus a note for each kind it couldn't determine, or determined only
// approximately.
type ClusterNetworks struct {
	Networks []ClusterNetwork `json:"networks"`
	Notes    []string         `json:"notes,omitempty"`
}

// KubernetesNetworks reads a Kubernetes connection's pod and Service address
// ranges, for prefilling an aven's subnets (ADR-0071). Kubernetes has no one
// API for either, so each is read from the most authoritative source the
// credential can see:
//
//   - Service ranges: ServiceCIDR objects (networking.k8s.io, Kubernetes
//     1.33+), else kubeadm's ClusterConfiguration (kube-system/kubeadm-config).
//   - Pod ranges: kubeadm's ClusterConfiguration, else kube-proxy's
//     clusterCIDR (kube-system/kube-proxy), else the nodes' own podCIDRs,
//     merged exactly -- never widened, since every range offered is
//     reachable by the aven's permitted groups.
//
// A source the credential may not read, or that doesn't exist, is skipped;
// only a failure to reach the cluster at all is an error. The result is a
// suggestion for an administrator to review, never applied by itself.
func (s *Store) KubernetesNetworks(ctx context.Context, id string) (*ClusterNetworks, error) {
	record, err := s.get(ctx, id)
	if err != nil {
		return nil, err
	}
	if record.Type != TypeKubernetes {
		return nil, fmt.Errorf("%w: cluster networks are only read from a Kubernetes connection", ErrInvalid)
	}
	clientset, err := kubernetesClient(record.Secret, s.egress)
	if err != nil {
		return nil, fmt.Errorf("kubernetes: configure client: %w", err)
	}
	networks, err := discoverClusterNetworks(ctx, clientset)
	if err != nil {
		return nil, kubernetesError("read cluster networks", err)
	}
	return networks, nil
}

// skippable is an error that means "this source isn't available to this
// credential", not "the cluster is unreachable".
func skippable(err error) bool {
	return k8serrors.IsForbidden(err) || k8serrors.IsNotFound(err) || k8serrors.IsUnauthorized(err) ||
		k8serrors.IsMethodNotSupported(err)
}

func discoverClusterNetworks(ctx context.Context, client kubernetes.Interface) (*ClusterNetworks, error) {
	out := &ClusterNetworks{Networks: []ClusterNetwork{}}
	kubeadm, err := readKubeadmNetworking(ctx, client)
	if err != nil {
		return nil, err
	}

	services, source, err := serviceCIDRs(ctx, client)
	if err != nil {
		return nil, err
	}
	if len(services) == 0 && kubeadm.ServiceSubnet != "" {
		services, source = splitCIDRs(kubeadm.ServiceSubnet), "kubeadm ClusterConfiguration"
	}
	if len(services) == 0 {
		out.Notes = append(out.Notes, "Service address ranges weren't found: the cluster has no ServiceCIDR objects (Kubernetes 1.33+) and no kubeadm configuration this credential can read. Enter them by hand.")
	}
	for _, p := range services {
		out.Networks = append(out.Networks, ClusterNetwork{CIDR: p.String(), Kind: ClusterNetworkService, Source: source})
	}

	pods, source, note, err := podCIDRs(ctx, client, kubeadm.PodSubnet)
	if err != nil {
		return nil, err
	}
	if note != "" {
		out.Notes = append(out.Notes, note)
	}
	for _, p := range pods {
		out.Networks = append(out.Networks, ClusterNetwork{CIDR: p.String(), Kind: ClusterNetworkPod, Source: source})
	}
	return out, nil
}

// serviceCIDRs reads ServiceCIDR objects: networking.k8s.io/v1, else v1beta1
// (1.31 and 1.32 with the MultiCIDRServiceAllocator gate).
func serviceCIDRs(ctx context.Context, client kubernetes.Interface) ([]netip.Prefix, string, error) {
	var raw []string
	list, err := client.NetworkingV1().ServiceCIDRs().List(ctx, metav1.ListOptions{})
	switch {
	case err == nil:
		for _, item := range list.Items {
			if item.DeletionTimestamp == nil {
				raw = append(raw, item.Spec.CIDRs...)
			}
		}
	case skippable(err):
		beta, betaErr := client.NetworkingV1beta1().ServiceCIDRs().List(ctx, metav1.ListOptions{})
		if betaErr != nil && !skippable(betaErr) {
			return nil, "", fmt.Errorf("kubernetes: list servicecidrs: %w", betaErr)
		}
		if betaErr == nil {
			for _, item := range beta.Items {
				if item.DeletionTimestamp == nil {
					raw = append(raw, item.Spec.CIDRs...)
				}
			}
		}
	default:
		return nil, "", fmt.Errorf("kubernetes: list servicecidrs: %w", err)
	}
	return normalizeCIDRs(raw), "ServiceCIDR", nil
}

// podCIDRs reads the pod ranges from the first source that has any.
func podCIDRs(ctx context.Context, client kubernetes.Interface, kubeadmPodSubnet string) ([]netip.Prefix, string, string, error) {
	if pods := splitCIDRs(kubeadmPodSubnet); len(pods) > 0 {
		return pods, "kubeadm ClusterConfiguration", "", nil
	}
	proxy, err := client.CoreV1().ConfigMaps("kube-system").Get(ctx, "kube-proxy", metav1.GetOptions{})
	switch {
	case err == nil:
		var cfg struct {
			ClusterCIDR string `json:"clusterCIDR"`
		}
		if yaml.Unmarshal([]byte(proxy.Data["config.conf"]), &cfg) == nil {
			if pods := splitCIDRs(cfg.ClusterCIDR); len(pods) > 0 {
				return pods, "kube-proxy clusterCIDR", "", nil
			}
		}
	case !skippable(err):
		return nil, "", "", fmt.Errorf("kubernetes: read kube-proxy configuration: %w", err)
	}

	nodes, err := client.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		if skippable(err) {
			return nil, "", "Pod address ranges weren't found: there is no kubeadm or kube-proxy configuration this credential can read, and it may not list nodes. Enter them by hand.", nil
		}
		return nil, "", "", fmt.Errorf("kubernetes: list nodes: %w", err)
	}
	var raw []string
	for _, node := range nodes.Items {
		raw = append(raw, node.Spec.PodCIDRs...)
		if node.Spec.PodCIDR != "" {
			raw = append(raw, node.Spec.PodCIDR)
		}
	}
	pods := mergeExact(normalizeCIDRs(raw))
	if len(pods) == 0 {
		return nil, "", "Pod address ranges weren't found: the nodes have no pod ranges assigned. The cluster's network plugin may give pods addresses from the node network (as the AWS VPC CNI does); if so, offer that network instead.", nil
	}
	return pods, "node pod ranges", "Pod ranges were read from the nodes' own assignments. A node added later may get a range outside them; check against the cluster's configured pod range.", nil
}

// kubeadmNetworking is the networking section of kubeadm's
// ClusterConfiguration.
type kubeadmNetworking struct {
	PodSubnet     string `json:"podSubnet"`
	ServiceSubnet string `json:"serviceSubnet"`
}

func readKubeadmNetworking(ctx context.Context, client kubernetes.Interface) (kubeadmNetworking, error) {
	var cfg struct {
		Networking kubeadmNetworking `json:"networking"`
	}
	cm, err := client.CoreV1().ConfigMaps("kube-system").Get(ctx, "kubeadm-config", metav1.GetOptions{})
	if err != nil {
		if skippable(err) {
			return cfg.Networking, nil
		}
		return cfg.Networking, fmt.Errorf("kubernetes: read kubeadm configuration: %w", err)
	}
	if yaml.Unmarshal([]byte(cm.Data["ClusterConfiguration"]), &cfg) != nil {
		return kubeadmNetworking{}, nil
	}
	return cfg.Networking, nil
}

// splitCIDRs parses a comma-separated list, as kubeadm and kube-proxy write
// a dual-stack range.
func splitCIDRs(list string) []netip.Prefix {
	if list == "" {
		return nil
	}
	return normalizeCIDRs(strings.Split(list, ","))
}

// normalizeCIDRs parses, masks, sorts and de-duplicates prefixes, dropping
// anything unparseable and any default route -- an aven subnet can't be one.
func normalizeCIDRs(raw []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range raw {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || p.Bits() == 0 {
			continue
		}
		out = append(out, p.Masked())
	}
	slices.SortFunc(out, comparePrefixes)
	return slices.Compact(out)
}

func comparePrefixes(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// mergeExact covers exactly the addresses of prefixes with as few prefixes
// as possible: it drops a prefix inside another and joins two sibling
// halves into their parent, and never adds an address none of them had.
func mergeExact(prefixes []netip.Prefix) []netip.Prefix {
	set := slices.Clone(prefixes)
	for changed := true; changed; {
		changed = false
		slices.SortFunc(set, comparePrefixes)
		var next []netip.Prefix
		for _, p := range set {
			if n := len(next); n > 0 {
				last := next[n-1]
				if last.Contains(p.Addr()) && last.Bits() <= p.Bits() {
					changed = changed || last != p
					continue
				}
				if last.Bits() == p.Bits() && last.Bits() > 0 {
					parent, _ := last.Addr().Prefix(last.Bits() - 1)
					sibling, _ := p.Addr().Prefix(p.Bits() - 1)
					if parent == sibling {
						next[n-1] = parent
						changed = true
						continue
					}
				}
			}
			next = append(next, p)
		}
		set = next
	}
	return set
}
