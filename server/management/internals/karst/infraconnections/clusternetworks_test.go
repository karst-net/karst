// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"context"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func kubeadmConfig(networking string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kubeadm-config"},
		Data:       map[string]string{"ClusterConfiguration": "apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\nnetworking:\n" + networking},
	}
}

func node(name string, cidrs ...string) *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: corev1.NodeSpec{PodCIDRs: cidrs}}
}

// networksString renders the result as "kind cidr (source)" lines, for
// comparing whole results at once.
func networksString(n *ClusterNetworks) string {
	var lines []string
	for _, net := range n.Networks {
		lines = append(lines, fmt.Sprintf("%s %s (%s)", net.Kind, net.CIDR, net.Source))
	}
	return strings.Join(lines, "\n")
}

func TestClusterNetworks_PreferServiceCIDRObjectsAndKubeadmPodSubnet(t *testing.T) {
	client := fake.NewClientset(
		&networkingv1.ServiceCIDR{ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"}, Spec: networkingv1.ServiceCIDRSpec{CIDRs: []string{"10.96.0.0/12", "fd00:10:96::/112"}}},
		kubeadmConfig("  podSubnet: 10.244.0.0/16,fd00:10:244::/56\n  serviceSubnet: 10.200.0.0/16\n"),
		node("a", "10.9.9.0/24"),
	)
	got, err := discoverClusterNetworks(context.Background(), client)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	want := "service 10.96.0.0/12 (ServiceCIDR)\nservice fd00:10:96::/112 (ServiceCIDR)\n" +
		"pod 10.244.0.0/16 (kubeadm ClusterConfiguration)\npod fd00:10:244::/56 (kubeadm ClusterConfiguration)"
	if s := networksString(got); s != want {
		t.Fatalf("got\n%s\nwant\n%s", s, want)
	}
	if len(got.Notes) != 0 {
		t.Fatalf("notes = %v, want none", got.Notes)
	}
}

func TestClusterNetworks_FallBackToKubeadmServiceSubnetAndKubeProxy(t *testing.T) {
	client := fake.NewClientset(
		kubeadmConfig("  serviceSubnet: 10.96.0.0/12\n"),
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-proxy"},
			Data:       map[string]string{"config.conf": "apiVersion: kubeproxy.config.k8s.io/v1alpha1\nkind: KubeProxyConfiguration\nclusterCIDR: 10.42.0.0/16\n"},
		},
	)
	got, err := discoverClusterNetworks(context.Background(), client)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	want := "service 10.96.0.0/12 (kubeadm ClusterConfiguration)\npod 10.42.0.0/16 (kube-proxy clusterCIDR)"
	if s := networksString(got); s != want {
		t.Fatalf("got\n%s\nwant\n%s", s, want)
	}
}

// The nodes' own ranges are merged exactly, never widened, and flagged as
// approximate.
func TestClusterNetworks_MergeNodePodRangesWithoutWidening(t *testing.T) {
	client := fake.NewClientset(
		node("a", "10.244.0.0/24"),
		node("b", "10.244.1.0/24"),
		node("c", "10.244.3.0/24"),
	)
	got, err := discoverClusterNetworks(context.Background(), client)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	want := "pod 10.244.0.0/23 (node pod ranges)\npod 10.244.3.0/24 (node pod ranges)"
	if s := networksString(got); s != want {
		t.Fatalf("got\n%s\nwant\n%s", s, want)
	}
	if len(got.Notes) != 2 || !strings.Contains(got.Notes[0], "Service address ranges weren't found") || !strings.Contains(got.Notes[1], "node added later") {
		t.Fatalf("notes = %q", got.Notes)
	}
}

// A source the credential may not read is skipped with a note; it is not an
// error.
func TestClusterNetworks_AForbiddenSourceIsANoteNotAnError(t *testing.T) {
	client := fake.NewClientset()
	forbidden := func(resource string) k8stesting.ReactionFunc {
		return func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, k8serrors.NewForbidden(schema.GroupResource{Resource: resource}, "", fmt.Errorf("RBAC"))
		}
	}
	client.PrependReactor("list", "nodes", forbidden("nodes"))
	client.PrependReactor("list", "servicecidrs", forbidden("servicecidrs"))
	client.PrependReactor("get", "configmaps", forbidden("configmaps"))

	got, err := discoverClusterNetworks(context.Background(), client)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(got.Networks) != 0 || len(got.Notes) != 2 || !strings.Contains(got.Notes[1], "may not list nodes") {
		t.Fatalf("got %+v", got)
	}
}

// A cluster that can't be reached at all is an error, not an empty result.
func TestClusterNetworks_AnUnreachableClusterIsAnError(t *testing.T) {
	client := fake.NewClientset()
	client.PrependReactor("get", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, fmt.Errorf("dial tcp: connection refused")
	})
	if _, err := discoverClusterNetworks(context.Background(), client); err == nil {
		t.Fatal("got nil error for an unreachable cluster")
	}
}

func TestMergeExact(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"10.0.0.0/24 10.0.1.0/24 10.0.2.0/24 10.0.3.0/24", "10.0.0.0/22"},
		{"10.0.0.0/24 10.0.0.128/25", "10.0.0.0/24"},
		{"10.0.1.0/24 10.0.2.0/24", "10.0.1.0/24 10.0.2.0/24"},
		{"10.0.0.0/24 10.200.0.0/24", "10.0.0.0/24 10.200.0.0/24"},
		{"fd00::/64 fd00:0:0:1::/64", "fd00::/63"},
	} {
		var got []string
		for _, p := range mergeExact(normalizeCIDRs(strings.Fields(tc.in))) {
			got = append(got, p.String())
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("mergeExact(%s) = %v, want %s", tc.in, got, tc.want)
		}
	}
}
