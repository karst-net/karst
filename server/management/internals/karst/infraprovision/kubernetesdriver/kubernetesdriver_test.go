// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package kubernetesdriver

import (
	"context"
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
)

// fakePods is a hand-rolled, in-memory stand-in for the handful of Pods
// calls this driver makes -- satisfies podsAPI, so tests never need a real
// cluster.
type fakePods struct {
	pods        map[string]*corev1.Pod
	createErr   error
	createCalls int
}

func newFakePods() *fakePods { return &fakePods{pods: map[string]*corev1.Pod{}} }

func notFound(name string) error {
	return k8serrors.NewNotFound(schema.GroupResource{Resource: "pods"}, name)
}

func (f *fakePods) Create(_ context.Context, pod *corev1.Pod, _ metav1.CreateOptions) (*corev1.Pod, error) {
	f.createCalls++
	if f.createErr != nil {
		return nil, f.createErr
	}
	if _, exists := f.pods[pod.Name]; exists {
		return nil, k8serrors.NewAlreadyExists(schema.GroupResource{Resource: "pods"}, pod.Name)
	}
	f.pods[pod.Name] = pod
	return pod, nil
}

func (f *fakePods) Get(_ context.Context, name string, _ metav1.GetOptions) (*corev1.Pod, error) {
	pod, ok := f.pods[name]
	if !ok {
		return nil, notFound(name)
	}
	return pod, nil
}

func (f *fakePods) Delete(_ context.Context, name string, _ metav1.DeleteOptions) error {
	if _, ok := f.pods[name]; !ok {
		return notFound(name)
	}
	delete(f.pods, name)
	return nil
}

func testDriver(pods podsAPI) *Driver {
	return &Driver{pods: pods, defaults: LaunchDefaults{Image: "ghcr.io/karst-net/karst-relay:dev", CPU: "250m", Memory: "256Mi"}}
}

func TestCreateLaunchesOnceAndFindsExistingOnRetry(t *testing.T) {
	fake := newFakePods()
	d := testDriver(fake)
	ctx := context.Background()
	req := infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-1"}

	first, err := d.Create(ctx, "alloc1", req)
	if err != nil {
		t.Fatalf("first create: %v", err)
	}
	if first.ID == "" || first.TLSServerName == "" {
		t.Fatalf("got %+v, want a populated instance", first)
	}
	if fake.createCalls != 1 {
		t.Fatalf("got %d Create calls, want exactly 1", fake.createCalls)
	}
	if got := fake.pods[first.ID].Labels[poolLabelKey]; got != "alloc1" {
		t.Fatalf("got pool label %q, want the allocation ID", got)
	}

	second, err := d.Create(ctx, "alloc1", req)
	if err != nil {
		t.Fatalf("second create (retry): %v", err)
	}
	if second != first {
		t.Fatalf("got %+v on retry, want the same already-live instance %+v", second, first)
	}
	if fake.createCalls != 1 {
		t.Fatalf("got %d Create calls after a retry, want still exactly 1 (find-before-create)", fake.createCalls)
	}
}

// Issue #598: the version an administrator picked (or a replacement's desired
// image) must reach the pod, not only the connection's default.
func TestCreateUsesTheRequestedImageOverTheDefault(t *testing.T) {
	fake := newFakePods()
	d := testDriver(fake)
	ctx := context.Background()

	picked, err := d.Create(ctx, "alloc1", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-1", Image: "ghcr.io/karst-net/karst-estavelle:v1.2.3"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if got := fake.pods[picked.ID].Spec.Containers[0].Image; got != "ghcr.io/karst-net/karst-estavelle:v1.2.3" {
		t.Fatalf("got image %q, want the requested one", got)
	}

	fallback, err := d.Create(ctx, "alloc2", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-2"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if got := fake.pods[fallback.ID].Spec.Containers[0].Image; got != d.defaults.Image {
		t.Fatalf("got image %q, want the connection default %q", got, d.defaults.Image)
	}
}

func TestDestroyReadsAnnotationBeforeDeleting(t *testing.T) {
	fake := newFakePods()
	d := testDriver(fake)
	ctx := context.Background()

	created, err := d.Create(ctx, "alloc2", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-2"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	name, err := d.Destroy(ctx, created.ID)
	if err != nil {
		t.Fatalf("destroy: %v", err)
	}
	if name != created.TLSServerName {
		t.Fatalf("got tls server name %q, want %q", name, created.TLSServerName)
	}
	if _, ok := fake.pods[created.ID]; ok {
		t.Fatalf("pod %s still present after Destroy", created.ID)
	}
}

func TestDrainDeletesAndWaitsForDisappearance(t *testing.T) {
	fake := newFakePods()
	d := testDriver(fake)
	ctx := context.Background()

	created, err := d.Create(ctx, "alloc3", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-3"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := d.Drain(ctx, created.ID); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if _, ok := fake.pods[created.ID]; ok {
		t.Fatalf("pod %s still present after Drain", created.ID)
	}
}

func TestCreatePropagatesACreateFailure(t *testing.T) {
	fake := newFakePods()
	fake.createErr = fmt.Errorf("admission webhook denied the request")
	d := testDriver(fake)

	if _, err := d.Create(context.Background(), "alloc4", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-4"}); err == nil {
		t.Fatal("got nil error, want the underlying Create failure surfaced")
	}
}

// GitHub issue #631: with no default image, an estavelle needs its
// allocation's image, and is refused without one.
func TestCreate_AnEstavelleNeedsAnImageWhenTheConnectionHasNoDefault(t *testing.T) {
	fake := newFakePods()
	d := &Driver{pods: fake}
	ctx := context.Background()
	if _, err := d.Create(ctx, "alloc1", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-1"}); err == nil || len(fake.pods) != 0 {
		t.Fatalf("err = %v with %d pods; want a refusal and no pod", err, len(fake.pods))
	}
	if _, err := d.Create(ctx, "alloc2", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-2", Image: "ghcr.io/karst-net/karst-estavelle:v1"}); err != nil {
		t.Fatalf("create with the allocation's image: %v", err)
	}
}

func TestTLSServerNameOfAnUnknownPodIsNotAnError(t *testing.T) {
	d := testDriver(newFakePods())
	name, err := d.TLSServerName(context.Background(), "karst-estavelle-unknown")
	if err != nil {
		t.Fatalf("got error %v, want nil (not-yet-discoverable is not a failure)", err)
	}
	if name != "" {
		t.Fatalf("got %q, want empty", name)
	}
}

func TestCreateRejectsAnUnparseableResourceQuantity(t *testing.T) {
	fake := newFakePods()
	d := &Driver{pods: fake, defaults: LaunchDefaults{Image: "ghcr.io/karst-net/karst-relay:dev", CPU: "not-a-quantity"}}
	if _, err := d.Create(context.Background(), "alloc5", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-5"}); err == nil {
		t.Fatal("got nil error, want the bad cpu quantity surfaced")
	}
	if fake.createCalls != 0 {
		t.Fatalf("got %d Create calls, want 0 (parsing fails before the API call)", fake.createCalls)
	}
}

func TestCreateAven_LaunchesAForwardingCapableKarstdPod(t *testing.T) {
	pods := newFakePods()
	d := &Driver{pods: pods, defaults: LaunchDefaults{Image: "ghcr.io/karst-net/karst-estavelle:v1", CPU: "250m", Memory: "256Mi"}}

	instance, err := d.Create(context.Background(), "alloc1", infraprovision.CreateRequest{
		Workload:   infraprovision.WorkloadAven,
		Invitation: "karst-invite-v1:secret",
		Image:      "ghcr.io/karst-net/karstd:v2",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if instance.ID != "karst-aven-alloc1" {
		t.Fatalf("instance id = %q, want the aven pod name", instance.ID)
	}
	pod := pods.pods["karst-aven-alloc1"]
	if pod == nil {
		t.Fatal("no aven pod created")
	}
	main := pod.Spec.Containers[0]
	if main.Image != "ghcr.io/karst-net/karstd:v2" {
		t.Fatalf("image = %q, want the allocation's karstd image, not the estavelle launch default", main.Image)
	}
	if len(main.Env) != 2 || main.Env[0].Name != "KARST_INVITATION" || main.Env[0].Value != "karst-invite-v1:secret" || main.Env[1].Name != "KARST_STATE_DIR" {
		t.Fatalf("env = %+v, want KARST_INVITATION and KARST_STATE_DIR", main.Env)
	}
	// Enrollment refuses a group/world-writable directory, and an emptyDir
	// is 0777: karstd must create its own directory beneath the mount.
	if main.Env[1].Value == avenVolumePath || len(main.Args) != 2 || main.Args[1] != main.Env[1].Value+"/karstd.toml" {
		t.Fatalf("state dir %q, args %v: config and state must sit in a subdirectory of the volume", main.Env[1].Value, main.Args)
	}
	if main.SecurityContext == nil || main.SecurityContext.Capabilities == nil || len(main.SecurityContext.Capabilities.Add) != 1 || main.SecurityContext.Capabilities.Add[0] != "NET_ADMIN" {
		t.Fatalf("security context = %+v, want NET_ADMIN only", main.SecurityContext)
	}
	if main.SecurityContext.Privileged != nil && *main.SecurityContext.Privileged {
		t.Fatal("the long-running karstd container must not be privileged")
	}
	if len(pod.Spec.InitContainers) != 1 {
		t.Fatalf("want one init container enabling forwarding, got %d", len(pod.Spec.InitContainers))
	}
	var tun bool
	for _, v := range pod.Spec.Volumes {
		if v.HostPath != nil && v.HostPath.Path == "/dev/net/tun" {
			tun = true
		}
	}
	if !tun {
		t.Fatal("aven pod has no /dev/net/tun")
	}
	if _, estavelle := pods.pods["karst-estavelle-alloc1"]; estavelle {
		t.Fatal("an aven must never be launched under the estavelle pod name")
	}
}

func TestCreateAven_RefusesWithoutImageOrInvitation(t *testing.T) {
	for _, req := range []infraprovision.CreateRequest{
		{Workload: infraprovision.WorkloadAven, Invitation: "karst-invite-v1:x"},
		{Workload: infraprovision.WorkloadAven, Image: "ghcr.io/karst-net/karstd:v2"},
	} {
		pods := newFakePods()
		d := &Driver{pods: pods}
		if _, err := d.Create(context.Background(), "alloc1", req); err == nil {
			t.Fatalf("Create(%+v) succeeded, want refusal", req)
		}
		if pods.createCalls != 0 {
			t.Fatal("nothing may be created for an incomplete aven request")
		}
	}
}

// ADR-0073: Rekey recreates the aven's pod, under the same name, with the
// new invitation; a pod already carrying it is kept, and a pod that is
// gone is brought back.
func TestRekey_RecreatesThePodWithTheNewInvitation(t *testing.T) {
	pods := newFakePods()
	d := &Driver{pods: pods, defaults: LaunchDefaults{CPU: "250m", Memory: "256Mi"}}
	ctx := context.Background()
	inst, err := d.Create(ctx, "alloc-1", infraprovision.CreateRequest{Workload: infraprovision.WorkloadAven, Invitation: "karst-invite-v1:old", Image: "ghcr.io/karst-net/karstd:v2"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	req := infraprovision.CreateRequest{Workload: infraprovision.WorkloadAven, Invitation: "karst-invite-v1:new", Image: "ghcr.io/karst-net/karstd:v2"}

	got, err := d.Rekey(ctx, inst.ID, "alloc-1", req)
	if err != nil || got.ID != inst.ID {
		t.Fatalf("rekey = %+v, %v; want the same pod name", got, err)
	}
	if v := podInvitation(pods.pods[inst.ID]); v != "karst-invite-v1:new" {
		t.Fatalf("pod invitation = %q", v)
	}
	if _, err := d.Rekey(ctx, inst.ID, "alloc-1", req); err != nil || pods.createCalls != 2 {
		t.Fatalf("retry: %v after %d creates; want the replacement kept", err, pods.createCalls)
	}
	delete(pods.pods, inst.ID)
	if _, err := d.Rekey(ctx, inst.ID, "alloc-1", req); err != nil || pods.pods[inst.ID] == nil {
		t.Fatalf("a removed pod was not brought back: %v", err)
	}
	if _, err := d.Rekey(ctx, "karst-estavelle-alloc-1", "alloc-1", req); err == nil {
		t.Fatal("an estavelle pod was re-keyed")
	}
}
