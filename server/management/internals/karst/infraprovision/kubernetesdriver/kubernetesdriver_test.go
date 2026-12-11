// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package kubernetesdriver

import (
	"context"
	"errors"
	"fmt"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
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
	// terminating pods are marked deleted by Delete but stay, as a pod
	// does through its grace period, until a test removes them.
	terminating map[string]bool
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
	pod, ok := f.pods[name]
	if !ok {
		return notFound(name)
	}
	if f.terminating[name] {
		now := metav1.Now()
		pod.DeletionTimestamp = &now
		return nil
	}
	delete(f.pods, name)
	return nil
}

// fakeStatefulSets stands in for statefulSetsAPI. Deleting a StatefulSet
// deletes its pod, as the garbage collector would.
type fakeStatefulSets struct {
	sets                     map[string]*appsv1.StatefulSet
	pods                     *fakePods
	createCalls, updateCalls int
}

func (f *fakeStatefulSets) Create(_ context.Context, set *appsv1.StatefulSet, _ metav1.CreateOptions) (*appsv1.StatefulSet, error) {
	f.createCalls++
	if _, exists := f.sets[set.Name]; exists {
		return nil, k8serrors.NewAlreadyExists(schema.GroupResource{Group: "apps", Resource: "statefulsets"}, set.Name)
	}
	f.sets[set.Name] = set.DeepCopy()
	return set, nil
}

func (f *fakeStatefulSets) Get(_ context.Context, name string, _ metav1.GetOptions) (*appsv1.StatefulSet, error) {
	set, ok := f.sets[name]
	if !ok {
		return nil, k8serrors.NewNotFound(schema.GroupResource{Group: "apps", Resource: "statefulsets"}, name)
	}
	return set.DeepCopy(), nil
}

func (f *fakeStatefulSets) Update(_ context.Context, set *appsv1.StatefulSet, _ metav1.UpdateOptions) (*appsv1.StatefulSet, error) {
	f.updateCalls++
	f.sets[set.Name] = set.DeepCopy()
	return set, nil
}

func (f *fakeStatefulSets) Delete(ctx context.Context, name string, _ metav1.DeleteOptions) error {
	if _, ok := f.sets[name]; !ok {
		return k8serrors.NewNotFound(schema.GroupResource{Group: "apps", Resource: "statefulsets"}, name)
	}
	delete(f.sets, name)
	_ = f.pods.Delete(ctx, avenPodName(name), metav1.DeleteOptions{})
	return nil
}

type fakeClaims struct {
	claims map[string]bool
}

func (f *fakeClaims) Get(_ context.Context, name string, _ metav1.GetOptions) (*corev1.PersistentVolumeClaim, error) {
	if !f.claims[name] {
		return nil, k8serrors.NewNotFound(schema.GroupResource{Resource: "persistentvolumeclaims"}, name)
	}
	return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: name}}, nil
}

func (f *fakeClaims) Delete(_ context.Context, name string, _ metav1.DeleteOptions) error {
	if !f.claims[name] {
		return k8serrors.NewNotFound(schema.GroupResource{Resource: "persistentvolumeclaims"}, name)
	}
	delete(f.claims, name)
	return nil
}

// avenCluster is a fake namespace for aven tests.
type avenCluster struct {
	pods   *fakePods
	sets   *fakeStatefulSets
	claims *fakeClaims
}

func newAvenCluster() *avenCluster {
	pods := &fakePods{pods: map[string]*corev1.Pod{}, terminating: map[string]bool{}}
	return &avenCluster{
		pods:   pods,
		sets:   &fakeStatefulSets{sets: map[string]*appsv1.StatefulSet{}, pods: pods},
		claims: &fakeClaims{claims: map[string]bool{}},
	}
}

func (c *avenCluster) driver(defaults LaunchDefaults) *Driver {
	return &Driver{pods: c.pods, statefulSets: c.sets, claims: c.claims, defaults: defaults}
}

// runController does what the StatefulSet controller would: run the set's
// pod from its current template, and create its state claim.
func (c *avenCluster) runController(name string) {
	set := c.sets.sets[name]
	c.pods.pods[avenPodName(name)] = &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: avenPodName(name), Labels: set.Spec.Template.Labels},
		Spec:       *set.Spec.Template.Spec.DeepCopy(),
	}
	c.claims.claims[avenClaimName(name)] = true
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

func avenRequest(invitation string) infraprovision.CreateRequest {
	return infraprovision.CreateRequest{Workload: infraprovision.WorkloadAven, Invitation: invitation, Image: "ghcr.io/karst-net/karstd:v2"}
}

func TestCreateAven_LaunchesAForwardingCapableKarstdStatefulSet(t *testing.T) {
	cluster := newAvenCluster()
	d := cluster.driver(LaunchDefaults{Image: "ghcr.io/karst-net/karst-estavelle:v1", CPU: "250m", Memory: "256Mi"})

	instance, err := d.Create(context.Background(), "alloc1", avenRequest("karst-invite-v1:secret"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if instance.ID != "karst-aven-alloc1" {
		t.Fatalf("instance id = %q, want the aven StatefulSet name", instance.ID)
	}
	set := cluster.sets.sets["karst-aven-alloc1"]
	if set == nil {
		t.Fatal("no aven StatefulSet created")
	}
	if set.Spec.Replicas == nil || *set.Spec.Replicas != 1 {
		t.Fatalf("replicas = %v, want 1", set.Spec.Replicas)
	}
	for k, v := range set.Spec.Selector.MatchLabels {
		if set.Spec.Template.Labels[k] != v {
			t.Fatalf("selector %s=%s does not match the pod template's labels %v", k, v, set.Spec.Template.Labels)
		}
	}
	spec := set.Spec.Template.Spec
	if spec.RestartPolicy != "" && spec.RestartPolicy != corev1.RestartPolicyAlways {
		t.Fatalf("restart policy = %q; a StatefulSet only accepts Always", spec.RestartPolicy)
	}
	main := spec.Containers[0]
	if main.Image != "ghcr.io/karst-net/karstd:v2" {
		t.Fatalf("image = %q, want the allocation's karstd image, not the estavelle launch default", main.Image)
	}
	if len(main.Env) != 2 || main.Env[0].Name != "KARST_INVITATION" || main.Env[0].Value != "karst-invite-v1:secret" || main.Env[1].Name != "KARST_STATE_DIR" {
		t.Fatalf("env = %+v, want KARST_INVITATION and KARST_STATE_DIR", main.Env)
	}
	// Enrollment refuses a group/world-writable directory, and a fresh
	// volume's root may be one: karstd must create its own directory
	// beneath the mount.
	if main.Env[1].Value == avenVolumePath || len(main.Args) != 2 || main.Args[1] != main.Env[1].Value+"/karstd.toml" {
		t.Fatalf("state dir %q, args %v: config and state must sit in a subdirectory of the volume", main.Env[1].Value, main.Args)
	}
	// Unprivileged by default: karstd makes its own TUN node (MKNOD) and
	// enables IPv4 forwarding through rtnetlink (NET_ADMIN).
	if main.SecurityContext == nil || main.SecurityContext.Capabilities == nil || fmt.Sprint(main.SecurityContext.Capabilities.Add) != "[NET_ADMIN MKNOD]" {
		t.Fatalf("security context = %+v, want NET_ADMIN and MKNOD", main.SecurityContext)
	}
	if main.SecurityContext.Privileged != nil && *main.SecurityContext.Privileged {
		t.Fatal("the long-running karstd container must not be privileged")
	}
	if len(spec.InitContainers) != 0 {
		t.Fatalf("want no init container by default, got %d", len(spec.InitContainers))
	}
	if len(spec.Volumes) != 0 {
		t.Fatalf("volumes = %+v; want none: no hostPath, and the state volume comes from the claim template", spec.Volumes)
	}
	var mounted bool
	for _, m := range main.VolumeMounts {
		mounted = mounted || (m.Name == avenStateVolume && m.MountPath == avenVolumePath)
	}
	if len(set.Spec.VolumeClaimTemplates) != 1 || set.Spec.VolumeClaimTemplates[0].Name != avenStateVolume || !mounted {
		t.Fatalf("claim templates %+v, mounts %+v: want the state claim mounted at %s", set.Spec.VolumeClaimTemplates, main.VolumeMounts, avenVolumePath)
	}
	if sc := set.Spec.VolumeClaimTemplates[0].Spec.StorageClassName; sc != nil {
		t.Fatalf("storage class = %q, want the cluster default when none is configured", *sc)
	}
	if len(cluster.pods.pods) != 0 {
		t.Fatal("an aven must not be launched as a bare pod")
	}

	if _, err := d.Create(context.Background(), "alloc1", avenRequest("karst-invite-v1:secret")); err != nil || cluster.sets.createCalls != 1 {
		t.Fatalf("retry: %v after %d creates; want the existing StatefulSet found", err, cluster.sets.createCalls)
	}
}

// PrivilegedAven brings back the privileged forwarding init container and
// the node's /dev/net/tun, for IPv6 forwarding or a runtime that refuses
// the container's own TUN node.
func TestCreateAven_PrivilegedAvenAddsTheForwardingInitContainerAndHostTun(t *testing.T) {
	cluster := newAvenCluster()
	d := cluster.driver(LaunchDefaults{PrivilegedAven: true})
	if _, err := d.Create(context.Background(), "alloc1", avenRequest("karst-invite-v1:x")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	spec := cluster.sets.sets["karst-aven-alloc1"].Spec.Template.Spec
	if len(spec.InitContainers) != 1 || spec.InitContainers[0].SecurityContext == nil || spec.InitContainers[0].SecurityContext.Privileged == nil || !*spec.InitContainers[0].SecurityContext.Privileged {
		t.Fatalf("init containers = %+v, want one privileged forwarding init container", spec.InitContainers)
	}
	main := spec.Containers[0]
	if main.SecurityContext.Privileged != nil && *main.SecurityContext.Privileged {
		t.Fatal("the long-running karstd container must not be privileged")
	}
	if fmt.Sprint(main.SecurityContext.Capabilities.Add) != "[NET_ADMIN]" {
		t.Fatalf("capabilities = %v, want NET_ADMIN only when the node's TUN device is mounted", main.SecurityContext.Capabilities.Add)
	}
	var tunVolume, tunMount, stateMount bool
	for _, v := range spec.Volumes {
		tunVolume = tunVolume || (v.HostPath != nil && v.HostPath.Path == "/dev/net/tun")
	}
	for _, m := range main.VolumeMounts {
		tunMount = tunMount || m.MountPath == "/dev/net/tun"
		stateMount = stateMount || m.Name == avenStateVolume
	}
	if !tunVolume || !tunMount || !stateMount {
		t.Fatalf("volumes %+v, mounts %+v: want the node's /dev/net/tun and the state volume", spec.Volumes, main.VolumeMounts)
	}
}

func TestCreateAven_UsesTheConfiguredStorageClass(t *testing.T) {
	cluster := newAvenCluster()
	d := cluster.driver(LaunchDefaults{StorageClass: "fast-ssd"})
	if _, err := d.Create(context.Background(), "alloc1", avenRequest("karst-invite-v1:x")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	sc := cluster.sets.sets["karst-aven-alloc1"].Spec.VolumeClaimTemplates[0].Spec.StorageClassName
	if sc == nil || *sc != "fast-ssd" {
		t.Fatalf("storage class = %v, want fast-ssd", sc)
	}
}

func TestCreateAven_RefusesWithoutImageOrInvitation(t *testing.T) {
	for _, req := range []infraprovision.CreateRequest{
		{Workload: infraprovision.WorkloadAven, Invitation: "karst-invite-v1:x"},
		{Workload: infraprovision.WorkloadAven, Image: "ghcr.io/karst-net/karstd:v2"},
	} {
		cluster := newAvenCluster()
		if _, err := cluster.driver(LaunchDefaults{}).Create(context.Background(), "alloc1", req); err == nil {
			t.Fatalf("Create(%+v) succeeded, want refusal", req)
		}
		if cluster.sets.createCalls != 0 || cluster.pods.createCalls != 0 {
			t.Fatal("nothing may be created for an incomplete aven request")
		}
	}
}

// An aven launched as a bare pod, before StatefulSets, is found rather
// than launched a second time.
func TestCreateAven_FindsAnOlderBarePod(t *testing.T) {
	cluster := newAvenCluster()
	cluster.pods.pods["karst-aven-alloc1"] = &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "karst-aven-alloc1"}}
	instance, err := cluster.driver(LaunchDefaults{}).Create(context.Background(), "alloc1", avenRequest("karst-invite-v1:x"))
	if err != nil || instance.ID != "karst-aven-alloc1" || cluster.sets.createCalls != 0 {
		t.Fatalf("got %+v, %v after %d StatefulSet creates; want the bare pod", instance, err, cluster.sets.createCalls)
	}
}

// ADR-0073: Rekey puts the new invitation in the StatefulSet's template and
// replaces the pod still running the old one, keeping the state volume.
func TestRekey_UpdatesTheTemplateAndReplacesTheOldPod(t *testing.T) {
	cluster := newAvenCluster()
	d := cluster.driver(LaunchDefaults{CPU: "250m", Memory: "256Mi"})
	ctx := context.Background()
	inst, err := d.Create(ctx, "alloc-1", avenRequest("karst-invite-v1:old"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	cluster.runController(inst.ID)
	req := avenRequest("karst-invite-v1:new")

	got, err := d.Rekey(ctx, inst.ID, "alloc-1", req)
	if err != nil || got.ID != inst.ID {
		t.Fatalf("rekey = %+v, %v; want the same StatefulSet", got, err)
	}
	if v := invitationIn(cluster.sets.sets[inst.ID].Spec.Template.Spec); v != "karst-invite-v1:new" {
		t.Fatalf("template invitation = %q", v)
	}
	if _, ok := cluster.pods.pods[avenPodName(inst.ID)]; ok {
		t.Fatal("the pod running the old invitation was not replaced")
	}
	if !cluster.claims.claims[avenClaimName(inst.ID)] {
		t.Fatal("re-keying must keep the state volume")
	}

	cluster.runController(inst.ID)
	if _, err := d.Rekey(ctx, inst.ID, "alloc-1", req); err != nil || cluster.sets.updateCalls != 1 {
		t.Fatalf("retry: %v after %d updates; want nothing changed", err, cluster.sets.updateCalls)
	}
	if _, ok := cluster.pods.pods[avenPodName(inst.ID)]; !ok {
		t.Fatal("a retry deleted the pod already running the new invitation")
	}
	if _, err := d.Rekey(ctx, "karst-estavelle-alloc-1", "alloc-1", req); err == nil {
		t.Fatal("an estavelle pod was re-keyed")
	}
}

// Re-keying an aven that is an older version's bare pod moves it to a
// StatefulSet; one whose StatefulSet is gone gets a new one.
func TestRekey_ReplacesABarePodWithAStatefulSet(t *testing.T) {
	cluster := newAvenCluster()
	cluster.pods.pods["karst-aven-alloc1"] = &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "karst-aven-alloc1"}}
	d := cluster.driver(LaunchDefaults{})
	got, err := d.Rekey(context.Background(), "karst-aven-alloc1", "alloc1", avenRequest("karst-invite-v1:new"))
	if err != nil || got.ID != "karst-aven-alloc1" {
		t.Fatalf("rekey = %+v, %v", got, err)
	}
	if _, ok := cluster.pods.pods["karst-aven-alloc1"]; ok {
		t.Fatal("the bare pod was kept")
	}
	if set := cluster.sets.sets["karst-aven-alloc1"]; set == nil || invitationIn(set.Spec.Template.Spec) != "karst-invite-v1:new" {
		t.Fatal("no StatefulSet with the new invitation")
	}
}

// Teardown deletes the StatefulSet, its pod and its state claim, and
// reports ErrStillDeleting while the pod is still terminating.
func TestDestroyAven_WaitsOutATerminatingPod(t *testing.T) {
	cluster := newAvenCluster()
	d := cluster.driver(LaunchDefaults{})
	ctx := context.Background()
	inst, err := d.Create(ctx, "alloc1", avenRequest("karst-invite-v1:x"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	cluster.runController(inst.ID)
	cluster.pods.terminating[avenPodName(inst.ID)] = true

	if _, err := d.Destroy(ctx, inst.ID); !errors.Is(err, infraprovision.ErrStillDeleting) {
		t.Fatalf("destroy = %v, want ErrStillDeleting while the pod terminates", err)
	}
	if _, ok := cluster.sets.sets[inst.ID]; ok {
		t.Fatal("StatefulSet not deleted")
	}
	if cluster.claims.claims[avenClaimName(inst.ID)] {
		t.Fatal("state claim not deleted")
	}
	delete(cluster.pods.pods, avenPodName(inst.ID))
	if name, err := d.Destroy(ctx, inst.ID); err != nil || name != "" {
		t.Fatalf("destroy = %q, %v; want done, with no TLS server name", name, err)
	}
}

func TestDrainAven_DeletesTheStatefulSetAndAnOlderBarePod(t *testing.T) {
	cluster := newAvenCluster()
	d := cluster.driver(LaunchDefaults{})
	ctx := context.Background()
	inst, err := d.Create(ctx, "alloc1", avenRequest("karst-invite-v1:x"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	cluster.runController(inst.ID)
	cluster.pods.pods[inst.ID] = &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: inst.ID}}
	if err := d.Drain(ctx, inst.ID); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if len(cluster.sets.sets) != 0 || len(cluster.pods.pods) != 0 {
		t.Fatalf("left %d StatefulSets and %d pods", len(cluster.sets.sets), len(cluster.pods.pods))
	}
}
