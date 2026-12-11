// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package kubernetesdriver is the infraprovision.Driver implementation
// backing a Kubernetes infrastructure connection (ADR-0067). Unlike
// awsdriver (a direct port of an existing Rust driver) or nomaddriver
// (dispatching a pre-registered job an operator already authored), there
// is no existing single-instance Kubernetes actuator to port from --
// bins/karst-scaler-k8s's own K8sDriver manages a StatefulSet's ordinal
// pods for the separate continuous pool autoscaler (ADR-0045 §7 Phase 2),
// a pool shape ADR-0067's "Alternatives rejected" already declined to
// force onto estavellealloc's one-named-allocation semantics a second time.
// This package instead creates one resource per allocation directly,
// the same relationship awsdriver's RunInstances call has to AWS: Karst
// builds the resource from LaunchDefaults, rather than dispatching
// against something an operator pre-registered. An estavelle is a bare
// Pod; an aven is a one-replica StatefulSet with a persistent state
// volume, so it survives losing its pod (see buildAvenStatefulSet).
package kubernetesdriver

import (
	"context"
	"fmt"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/retry"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
)

// poolLabelKey/tlsServerNameAnnotationKey are this driver's own correlation
// scheme -- unlike awsdriver's tag keys, these do not need to match
// anything outside this package, since there is no sibling Rust actuator
// sharing the same Kubernetes cluster. A label (not an annotation) carries
// the allocation ID so Create can find a live pod by label selector; the
// TLS server name lives in an annotation because it can be longer and
// contain characters (dots) a label value does not reliably allow.
const (
	poolLabelKey               = "karst.io/pool"
	workloadLabelKey           = "karst.io/workload"
	tlsServerNameAnnotationKey = "karst.io/tls-server-name"
	tlsServerNameSuffix        = "k8s.karst.internal"
)

// drainTimeout/drainPollInterval mirror awsdriver's own constants in
// spirit -- a pod's own termination (container runtime teardown, kubelet
// status propagation) is typically faster than an EC2 stop, but still not
// instant, and this must not hang estavellealloc's whole reconciliation tick.
const (
	drainTimeout      = 30 * time.Second
	drainPollInterval = 2 * time.Second
)

// LaunchDefaults is the Kubernetes Pod shape this driver actuates every
// Create against -- infraconnections converts its own Account fields into
// this before constructing a Driver, so this package never imports
// infraconnections (it holds credentials; this package must not).
// Namespace is not part of this struct: like AWS's region, it scopes the
// client itself (see New), not the launched resource's own shape.
// CPU/Memory are parsed with Kubernetes's own resource.Quantity syntax
// (e.g. "250m", "256Mi") and used as both the container's request and its
// limit -- Guaranteed QoS, the closest Kubernetes analog to AWS's fixed
// instance-type shape, which likewise offers no separate request/limit
// knob.
//
// StorageClass names the StorageClass of an aven's state volume (see
// buildAvenStatefulSet); empty uses the cluster's default StorageClass.
// PrivilegedAven runs an aven the way this driver first did: a privileged
// init container that turns on IPv4 and IPv6 forwarding, and the node's
// /dev/net/tun mounted in. Off, the aven pod has no privileged container and
// no hostPath volume (see buildAvenStatefulSet).
type LaunchDefaults struct {
	Image          string
	CPU            string
	Memory         string
	ServiceAccount string
	StorageClass   string
	PrivilegedAven bool
}

// podsAPI is the handful of Pods calls this driver makes, narrowed so
// tests can supply a fake instead of a real client-go PodInterface -- the
// same "narrow interface, fake it" pattern awsdriver's ec2API and
// nomaddriver's jobsAPI already use. The *kubernetes.Clientset's own
// CoreV1().Pods(namespace) return value satisfies this directly.
type podsAPI interface {
	Create(ctx context.Context, pod *corev1.Pod, opts metav1.CreateOptions) (*corev1.Pod, error)
	Get(ctx context.Context, name string, opts metav1.GetOptions) (*corev1.Pod, error)
	Delete(ctx context.Context, name string, opts metav1.DeleteOptions) error
}

// statefulSetsAPI and claimsAPI are the StatefulSet and
// PersistentVolumeClaim calls an aven needs, narrowed like podsAPI.
type statefulSetsAPI interface {
	Create(ctx context.Context, set *appsv1.StatefulSet, opts metav1.CreateOptions) (*appsv1.StatefulSet, error)
	Get(ctx context.Context, name string, opts metav1.GetOptions) (*appsv1.StatefulSet, error)
	Update(ctx context.Context, set *appsv1.StatefulSet, opts metav1.UpdateOptions) (*appsv1.StatefulSet, error)
	Delete(ctx context.Context, name string, opts metav1.DeleteOptions) error
}

type claimsAPI interface {
	Get(ctx context.Context, name string, opts metav1.GetOptions) (*corev1.PersistentVolumeClaim, error)
	Delete(ctx context.Context, name string, opts metav1.DeleteOptions) error
}

// Driver implements infraprovision.Driver against one namespace's Pods,
// StatefulSets and PersistentVolumeClaims and one connection's own launch
// defaults.
type Driver struct {
	pods         podsAPI
	statefulSets statefulSetsAPI
	claims       claimsAPI
	defaults     LaunchDefaults
}

// New builds a Driver from a ready *kubernetes.Clientset -- infraconnections
// owns building that client (parsing the stored kubeconfig) from its own
// decrypted secret; this package only ever actuates against one already
// configured, scoped to namespace up front.
func New(client *kubernetes.Clientset, namespace string, defaults LaunchDefaults) *Driver {
	return &Driver{
		pods:         client.CoreV1().Pods(namespace),
		statefulSets: client.AppsV1().StatefulSets(namespace),
		claims:       client.CoreV1().PersistentVolumeClaims(namespace),
		defaults:     defaults,
	}
}

var _ infraprovision.Driver = (*Driver)(nil)

// podName is deterministic from allocationID. Unlike awsdriver/nomaddriver,
// where the instance/job ID is provider-generated and found back by
// listing and filtering on a tag/meta value, a Kubernetes Pod's name is
// caller-chosen -- so this driver skips the list-then-filter dance
// entirely and just reads the name it would have created. Embedding
// allocationID directly is safe: it is always an xid
// (estavellealloc.Store.Create's xid.New().String()), lowercase alphanumeric
// and well within the 253-character DNS-subdomain limit.
func podName(allocationID string) string {
	return "karst-estavelle-" + allocationID
}

// avenName is an aven's StatefulSet name and its instance ID (ADR-0071): a
// distinct prefix, so an estavelle allocation and an aven allocation can
// never resolve to each other's resources even if their IDs collided.
// Avens launched before StatefulSets were used are bare pods of this same
// name; the driver still finds, drains and destroys those, and Rekey
// replaces one with a StatefulSet.
func avenName(allocationID string) string {
	return "karst-aven-" + allocationID
}

// avenPodName is the one pod avenName's StatefulSet runs.
func avenPodName(name string) string {
	return name + "-0"
}

// avenClaimName is the PersistentVolumeClaim the StatefulSet creates for
// that pod from its "state" claim template.
func avenClaimName(name string) string {
	return avenStateVolume + "-" + avenPodName(name)
}

// isAven reports whether instanceID names an aven, not an estavelle pod.
func isAven(instanceID string) bool {
	return strings.HasPrefix(instanceID, "karst-aven-")
}

// avenVolumePath is where an aven pod's state volume is mounted, and
// avenStateDir the directory inside it karstd creates for its configuration
// and keys. avenStateSize is the volume's requested size: karstd keeps a few
// kilobytes there, and storage provisioners round small requests up to
// their own minimum anyway.
const (
	avenStateVolume = "state"
	avenVolumePath  = "/data"
	avenStateDir    = avenVolumePath + "/karst"
	avenStateSize   = "1Gi"
)

// avenListenPort is karstd's WireGuard UDP port as enrollment writes it
// (bins/karstd/src/enrollment.rs's `listen = "0.0.0.0:51820"`).
const avenListenPort = 51820

// buildAvenStatefulSet is buildPod for WorkloadAven: a one-replica
// StatefulSet running karstd, enrolling from KARST_INVITATION on first
// start, with what an aven needs to forward traffic: CAP_NET_ADMIN for its
// TUN device, routes and nftables rules, a TUN device, and IP forwarding in
// the pod's own network namespace.
//
// By default nothing in the pod is privileged and nothing comes from the
// node. karstd creates /dev/net/tun in the container itself (hence
// CAP_MKNOD, which CRI-O drops by default), and, finding /proc/sys
// read-only, turns IPv4 forwarding on for each interface through rtnetlink.
// IPv6 forwarding has no such route, so an IPv6 grant isn't forwarded and
// karstd reports why. That leaves CAP_NET_ADMIN as the one addition beyond
// the Pod Security "baseline" level.
//
// With PrivilegedAven, the pod is built as before that: a privileged init
// container sets both forwarding sysctls (net.ipv4.ip_forward is not on
// Kubernetes's safe-sysctl list), and the node's /dev/net/tun is mounted in,
// for IPv6 forwarding or a runtime whose device policy refuses the
// container's own TUN node. The long-running container is never privileged.
//
// A StatefulSet, not a bare pod, so that an aven survives losing its pod: a
// node drain, an eviction or a node upgrade. The controller recreates the
// pod, and karstd's configuration and keys are on a PersistentVolumeClaim
// that outlives it, so the new pod starts already enrolled (the invitation
// is single-use and cannot be presented twice). A pod that comes back with
// a different invitation in its spec re-enrolls from it instead: that is how
// Rekey works.
func (d *Driver) buildAvenStatefulSet(name, allocationID string, req infraprovision.CreateRequest) (*appsv1.StatefulSet, error) {
	if req.Image == "" {
		return nil, fmt.Errorf("an aven needs an image (ghcr.io/karst-net/karstd:<tag>)")
	}
	if req.Invitation == "" {
		return nil, fmt.Errorf("an aven needs an invitation")
	}
	resources, err := d.resources()
	if err != nil {
		return nil, err
	}
	size, err := resource.ParseQuantity(avenStateSize)
	if err != nil {
		return nil, err
	}
	var storageClass *string
	if d.defaults.StorageClass != "" {
		storageClass = &d.defaults.StorageClass
	}
	labels := map[string]string{poolLabelKey: allocationID, workloadLabelKey: "aven"}
	replicas := int32(1)
	capabilities := []corev1.Capability{"NET_ADMIN", "MKNOD"}
	mounts := []corev1.VolumeMount{{Name: avenStateVolume, MountPath: avenVolumePath}}
	var initContainers []corev1.Container
	var volumes []corev1.Volume
	if d.defaults.PrivilegedAven {
		privileged := true
		charDevice := corev1.HostPathCharDev
		capabilities = []corev1.Capability{"NET_ADMIN"}
		initContainers = []corev1.Container{{
			Name:  "ip-forward",
			Image: req.Image,
			// IPv6 forwarding is best effort: a node without IPv6 has
			// no such sysctl, and that must not keep an IPv4 aven down.
			Command: []string{"sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward && { echo 1 > /proc/sys/net/ipv6/conf/all/forwarding || true; }"},
			SecurityContext: &corev1.SecurityContext{
				Privileged: &privileged,
			},
		}}
		volumes = []corev1.Volume{
			{Name: "tun", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/dev/net/tun", Type: &charDevice}}},
		}
		mounts = append([]corev1.VolumeMount{{Name: "tun", MountPath: "/dev/net/tun"}}, mounts...)
	}
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Spec: appsv1.StatefulSetSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			// Required by older API servers' validation; no Service of
			// this name is created, since nothing dials an aven by DNS.
			ServiceName: name,
			// Parallel: the controller replaces a lost pod without waiting
			// on ordinal ordering, which one replica has no use for.
			PodManagementPolicy: appsv1.ParallelPodManagement,
			// Deleting the StatefulSet deletes the state volume with it;
			// Destroy also deletes it explicitly, for API servers without
			// this field.
			PersistentVolumeClaimRetentionPolicy: &appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy{
				WhenDeleted: appsv1.DeletePersistentVolumeClaimRetentionPolicyType,
				WhenScaled:  appsv1.RetainPersistentVolumeClaimRetentionPolicyType,
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					ServiceAccountName: d.defaults.ServiceAccount,
					InitContainers:     initContainers,
					Containers: []corev1.Container{{
						Name:  "karstd",
						Image: req.Image,
						// Config and keys live in a directory karstd creates itself
						// (mode 0700) under the volume: enrollment refuses a
						// directory others can write, and a fresh volume's root
						// may be.
						Args: []string{"--config", avenStateDir + "/karstd.toml"},
						Env: []corev1.EnvVar{
							{Name: "KARST_INVITATION", Value: req.Invitation},
							{Name: "KARST_STATE_DIR", Value: avenStateDir},
						},
						Resources: resources,
						SecurityContext: &corev1.SecurityContext{
							Capabilities: &corev1.Capabilities{Add: capabilities},
						},
						Ports: []corev1.ContainerPort{
							{Name: "wireguard", ContainerPort: avenListenPort, Protocol: corev1.ProtocolUDP},
						},
						VolumeMounts: mounts,
					}},
					Volumes: volumes,
				},
			},
			VolumeClaimTemplates: []corev1.PersistentVolumeClaim{{
				ObjectMeta: metav1.ObjectMeta{Name: avenStateVolume},
				Spec: corev1.PersistentVolumeClaimSpec{
					AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					StorageClassName: storageClass,
					Resources: corev1.VolumeResourceRequirements{
						Requests: corev1.ResourceList{corev1.ResourceStorage: size},
					},
				},
			}},
		},
	}, nil
}

// resources is the connection's CPU/memory as both request and limit --
// see LaunchDefaults' own doc comment.
func (d *Driver) resources() (corev1.ResourceRequirements, error) {
	var resources corev1.ResourceRequirements
	if d.defaults.CPU != "" || d.defaults.Memory != "" {
		list := corev1.ResourceList{}
		if d.defaults.CPU != "" {
			q, err := resource.ParseQuantity(d.defaults.CPU)
			if err != nil {
				return resources, fmt.Errorf("parse cpu %q: %w", d.defaults.CPU, err)
			}
			list[corev1.ResourceCPU] = q
		}
		if d.defaults.Memory != "" {
			q, err := resource.ParseQuantity(d.defaults.Memory)
			if err != nil {
				return resources, fmt.Errorf("parse memory %q: %w", d.defaults.Memory, err)
			}
			list[corev1.ResourceMemory] = q
		}
		resources.Requests, resources.Limits = list, list
	}
	return resources, nil
}

func (d *Driver) buildPod(name, allocationID, tlsServerName string, req infraprovision.CreateRequest) (*corev1.Pod, error) {
	resources, err := d.resources()
	if err != nil {
		return nil, err
	}
	// The three KARST_* env vars are this driver's own enroll-bundle
	// convention, the Kubernetes analog of awsdriver's UserData TOML and
	// nomaddriver's dispatch Meta: there is no pre-existing image to stay
	// wire-compatible with (see the package doc comment), so
	// bins/karst-estavelle/src/main.rs's own command_run checks for these
	// three and self-enrolls (the same enroll_bundle logic `enroll
	// --bundle` uses) before it starts serving -- the same responsibility
	// an AWS AMI's cloud-init script or a Nomad job template already
	// carries for the other two drivers, just done in-binary here since a
	// container image has no boot script of its own to run one in.
	env := []corev1.EnvVar{
		{Name: "KARST_CONTROL_API_BASE", Value: req.ControlAPIBase},
		{Name: "KARST_ENROLL_TOKEN", Value: req.Token},
		{Name: "KARST_TLS_SERVER_NAME", Value: tlsServerName},
	}
	// Omitted rather than sent empty: karst-estavelle's own command_run
	// only treats the three vars above as "set together or not at all" --
	// a fourth, always-present-but-empty KARST_CONTROL_API_CA_PEM would be
	// harmless there too (it checks for an empty string), but there is no
	// reason to send it when there is nothing to override.
	if req.ControlAPICACertPEM != "" {
		env = append(env, corev1.EnvVar{Name: "KARST_CONTROL_API_CA_PEM", Value: req.ControlAPICACertPEM})
	}
	// req.Image (the version an administrator picked, or a replacement's
	// desired image) wins over the connection's default, as it does for the
	// CloudFormation and Nomad drivers (issue #598).
	image := d.defaults.Image
	if req.Image != "" {
		image = req.Image
	}
	if image == "" {
		return nil, fmt.Errorf("this Kubernetes connection has no estavelle image -- set one in its launch defaults")
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Labels:      map[string]string{poolLabelKey: allocationID},
			Annotations: map[string]string{tlsServerNameAnnotationKey: tlsServerName},
		},
		Spec: corev1.PodSpec{
			RestartPolicy:      corev1.RestartPolicyNever,
			ServiceAccountName: d.defaults.ServiceAccount,
			Containers: []corev1.Container{{
				Name:      "karst-relay",
				Image:     image,
				Env:       env,
				Resources: resources,
				// Declared so the cluster's own exposure (a Service,
				// hostPort policy, or a CNI that routes pod IPs) can find
				// them: Ponor on TCP 443, QUIC on UDP 443, and the
				// Resurgence reflector on UDP 3478, which karst-estavelle's
				// self-enroll bootstrap turns on (#590).
				Ports: []corev1.ContainerPort{
					{Name: "ponor", ContainerPort: 443, Protocol: corev1.ProtocolTCP},
					{Name: "quic", ContainerPort: 443, Protocol: corev1.ProtocolUDP},
					{Name: "reflect", ContainerPort: 3478, Protocol: corev1.ProtocolUDP},
				},
			}},
		},
	}, nil
}

// Create looks up podName(allocationID) directly -- a crash or restart
// between a successful Create and the caller's own record of it must not
// launch a second pod for the same allocation on retry, the same
// crash-safety awsdriver's describeLiveInstanceByPool and nomaddriver's
// describeLiveByAllocation provide by listing, which this driver gets for
// free from a deterministic name instead.
func (d *Driver) Create(ctx context.Context, allocationID string, req infraprovision.CreateRequest) (infraprovision.Instance, error) {
	if req.Workload == infraprovision.WorkloadAven {
		return d.createAven(ctx, allocationID, req)
	}
	name := podName(allocationID)
	if existing, err := d.pods.Get(ctx, name, metav1.GetOptions{}); err == nil {
		return infraprovision.Instance{ID: existing.Name, TLSServerName: existing.Annotations[tlsServerNameAnnotationKey]}, nil
	} else if !k8serrors.IsNotFound(err) {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("get pod: %s", err)}
	}
	tlsServerName := infraprovision.TLSServerNameFor(allocationID, req.Token, tlsServerNameSuffix)
	pod, err := d.buildPod(name, allocationID, tlsServerName, req)
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	created, err := d.pods.Create(ctx, pod, metav1.CreateOptions{})
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("create pod: %s", err)}
	}
	return infraprovision.Instance{ID: created.Name, TLSServerName: tlsServerName}, nil
}

// createAven is Create for an aven: its StatefulSet, or the one -- or the
// bare pod an older version of this driver launched -- already there.
func (d *Driver) createAven(ctx context.Context, allocationID string, req infraprovision.CreateRequest) (infraprovision.Instance, error) {
	name := avenName(allocationID)
	if _, err := d.statefulSets.Get(ctx, name, metav1.GetOptions{}); err == nil {
		return infraprovision.Instance{ID: name}, nil
	} else if !k8serrors.IsNotFound(err) {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("get statefulset: %s", err)}
	}
	if _, err := d.pods.Get(ctx, name, metav1.GetOptions{}); err == nil {
		return infraprovision.Instance{ID: name}, nil
	} else if !k8serrors.IsNotFound(err) {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("get pod: %s", err)}
	}
	set, err := d.buildAvenStatefulSet(name, allocationID, req)
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	if _, err := d.statefulSets.Create(ctx, set, metav1.CreateOptions{}); err != nil && !k8serrors.IsAlreadyExists(err) {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("create statefulset: %s", err)}
	}
	return infraprovision.Instance{ID: name}, nil
}

// Rekey gives an aven a new invitation (ADR-0073) by updating its
// StatefulSet's pod template. karstd, finding its state enrolled from a
// different invitation, re-enrolls from the new one; the state volume is
// kept. The pod still running the old invitation is deleted rather than
// left to the controller's rolling update, which never replaces a pod that
// isn't ready -- and a degraded aven's pod may well not be. An aven that is
// still an older version's bare pod, or whose StatefulSet is gone, gets a
// new StatefulSet: its pod enrolls from scratch. Every step is idempotent,
// so a retry after a crash or an error picks up where it stopped.
func (d *Driver) Rekey(ctx context.Context, instanceID, allocationID string, req infraprovision.CreateRequest) (infraprovision.Instance, error) {
	name := avenName(allocationID)
	if allocationID == "" || instanceID != name {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("%s is not allocation %s's aven", instanceID, allocationID)}
	}
	want, err := d.buildAvenStatefulSet(name, allocationID, req)
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		existing, err := d.statefulSets.Get(ctx, name, metav1.GetOptions{})
		if k8serrors.IsNotFound(err) {
			if err := d.pods.Delete(ctx, name, metav1.DeleteOptions{}); err != nil && !k8serrors.IsNotFound(err) {
				return fmt.Errorf("delete pod: %w", err)
			}
			if _, err := d.statefulSets.Create(ctx, want, metav1.CreateOptions{}); err != nil && !k8serrors.IsAlreadyExists(err) {
				return fmt.Errorf("create statefulset: %w", err)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("get statefulset: %w", err)
		}
		if invitationIn(existing.Spec.Template.Spec) == req.Invitation {
			return nil
		}
		existing.Spec.Template = want.Spec.Template
		_, err = d.statefulSets.Update(ctx, existing, metav1.UpdateOptions{})
		return err
	})
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("re-key statefulset: %s", err)}
	}
	pod, err := d.pods.Get(ctx, avenPodName(name), metav1.GetOptions{})
	switch {
	case k8serrors.IsNotFound(err):
	case err != nil:
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("get pod: %s", err)}
	case pod.DeletionTimestamp == nil && invitationIn(pod.Spec) != req.Invitation:
		if err := d.pods.Delete(ctx, pod.Name, metav1.DeleteOptions{}); err != nil && !k8serrors.IsNotFound(err) {
			return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("delete pod: %s", err)}
		}
	}
	return infraprovision.Instance{ID: name}, nil
}

// invitationIn is the KARST_INVITATION a pod spec's karstd container is
// given.
func invitationIn(spec corev1.PodSpec) string {
	for _, c := range spec.Containers {
		for _, env := range c.Env {
			if env.Name == "KARST_INVITATION" {
				return env.Value
			}
		}
	}
	return ""
}

var _ infraprovision.Rekeyer = (*Driver)(nil)

// TLSServerName reads back the pod's own annotation -- nothing in this
// process persists it itself (the token it was derived from is discarded
// right after Create returns), so the cluster, via this annotation, is the
// only durable store for it, surviving a control-server restart. A pod
// that no longer exists returns "", nil ("not yet"/"gone"), matching the
// interface's own documented contract rather than an error -- a caller
// mid-Drain/Destroy may legitimately see this. An aven has no TLS server
// name: its StatefulSet's name matches no pod, and an older bare aven pod
// carries no annotation, so both read back "".
func (d *Driver) TLSServerName(ctx context.Context, instanceID string) (string, error) {
	pod, err := d.pods.Get(ctx, instanceID, metav1.GetOptions{})
	if err != nil {
		if k8serrors.IsNotFound(err) {
			return "", nil
		}
		return "", &infraprovision.DriverError{Msg: fmt.Sprintf("get pod: %s", err)}
	}
	return pod.Annotations[tlsServerNameAnnotationKey], nil
}

// Drain: delete (default grace period sends SIGTERM, which karst-relay's
// own shutdown handling already uses to flush and announce a restart) then
// poll until the pod is actually gone or drainTimeout elapses. An aven's
// StatefulSet is deleted, which deletes its pod; if that pod is still
// terminating at drainTimeout, Drain returns anyway and Destroy reports
// ErrStillDeleting until it is gone.
func (d *Driver) Drain(ctx context.Context, instanceID string) error {
	if isAven(instanceID) {
		if err := d.deleteAven(ctx, instanceID); err != nil {
			return err
		}
		_, err := d.waitGone(ctx, avenPodName(instanceID), instanceID)
		return err
	}
	if err := d.pods.Delete(ctx, instanceID, metav1.DeleteOptions{}); err != nil && !k8serrors.IsNotFound(err) {
		return &infraprovision.DriverError{Msg: fmt.Sprintf("delete pod: %s", err)}
	}
	gone, err := d.waitGone(ctx, instanceID)
	if err == nil && !gone {
		return &infraprovision.DriverError{Msg: fmt.Sprintf("pod %s did not terminate within %s", instanceID, drainTimeout)}
	}
	return err
}

// waitGone polls until none of the named pods exists, for up to
// drainTimeout; false means some still did when it ran out.
func (d *Driver) waitGone(ctx context.Context, names ...string) (bool, error) {
	deadline := time.Now().Add(drainTimeout)
	for {
		remaining, err := d.podsRemaining(ctx, names...)
		if err != nil || len(remaining) == 0 {
			return err == nil, err
		}
		if time.Now().After(deadline) {
			return false, nil
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(drainPollInterval):
		}
	}
}

func (d *Driver) podsRemaining(ctx context.Context, names ...string) ([]string, error) {
	var remaining []string
	for _, name := range names {
		if _, err := d.pods.Get(ctx, name, metav1.GetOptions{}); err == nil {
			remaining = append(remaining, "pod "+name)
		} else if !k8serrors.IsNotFound(err) {
			return nil, &infraprovision.DriverError{Msg: fmt.Sprintf("get pod: %s", err)}
		}
	}
	return remaining, nil
}

// deleteAven starts deleting everything an aven may consist of: its
// StatefulSet (whose pod the garbage collector then deletes), its state
// volume's claim (kept by its protection finalizer until no pod uses it),
// and a bare pod an older version of this driver launched under its name.
func (d *Driver) deleteAven(ctx context.Context, name string) error {
	background := metav1.DeletePropagationBackground
	if err := d.statefulSets.Delete(ctx, name, metav1.DeleteOptions{PropagationPolicy: &background}); err != nil && !k8serrors.IsNotFound(err) {
		return &infraprovision.DriverError{Msg: fmt.Sprintf("delete statefulset: %s", err)}
	}
	if err := d.claims.Delete(ctx, avenClaimName(name), metav1.DeleteOptions{}); err != nil && !k8serrors.IsNotFound(err) {
		return &infraprovision.DriverError{Msg: fmt.Sprintf("delete persistentvolumeclaim: %s", err)}
	}
	if err := d.pods.Delete(ctx, name, metav1.DeleteOptions{}); err != nil && !k8serrors.IsNotFound(err) {
		return &infraprovision.DriverError{Msg: fmt.Sprintf("delete pod: %s", err)}
	}
	return nil
}

// destroyAven deletes an aven and reports ErrStillDeleting until its
// StatefulSet, pod and state claim are all gone.
func (d *Driver) destroyAven(ctx context.Context, name string) error {
	if err := d.deleteAven(ctx, name); err != nil {
		return err
	}
	remaining, err := d.podsRemaining(ctx, avenPodName(name), name)
	if err != nil {
		return err
	}
	if _, err := d.statefulSets.Get(ctx, name, metav1.GetOptions{}); err == nil {
		remaining = append(remaining, "statefulset "+name)
	} else if !k8serrors.IsNotFound(err) {
		return &infraprovision.DriverError{Msg: fmt.Sprintf("get statefulset: %s", err)}
	}
	if _, err := d.claims.Get(ctx, avenClaimName(name), metav1.GetOptions{}); err == nil {
		remaining = append(remaining, "persistentvolumeclaim "+avenClaimName(name))
	} else if !k8serrors.IsNotFound(err) {
		return &infraprovision.DriverError{Msg: fmt.Sprintf("get persistentvolumeclaim: %s", err)}
	}
	if len(remaining) > 0 {
		return fmt.Errorf("%s still being deleted: %w", strings.Join(remaining, ", "), infraprovision.ErrStillDeleting)
	}
	return nil
}

// Destroy reads the tls-server-name annotation back while the pod still
// fully exists, *then* deletes -- the same read-before-terminate ordering
// awsdriver's Destroy and nomaddriver's Destroy both use, so a caller can
// still deenroll the matching estavellereg row by name after this returns.
// An aven has no TLS server name; see destroyAven.
func (d *Driver) Destroy(ctx context.Context, instanceID string) (string, error) {
	if isAven(instanceID) {
		return "", d.destroyAven(ctx, instanceID)
	}
	tlsServerName, err := d.TLSServerName(ctx, instanceID)
	if err != nil {
		return "", err
	}
	if err := d.pods.Delete(ctx, instanceID, metav1.DeleteOptions{}); err != nil && !k8serrors.IsNotFound(err) {
		return "", &infraprovision.DriverError{Msg: fmt.Sprintf("delete pod: %s", err)}
	}
	return tlsServerName, nil
}
