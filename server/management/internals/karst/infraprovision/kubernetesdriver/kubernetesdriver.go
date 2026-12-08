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
// This package instead creates one bare Pod per allocation directly,
// the same relationship awsdriver's RunInstances call has to AWS: Karst
// builds the resource from LaunchDefaults, rather than dispatching
// against something an operator pre-registered.
package kubernetesdriver

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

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
type LaunchDefaults struct {
	Image          string
	CPU            string
	Memory         string
	ServiceAccount string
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

// Driver implements infraprovision.Driver against one namespace-scoped
// Pods client and one connection's own launch defaults.
type Driver struct {
	pods     podsAPI
	defaults LaunchDefaults
}

// New builds a Driver from a ready *kubernetes.Clientset -- infraconnections
// owns building that client (parsing the stored kubeconfig) from its own
// decrypted secret; this package only ever actuates against one already
// configured, scoped to namespace up front.
func New(client *kubernetes.Clientset, namespace string, defaults LaunchDefaults) *Driver {
	return &Driver{pods: client.CoreV1().Pods(namespace), defaults: defaults}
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

// avenPodName is podName for an aven (ADR-0071): a distinct prefix, so an
// estavelle allocation and an aven allocation can never resolve to each
// other's pod even if their IDs collided.
func avenPodName(allocationID string) string {
	return "karst-aven-" + allocationID
}

// avenVolumePath is where an aven pod's emptyDir is mounted, and
// avenStateDir the directory inside it karstd creates for its configuration
// and keys.
const (
	avenVolumePath = "/data"
	avenStateDir   = avenVolumePath + "/karst"
)

// avenListenPort is karstd's WireGuard UDP port as enrollment writes it
// (bins/karstd/src/enrollment.rs's `listen = "0.0.0.0:51820"`).
const avenListenPort = 51820

// buildAvenPod is buildPod for WorkloadAven: karstd, enrolling from
// KARST_INVITATION on first start, with what an aven needs to forward
// traffic -- CAP_NET_ADMIN for its TUN device, routes and nftables rules, the
// host's /dev/net/tun, and IP forwarding switched on in the pod's own network
// namespace. net.ipv4.ip_forward is not on Kubernetes's safe-sysctl list, so
// rather than requiring every cluster to allow it as an unsafe sysctl, a
// privileged init container sets it inside the pod's namespace (the pattern
// other VPN gateways document); the long-running container itself is not
// privileged.
func (d *Driver) buildAvenPod(name, allocationID string, req infraprovision.CreateRequest) (*corev1.Pod, error) {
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
	privileged := true
	charDevice := corev1.HostPathCharDev
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: map[string]string{poolLabelKey: allocationID},
		},
		Spec: corev1.PodSpec{
			// The invitation is single-use, so a restart must come back
			// already enrolled: the state emptyDir outlives a
			// container restart (karstd then skips enrollment), though not
			// the pod -- a deleted pod is gone for good, and the
			// allocation is torn down and created again, not resurrected.
			RestartPolicy:      corev1.RestartPolicyOnFailure,
			ServiceAccountName: d.defaults.ServiceAccount,
			InitContainers: []corev1.Container{{
				Name:  "ip-forward",
				Image: req.Image,
				// IPv6 forwarding is best effort: a node without IPv6 has
				// no such sysctl, and that must not keep an IPv4 aven down.
				Command: []string{"sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward && { echo 1 > /proc/sys/net/ipv6/conf/all/forwarding || true; }"},
				SecurityContext: &corev1.SecurityContext{
					Privileged: &privileged,
				},
			}},
			Containers: []corev1.Container{{
				Name:  "karstd",
				Image: req.Image,
				// Config and keys live in a directory karstd creates itself
				// (mode 0700) under the emptyDir: enrollment refuses a
				// directory others can write, and an emptyDir is 0777.
				Args: []string{"--config", avenStateDir + "/karstd.toml"},
				Env: []corev1.EnvVar{
					{Name: "KARST_INVITATION", Value: req.Invitation},
					{Name: "KARST_STATE_DIR", Value: avenStateDir},
				},
				Resources: resources,
				SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"NET_ADMIN"}},
				},
				Ports: []corev1.ContainerPort{
					{Name: "wireguard", ContainerPort: avenListenPort, Protocol: corev1.ProtocolUDP},
				},
				VolumeMounts: []corev1.VolumeMount{
					{Name: "tun", MountPath: "/dev/net/tun"},
					{Name: "state", MountPath: avenVolumePath},
				},
			}},
			Volumes: []corev1.Volume{
				{Name: "tun", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/dev/net/tun", Type: &charDevice}}},
				{Name: "state", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
			},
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
	name := podName(allocationID)
	if req.Workload == infraprovision.WorkloadAven {
		name = avenPodName(allocationID)
	}
	if existing, err := d.pods.Get(ctx, name, metav1.GetOptions{}); err == nil {
		return infraprovision.Instance{ID: existing.Name, TLSServerName: existing.Annotations[tlsServerNameAnnotationKey]}, nil
	} else if !k8serrors.IsNotFound(err) {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("get pod: %s", err)}
	}
	if req.Workload == infraprovision.WorkloadAven {
		pod, err := d.buildAvenPod(name, allocationID, req)
		if err != nil {
			return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
		}
		created, err := d.pods.Create(ctx, pod, metav1.CreateOptions{})
		if err != nil {
			return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("create pod: %s", err)}
		}
		return infraprovision.Instance{ID: created.Name}, nil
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

// rekeyWait/rekeyPollInterval bound how long Rekey waits for the old pod
// to terminate before creating its replacement under the same name. A
// pod still terminating then is waited on again by the next call.
const (
	rekeyWait         = 90 * time.Second
	rekeyPollInterval = 2 * time.Second
)

// Rekey replaces an aven's pod with one carrying a new invitation
// (ADR-0073). The invitation is in the pod spec and its state emptyDir
// dies with the pod, so the pod is deleted and created again under the
// same name, from req: this also brings back a pod that was evicted and
// removed. A pod already carrying req's invitation is the replacement
// from an earlier call, and is kept.
func (d *Driver) Rekey(ctx context.Context, instanceID, allocationID string, req infraprovision.CreateRequest) (infraprovision.Instance, error) {
	name := avenPodName(allocationID)
	if allocationID == "" || instanceID != name {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("%s is not allocation %s's aven pod", instanceID, allocationID)}
	}
	pod, err := d.buildAvenPod(name, allocationID, req)
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	deadline := time.Now().Add(rekeyWait)
	for {
		existing, err := d.pods.Get(ctx, name, metav1.GetOptions{})
		switch {
		case k8serrors.IsNotFound(err):
			if _, err := d.pods.Create(ctx, pod, metav1.CreateOptions{}); err != nil {
				return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("create pod: %s", err)}
			}
			return infraprovision.Instance{ID: name}, nil
		case err != nil:
			return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("get pod: %s", err)}
		case existing.DeletionTimestamp == nil && podInvitation(existing) == req.Invitation:
			return infraprovision.Instance{ID: name}, nil
		case existing.DeletionTimestamp == nil:
			if err := d.pods.Delete(ctx, name, metav1.DeleteOptions{}); err != nil && !k8serrors.IsNotFound(err) {
				return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("delete pod: %s", err)}
			}
		}
		if time.Now().After(deadline) {
			return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("pod %s is still terminating after %s", name, rekeyWait)}
		}
		select {
		case <-ctx.Done():
			return infraprovision.Instance{}, ctx.Err()
		case <-time.After(rekeyPollInterval):
		}
	}
}

// podInvitation is the KARST_INVITATION an aven pod's karstd container was
// created with.
func podInvitation(pod *corev1.Pod) string {
	for _, c := range pod.Spec.Containers {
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
// mid-Drain/Destroy may legitimately see this.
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
// poll until the pod is actually gone or drainTimeout elapses.
func (d *Driver) Drain(ctx context.Context, instanceID string) error {
	if err := d.pods.Delete(ctx, instanceID, metav1.DeleteOptions{}); err != nil && !k8serrors.IsNotFound(err) {
		return &infraprovision.DriverError{Msg: fmt.Sprintf("delete pod: %s", err)}
	}
	deadline := time.Now().Add(drainTimeout)
	for {
		_, err := d.pods.Get(ctx, instanceID, metav1.GetOptions{})
		if err != nil {
			if k8serrors.IsNotFound(err) {
				return nil
			}
			return &infraprovision.DriverError{Msg: fmt.Sprintf("get pod: %s", err)}
		}
		if time.Now().After(deadline) {
			return &infraprovision.DriverError{Msg: fmt.Sprintf("pod %s did not terminate within %s", instanceID, drainTimeout)}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(drainPollInterval):
		}
	}
}

// Destroy reads the tls-server-name annotation back while the pod still
// fully exists, *then* deletes -- the same read-before-terminate ordering
// awsdriver's Destroy and nomaddriver's Destroy both use, so a caller can
// still deenroll the matching estavellereg row by name after this returns.
func (d *Driver) Destroy(ctx context.Context, instanceID string) (string, error) {
	tlsServerName, err := d.TLSServerName(ctx, instanceID)
	if err != nil {
		return "", err
	}
	if err := d.pods.Delete(ctx, instanceID, metav1.DeleteOptions{}); err != nil && !k8serrors.IsNotFound(err) {
		return "", &infraprovision.DriverError{Msg: fmt.Sprintf("delete pod: %s", err)}
	}
	return tlsServerName, nil
}
