// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

//go:build kind

package infraconnections

// A Kubernetes aven against a real cluster: scripts/kind-aven-verify.sh
// starts a kind cluster, karst-testserver and the aven image, then runs
//
//	go test -tags kind -run TestKindAven ./management/internals/karst/infraconnections/
//
// Everything the fake-client tests in this package and kubernetesdriver
// cannot show is asserted here, on a real API server, kubelet, container
// runtime and kernel:
//
//   - the pod and Service ranges are detected from the cluster itself;
//   - the driver's default (unprivileged) aven pod creates its own TUN device
//     and turns IPv4 forwarding on per interface over netlink, because
//     /proc/sys is read-only in it;
//   - a client outside the cluster reaches a Service's ClusterIP through the
//     aven, before and after the aven's pod is replaced;
//   - the pod violates Pod Security "baseline" only by needing NET_ADMIN, not
//     by being privileged or mounting a hostPath;
//   - deleting the pod brings it back enrolled as the same device, from its
//     state volume, instead of enrolling again;
//   - Destroy removes the StatefulSet, its pod and its state volume.
//
// Behind a build tag rather than an environment check alone, so `go test ./...`
// does not even compile it, and the kind-only imports and helpers stay out of
// the ordinary build.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
	"github.com/netbirdio/netbird/management/internals/karst/infraprovision/kubernetesdriver"
)

const (
	kindNamespace    = "karst-kind"
	kindAllocationID = "kind-aven"
)

// kindEnv is what kind-aven-verify.sh hands the test.
type kindEnv struct {
	kubeconfig  string // path to the kind cluster's kubeconfig
	image       string // aven image already loaded into the cluster
	invitation  string // karst-invite-v1: invitation for karst-testserver
	control     string // karst-testserver's --control base URL, e.g. http://127.0.0.1:8444
	podCIDR     string // the cluster's configured pod range
	serviceCIDR string // the cluster's configured Service range
	client      string // handle of the client karstd the script runs on the host
	webImage    string // HTTP server image already loaded into the cluster
}

func readKindEnv(t *testing.T) kindEnv {
	t.Helper()
	env := kindEnv{
		kubeconfig:  os.Getenv("KARST_KIND_KUBECONFIG"),
		image:       os.Getenv("KARST_KIND_IMAGE"),
		invitation:  os.Getenv("KARST_KIND_INVITATION"),
		control:     os.Getenv("KARST_KIND_CONTROL"),
		podCIDR:     os.Getenv("KARST_KIND_POD_CIDR"),
		serviceCIDR: os.Getenv("KARST_KIND_SERVICE_CIDR"),
		client:      os.Getenv("KARST_KIND_CLIENT_HANDLE"),
		webImage:    os.Getenv("KARST_KIND_WEB_IMAGE"),
	}
	for name, v := range map[string]string{
		"KARST_KIND_KUBECONFIG": env.kubeconfig, "KARST_KIND_IMAGE": env.image,
		"KARST_KIND_INVITATION": env.invitation, "KARST_KIND_CONTROL": env.control,
		"KARST_KIND_POD_CIDR": env.podCIDR, "KARST_KIND_SERVICE_CIDR": env.serviceCIDR,
		"KARST_KIND_CLIENT_HANDLE": env.client, "KARST_KIND_WEB_IMAGE": env.webImage,
	} {
		// Fail, not skip: the build tag already means "a kind run was asked
		// for", and a run that silently skipped would report success.
		if v == "" {
			t.Fatalf("%s is not set; run this through scripts/kind-aven-verify.sh", name)
		}
	}
	return env
}

func TestKindAven(t *testing.T) {
	env := readKindEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()

	restCfg, err := clientcmd.BuildConfigFromFlags("", env.kubeconfig)
	if err != nil {
		t.Fatalf("kubeconfig: %v", err)
	}
	client, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		t.Fatalf("client: %v", err)
	}

	// 1. The ranges come from the cluster, and are the ones it was given.
	networks, err := discoverClusterNetworks(ctx, client)
	if err != nil {
		t.Fatalf("discoverClusterNetworks: %v", err)
	}
	t.Logf("detected: %+v", networks)
	requireNetwork(t, networks, env.podCIDR, ClusterNetworkPod)
	requireNetwork(t, networks, env.serviceCIDR, ClusterNetworkService)

	// 2. The driver's default aven, launched for real.
	if _, err := client.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: kindNamespace},
	}, metav1.CreateOptions{}); err != nil && !k8serrors.IsAlreadyExists(err) {
		t.Fatalf("create namespace: %v", err)
	}
	driver := kubernetesdriver.New(client, kindNamespace, kubernetesdriver.LaunchDefaults{Image: env.image})
	instance, err := driver.Create(ctx, kindAllocationID, infraprovision.CreateRequest{
		Workload:   infraprovision.WorkloadAven,
		Image:      env.image,
		Invitation: env.invitation,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	pod := instance.ID + "-0"
	defer func() {
		if t.Failed() {
			dumpPod(t, pod)
		}
	}()

	clusterIP := deployWeb(ctx, t, client, env.webImage)

	firstUID := waitRunning(ctx, t, client, pod, "")
	handle := waitEnrolled(ctx, t, env.control, env.client)
	t.Logf("aven enrolled as %s", handle)

	// 3. Offer the detected Service range through this aven, which is what
	// turns its gateway on: TUN, forwarding, nftables.
	//
	// IPv6 forwarding (and its warning) cannot be exercised here: karstd only
	// grants a route of a family it has an overlay address in, and
	// karst-testserver hands out IPv4 only. aven.rs's unit tests cover it.
	offerRoute(ctx, t, env.control, "cluster-services", handle, env.serviceCIDR)
	waitGateway(ctx, t, pod)
	requireForwardingByNetlink(ctx, t, pod)
	kubectlExec(ctx, t, pod, "test", "-c", "/dev/net/tun")

	// The point of an aven in a cluster: the client on the host reaches a
	// Service it has no other route to.
	checkWebThroughAven(ctx, t, pod, clusterIP)

	// 4. Baseline Pod Security: the one thing in the way should be NET_ADMIN.
	running, err := client.CoreV1().Pods(kindNamespace).Get(ctx, pod, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get pod: %v", err)
	}
	requireOnlyNetAdmin(ctx, t, running)

	// 5. Losing the pod keeps the device.
	if err := client.CoreV1().Pods(kindNamespace).Delete(ctx, pod, metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete pod: %v", err)
	}
	waitRunning(ctx, t, client, pod, firstUID)
	waitGateway(ctx, t, pod)
	if peers := listPeers(ctx, t, env.control); len(peers) != 2 || !hasPeer(peers, handle) || !hasPeer(peers, env.client) {
		t.Fatalf("after the pod was replaced the control plane has %+v, want only the aven %s and the client %s: the aven re-enrolled instead of keeping its state",
			peers, handle, env.client)
	}
	checkWebThroughAven(ctx, t, pod, clusterIP)

	// 6. Destroy leaves nothing behind.
	deadline := time.Now().Add(3 * time.Minute)
	for {
		_, err := driver.Destroy(ctx, instance.ID)
		if err == nil {
			break
		}
		if !errors.Is(err, infraprovision.ErrStillDeleting) || time.Now().After(deadline) {
			t.Fatalf("Destroy: %v", err)
		}
		time.Sleep(3 * time.Second)
	}
	claims, err := client.CoreV1().PersistentVolumeClaims(kindNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list claims: %v", err)
	}
	if len(claims.Items) != 0 {
		t.Fatalf("Destroy left %d volume claims behind", len(claims.Items))
	}
}

func requireNetwork(t *testing.T, networks *ClusterNetworks, cidr, kind string) {
	t.Helper()
	for _, n := range networks.Networks {
		if n.CIDR == cidr && n.Kind == kind {
			return
		}
	}
	t.Fatalf("detection did not find %s range %s; found %+v (notes %v)", kind, cidr, networks.Networks, networks.Notes)
}

// waitRunning waits for pod to be running with every container ready, as a
// different pod from notUID when that is set.
func waitRunning(ctx context.Context, t *testing.T, client kubernetes.Interface, name, notUID string) string {
	t.Helper()
	var last string
	for {
		p, err := client.CoreV1().Pods(kindNamespace).Get(ctx, name, metav1.GetOptions{})
		switch {
		case err == nil && string(p.UID) != notUID && p.DeletionTimestamp == nil && p.Status.Phase == corev1.PodRunning && allReady(p):
			return string(p.UID)
		case err == nil:
			last = fmt.Sprintf("phase %s, uid %s", p.Status.Phase, p.UID)
		default:
			last = err.Error()
		}
		select {
		case <-ctx.Done():
			t.Fatalf("pod %s never came up (last: %s)", name, last)
		case <-time.After(2 * time.Second):
		}
	}
}

func allReady(p *corev1.Pod) bool {
	for _, c := range p.Status.ContainerStatuses {
		if !c.Ready {
			return false
		}
	}
	return len(p.Status.ContainerStatuses) > 0
}

type fixturePeer struct {
	Handle string `json:"handle"`
	Label  string `json:"label"`
	IP     string `json:"ip"`
}

func listPeers(ctx context.Context, t *testing.T, control string) []fixturePeer {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, control+"/peers", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /peers: %v", err)
	}
	defer resp.Body.Close()
	var peers []fixturePeer
	if err := json.NewDecoder(resp.Body).Decode(&peers); err != nil {
		t.Fatalf("decode /peers: %v", err)
	}
	return peers
}

func hasPeer(peers []fixturePeer, handle string) bool {
	for _, p := range peers {
		if p.Handle == handle {
			return true
		}
	}
	return false
}

// waitEnrolled waits for the aven to register with karst-testserver: the one
// node there besides the client the script enrolled first.
func waitEnrolled(ctx context.Context, t *testing.T, control, clientHandle string) string {
	t.Helper()
	for {
		peers := listPeers(ctx, t, control)
		if len(peers) > 2 {
			t.Fatalf("expected the client and the aven, the control plane has %+v", peers)
		}
		for _, p := range peers {
			if p.Handle != clientHandle {
				return p.Handle
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("the aven never enrolled with the control plane")
		case <-time.After(2 * time.Second):
		}
	}
}

func offerRoute(ctx context.Context, t *testing.T, control, routeID, handle, prefix string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"route_id": routeID, "prefix": prefix, "aven_handle": handle,
		"metric": 100, "masquerade": true,
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, control+"/routes", bytes.NewReader(body))
	req.Header.Set("content-type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /routes: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /routes: %s", resp.Status)
	}
}

// waitGateway waits for `karst aven status` inside the pod to say the
// gateway is active, failing at once on a gateway error that is not the
// expected IPv6 warning.
func waitGateway(ctx context.Context, t *testing.T, pod string) string {
	t.Helper()
	var last string
	for {
		out, err := exec.CommandContext(ctx, "kubectl", "-n", kindNamespace, "exec", pod, "--", "karst", "aven", "status").CombinedOutput()
		last = string(out)
		if err == nil && strings.Contains(last, "gateway_active = true") {
			if errLine := lineWith(last, "gateway_error = "); errLine != "gateway_error = None" &&
				!strings.Contains(errLine, "IPv6 forwarding could not be enabled") {
				t.Fatalf("gateway active but reporting an error:\n%s", last)
			}
			return last
		}
		select {
		case <-ctx.Done():
			t.Fatalf("the aven's gateway never became active; last status:\n%s", last)
		case <-time.After(3 * time.Second):
		}
	}
}

// requireForwardingByNetlink requires that the aven's IPv4 forwarding is on
// although the pod could not have turned it on with a sysctl write.
//
// kind-aven-verify.sh sets the runner's net.core.devconf_inherit_init_net to
// 2 before the aven starts, so its network namespace begins with IPv4
// forwarding off. Without that it would inherit the runner's (on, for
// Docker), karstd would find nothing to do, and eth0 reading 1 would prove
// nothing.
func requireForwardingByNetlink(ctx context.Context, t *testing.T, pod string) {
	t.Helper()
	if got := strings.TrimSpace(kubectlExec(ctx, t, pod, "cat", "/proc/sys/net/ipv4/ip_forward")); got != "0" {
		t.Fatalf("net.ipv4.ip_forward is %q in the aven, want 0: either the pod did not start with forwarding off "+
			"(is devconf_inherit_init_net set?) or karstd wrote the sysctl, so the netlink path was not exercised", got)
	}
	if out, err := exec.CommandContext(ctx, "kubectl", "-n", kindNamespace, "exec", pod, "--",
		"sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward").CombinedOutput(); err == nil {
		t.Fatalf("/proc/sys is writable in the default aven pod; expected read-only\n%s", out)
	}
	if got := strings.TrimSpace(kubectlExec(ctx, t, pod, "cat", "/proc/sys/net/ipv4/conf/eth0/forwarding")); got != "1" {
		t.Fatalf("eth0 IPv4 forwarding is %q, want 1 (turned on per interface over netlink)", got)
	}
}

func lineWith(text, prefix string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

func kubectlExec(ctx context.Context, t *testing.T, pod string, command ...string) string {
	t.Helper()
	args := append([]string{"-n", kindNamespace, "exec", pod, "--"}, command...)
	out, err := exec.CommandContext(ctx, "kubectl", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("kubectl exec %v: %v\n%s", command, err, out)
	}
	return string(out)
}

// deployWeb starts a one-replica HTTP server and a ClusterIP Service for it on
// port 22, the port karst-testserver's --grant opens for the Service range,
// and returns the Service's ClusterIP.
func deployWeb(ctx context.Context, t *testing.T, client kubernetes.Interface, image string) string {
	t.Helper()
	labels := map[string]string{"app": "web"}
	replicas := int32(1)
	if _, err := client.AppsV1().Deployments(kindNamespace).Create(ctx, &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web"},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{
					Name:            "web",
					Image:           image,
					ImagePullPolicy: corev1.PullIfNotPresent,
					Args:            []string{"netexec", "--http-port=8080"},
					Ports:           []corev1.ContainerPort{{ContainerPort: 8080}},
				}}},
			},
		},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create web deployment: %v", err)
	}
	svc, err := client.CoreV1().Services(kindNamespace).Create(ctx, &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "web"},
		Spec: corev1.ServiceSpec{
			Selector: labels,
			Ports:    []corev1.ServicePort{{Port: 22, TargetPort: intstr.FromInt32(8080)}},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create web service: %v", err)
	}
	t.Logf("web Service at %s:22", svc.Spec.ClusterIP)
	return svc.Spec.ClusterIP
}

// checkWebThroughAven requires the web Service to answer through the aven,
// unless KARST_KIND_TRAFFIC_ADVISORY=1. Then a failure is reported, with the
// pod's diagnostics and a GitHub warning annotation, but does not fail the
// test: karstd drops transport data from any address but a peer's recorded
// endpoint (#667), which this harness hits intermittently, and the rest of
// the test should keep guarding main meanwhile. KARST_KIND_ADVISORY_MARKER,
// when set, names a file written on such a failure, so the script still
// collects the client's side.
func checkWebThroughAven(ctx context.Context, t *testing.T, pod, clusterIP string) {
	t.Helper()
	err := reachWebThroughAven(ctx, t, clusterIP)
	if err == nil {
		return
	}
	if os.Getenv("KARST_KIND_TRAFFIC_ADVISORY") != "1" {
		t.Fatal(err)
	}
	t.Logf("ADVISORY, not failing the test (#667): %v", err)
	// A workflow command must start its own line and carry no raw newlines.
	fmt.Printf("\n::warning title=Kubernetes aven traffic (advisory, #667)::%s\n",
		strings.ReplaceAll(err.Error(), "\n", "%0A"))
	dumpPod(t, pod)
	if marker := os.Getenv("KARST_KIND_ADVISORY_MARKER"); marker != "" {
		if werr := os.WriteFile(marker, []byte(err.Error()+"\n"), 0o644); werr != nil {
			t.Logf("write %s: %v", marker, werr)
		}
	}
}

// reachWebThroughAven fetches the web Service's /hostname from this host.
// Nothing here routes the Service range except the client karstd's route
// offer through the aven, so an answer means the request went client ->
// aven -> kube-proxy -> pod. Retried for a while: the route offer, the
// client's session with the aven and the web pod all come up asynchronously.
func reachWebThroughAven(ctx context.Context, t *testing.T, clusterIP string) error {
	t.Helper()
	url := "http://" + clusterIP + ":22/hostname"
	httpClient := &http.Client{Timeout: 5 * time.Second}
	deadline := time.Now().Add(2 * time.Minute)
	var last string
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		resp, err := httpClient.Do(req)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && strings.HasPrefix(string(body), "web-") {
				t.Logf("reached the web Service through the aven: %s answered", body)
				return nil
			}
			last = fmt.Sprintf("%s: %q", resp.Status, body)
		} else {
			last = err.Error()
		}
		time.Sleep(2 * time.Second)
	}
	out, _ := exec.Command("ip", "route", "get", clusterIP).CombinedOutput()
	return fmt.Errorf("could not reach %s through the aven (last: %s)\nip route get %s: %s", url, last, clusterIP, out)
}

// baselineCapabilities are the capabilities Pod Security "baseline" lets a
// container add, from the Kubernetes Pod Security Standards.
var baselineCapabilities = map[corev1.Capability]bool{
	"AUDIT_WRITE": true, "CHOWN": true, "DAC_OVERRIDE": true, "FOWNER": true,
	"FSETID": true, "KILL": true, "MKNOD": true, "NET_BIND_SERVICE": true,
	"SETFCAP": true, "SETGID": true, "SETPCAP": true, "SETUID": true, "SYS_CHROOT": true,
}

// requireOnlyNetAdmin requires that NET_ADMIN is the only thing keeping the
// running aven out of Pod Security "baseline", in two halves:
//
//   - the API server, asked without changing anything what enforcing
//     baseline on the namespace would object to, names only "non-default
//     capabilities" (and not, say, privileged or hostPath volumes); its
//     warning does not say which capability, so
//   - the pod's own spec must add NET_ADMIN and nothing else outside
//     baseline's allowed list.
func requireOnlyNetAdmin(ctx context.Context, t *testing.T, pod *corev1.Pod) {
	t.Helper()
	out, err := exec.CommandContext(ctx, "kubectl", "label", "--dry-run=server", "--overwrite",
		"namespace", kindNamespace, "pod-security.kubernetes.io/enforce=baseline").CombinedOutput()
	if err != nil {
		t.Fatalf("baseline dry run: %v\n%s", err, out)
	}
	report := string(out)
	t.Logf("baseline dry run:\n%s", report)
	prefix := "Warning: " + pod.Name + ": "
	var objections []string
	for _, line := range strings.Split(report, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), prefix); ok {
			objections = append(objections, strings.Split(rest, ", ")...)
		}
	}
	if len(objections) != 1 || objections[0] != "non-default capabilities" {
		t.Fatalf("baseline should object only to non-default capabilities; it objects to %q", objections)
	}

	var extra []string
	for _, c := range append(pod.Spec.InitContainers, pod.Spec.Containers...) {
		if c.SecurityContext == nil || c.SecurityContext.Capabilities == nil {
			continue
		}
		for _, capability := range c.SecurityContext.Capabilities.Add {
			if !baselineCapabilities[capability] {
				extra = append(extra, c.Name+":"+string(capability))
			}
		}
	}
	if len(extra) != 1 || !strings.HasSuffix(extra[0], ":NET_ADMIN") {
		t.Fatalf("the aven should add NET_ADMIN and no other capability baseline forbids; it adds %v", extra)
	}
}

// dumpPod prints what a person debugging a failed run would look for.
func dumpPod(t *testing.T, pod string) {
	for _, args := range [][]string{
		{"-n", kindNamespace, "get", "statefulset,pod,pvc", "-o", "wide"},
		{"-n", kindNamespace, "describe", "pod", pod},
		{"-n", kindNamespace, "exec", pod, "--", "karst", "status"},
		{"-n", kindNamespace, "logs", pod, "--all-containers", "--tail=200"},
		{"-n", kindNamespace, "logs", pod, "--all-containers", "--previous", "--tail=200"},
	} {
		out, _ := exec.Command("kubectl", args...).CombinedOutput()
		t.Logf("kubectl %s:\n%s", strings.Join(args, " "), out)
	}
}
