#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright the Karst contributors.
#
# A Kubernetes aven, launched by the real driver into a real (kind) cluster.
#
# Sets up what TestKindAven in
# server/management/internals/karst/infraconnections/kind_test.go needs, then
# runs it:
#
#   1. builds karstd and the karst CLI, and an image from them;
#   2. starts a kind cluster with the non-default pod and Service ranges in
#      scripts/kind-aven/cluster.yaml, and loads the image into it;
#   3. starts a relay (karst-estavelle) and karst-testserver on this host,
#      both reachable from pods through the kind network's gateway address,
#      and writes an invitation for them. The relay is how the two nodes
#      exchange connection candidates before they have a direct path; its
#      test CA travels in the invitation's relay_ca, trusted for the relay hop
#      only. The test server grants every node the cluster's Service range on
#      port 22, the port the test's Service listens on;
#   4. sets this host's net.core.devconf_inherit_init_net to 2 (with sudo),
#      so the aven's network namespace starts with IPv4 forwarding off
#      rather than inheriting this host's, which Docker turns on. That is what
#      makes the test exercise karstd's per-interface netlink fallback. The
#      previous value is restored on exit;
#   5. runs a second karstd on this host as the client, enrolled from the same
#      invitation. The client gets no route to the pod range: like a client
#      outside the cluster, it sees the aven only at the node's masqueraded
#      address. (A direct route made the path asymmetric — requests went to
#      the pod IP, replies came back masqueraded — and conntrack remapped the
#      client's port, so neither side's learned endpoint matched the other's.)
#      Service ClusterIPs stay reachable only through the aven: kube-proxy
#      answers them inside the cluster, never on this host.
#
# Needs docker, kind, kubectl, cargo, go and sudo. Leaves no cluster behind
# unless KARST_KIND_KEEP=1, for poking at a failed run by hand.
#
# Usage: scripts/kind-aven-verify.sh [artifacts-dir]

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
artifacts=${1:-$(mktemp -d)}
mkdir -p "$artifacts"
cluster=karst-aven
image=karst-aven-kind:test
# A small HTTP server whose /hostname answers with its pod's name: what the
# client reaches through the aven. The cluster pulls it itself. It is not
# preloaded with `kind load`, which fails on multi-platform images when the
# runner's Docker has only the local platform's layers ("content digest ...
# not found").
web_image=registry.k8s.io/e2e-test-images/agnhost:2.52
work=$(mktemp -d)

for tool in docker kind kubectl cargo go python3 openssl curl; do
    command -v "$tool" >/dev/null || { echo "kind-aven-verify: $tool is required" >&2; exit 1; }
done

server_pid=
relay_pid=
inherit_before=
cleanup() {
    status=$?
    if [[ -n "$server_pid" ]]; then kill "$server_pid" 2>/dev/null || true; fi
    if [[ -n "$relay_pid" ]]; then kill "$relay_pid" 2>/dev/null || true; fi
    cp "$work/relay/relay.log" "$artifacts/relay.log" 2>/dev/null || true
    cp "$work/traffic-advisory" "$artifacts/" 2>/dev/null || true
    if [[ ( "$status" -ne 0 || -e "$work/traffic-advisory" ) && -s "$work/client.pid" ]]; then
        # Before the client is stopped below: its peer state, endpoint and
        # byte counters are what tell a dead session from a missing path.
        sudo "$root/target/debug/karst" status > "$artifacts/client-status.txt" 2>&1 || true
    fi
    if [[ -s "$work/client.pid" ]]; then
        sudo kill "$(cat "$work/client.pid")" 2>/dev/null || true
        sleep 1
    fi
    sudo cp "$work/client.log" "$artifacts/client.log" 2>/dev/null || true
    if [[ -n "$inherit_before" ]]; then
        sudo sysctl -q -w "net.core.devconf_inherit_init_net=$inherit_before" || true
    fi
    cp "$work"/testserver.* "$artifacts"/ 2>/dev/null || true
    if [[ "$status" -ne 0 ]]; then
        # The node masquerades the aven pod's traffic; a stale UDP mapping
        # left by the replaced pod would explain a client that keeps sending
        # to an address nobody answers.
        docker exec "$cluster-control-plane" conntrack -L -p udp > "$artifacts/node-conntrack.txt" 2>&1 || true
        kind export logs "$artifacts/kind-logs" --name "$cluster" >/dev/null 2>&1 || true
    fi
    if [[ "${KARST_KIND_KEEP:-0}" != 1 ]]; then
        kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
    fi
    sudo rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT

echo "== versions"
kind version
kubectl version --client
docker version --format 'docker {{.Server.Version}}'

echo "== build karstd, karst and karst-testserver"
(cd "$root" && cargo build --locked -p karstd -p karst-cli -p karst-estavelle)
(cd "$root/server" && go build -o "$work/karst-testserver" ./management/internals/karst/testserver)

echo "== aven image"
cp "$root/target/debug/karstd" "$root/target/debug/karst" "$work/"
docker build -q -t "$image" -f "$root/scripts/kind-aven/Dockerfile" "$work"

echo "== kind cluster"
kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
kind create cluster --name "$cluster" --config "$root/scripts/kind-aven/cluster.yaml" \
    --kubeconfig "$work/kubeconfig" --wait 120s
export KUBECONFIG="$work/kubeconfig"
kind load docker-image "$image" --name "$cluster"
kubectl version
read -r pod_cidr service_cidr < <(python3 - "$root/scripts/kind-aven/cluster.yaml" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
print(re.search(r"podSubnet:\s*(\S+)", text)[1], re.search(r"serviceSubnet:\s*(\S+)", text)[1])
PY
)

# Pods reach this host at the kind network's IPv4 gateway; the network may also
# carry an IPv6 subnet, so pick the IPv4 one by shape.
host_ip=$(docker network inspect kind --format '{{range .IPAM.Config}}{{.Gateway}} {{end}}' \
    | tr ' ' '\n' | grep -E '^[0-9]+(\.[0-9]+){3}$' | head -1)
[[ -n "$host_ip" ]] || { echo "kind-aven-verify: no IPv4 gateway on the kind network" >&2; exit 1; }
echo "pods reach the control plane at $host_ip"

echo "== relay"
# The same test-CA arrangement as scripts/enrollment-desktop-verify.sh: a
# throwaway CA and a relay certificate naming relay.test (the fixture's relay
# TLS name) and this host's address on the kind network.
relay="$work/relay"
mkdir -p "$relay"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=KarstKindCA \
    -keyout "$relay/ca.key" -out "$relay/ca.crt" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj /CN=KarstKindRelay \
    -keyout "$relay/relay.key" -out "$relay/relay.csr" >/dev/null 2>&1
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:relay.test,IP:%s\n' \
    "$host_ip" > "$relay/relay.ext"
openssl x509 -req -in "$relay/relay.csr" -CA "$relay/ca.crt" -CAkey "$relay/ca.key" -CAcreateserial \
    -days 1 -extfile "$relay/relay.ext" -out "$relay/relay.crt" >/dev/null 2>&1
cat > "$relay/relay.toml" <<TOML
listen = "0.0.0.0:9443"
identity_key = "$relay/relay.identity"
roster = "$relay/roster.toml"
tls_cert = "$relay/relay.crt"
tls_key = "$relay/relay.key"
TOML
: > "$relay/roster.toml"
"$root/target/debug/karst-estavelle" pubkey --config "$relay/relay.toml" > "$relay/public.txt"
relay_pk=$(python3 -c 'import base64,sys; print(base64.b64decode(open(sys.argv[1]).read().split("identity_pk")[1].strip()).hex())' "$relay/public.txt")

echo "== karst-testserver"
"$work/karst-testserver" --netmap 0 --listen 0.0.0.0:8443 --control 127.0.0.1:8444 \
    --relay "$host_ip:9443" "$relay_pk" --roster "$relay/roster.toml" \
    --grant "$service_cidr:22" \
    > "$work/testserver.json" 2> "$work/testserver.log" &
server_pid=$!
for _ in $(seq 1 100); do
    [[ -s "$work/testserver.json" ]] && break
    kill -0 "$server_pid" 2>/dev/null || { cat "$work/testserver.log" >&2; exit 1; }
    sleep 0.1
done
[[ -s "$work/testserver.json" ]] || { echo "kind-aven-verify: karst-testserver printed no pins" >&2; exit 1; }

"$root/target/debug/karst-estavelle" --config "$relay/relay.toml" > "$relay/relay.log" 2>&1 &
relay_pid=$!

# The same invitation shape scripts/enrollment-desktop-verify.sh builds.
invitation=$(KARST_HOST_IP="$host_ip" python3 - "$work/testserver.json" "$relay/ca.crt" <<'PY'
import base64, json, os, sys
server = json.loads(open(sys.argv[1]).readline())
payload = {
    "server": "http://" + os.environ["KARST_HOST_IP"] + ":8443",
    "server_kem_pin": server["static_kem"],
    "server_verify_pin": server["verify_key"],
    "setup_key": "fixture",
    "control_minimum_version": 1,
    "relay_ca": open(sys.argv[2]).read(),
}
print("karst-invite-v1:" + base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("="), end="")
PY
)

echo "== fresh network namespaces start with forwarding off"
# After the cluster is up: the kind node's own namespace already exists and
# keeps forwarding on. Only namespaces created from here on, the aven pod's
# among them, start from kernel defaults.
inherit_before=$(sysctl -n net.core.devconf_inherit_init_net)
sudo sysctl -q -w net.core.devconf_inherit_init_net=2

echo "== client karstd on this host"
mkdir -p "$work/client"
# `exec` so the recorded PID is karstd's own, not a shell's.
sudo sh -c 'echo $$ > "$1"; exec env KARST_INVITATION="$2" KARST_STATE_DIR="$3" \
    "$4" --config "$3/karstd.toml" > "$5" 2>&1' sh \
    "$work/client.pid" "$invitation" "$work/client" "$root/target/debug/karstd" "$work/client.log" &
client_handle=
for _ in $(seq 1 60); do
    client_handle=$(curl -fsS http://127.0.0.1:8444/peers | python3 -c 'import json,sys; p=json.load(sys.stdin); print(p[0]["handle"] if len(p)==1 else "")' || true)
    [[ -n "$client_handle" ]] && break
    sleep 1
done
[[ -n "$client_handle" ]] || { echo "kind-aven-verify: the client karstd never enrolled" >&2; sudo cat "$work/client.log" >&2; exit 1; }
echo "client enrolled as $client_handle"

echo "== TestKindAven"
cd "$root/server"
KARST_KIND_KUBECONFIG="$work/kubeconfig" \
KARST_KIND_IMAGE="$image" \
KARST_KIND_INVITATION="$invitation" \
KARST_KIND_CONTROL="http://127.0.0.1:8444" \
KARST_KIND_POD_CIDR="$pod_cidr" \
KARST_KIND_SERVICE_CIDR="$service_cidr" \
KARST_KIND_CLIENT_HANDLE="$client_handle" \
KARST_KIND_WEB_IMAGE="$web_image" \
KARST_KIND_ADVISORY_MARKER="$work/traffic-advisory" \
    go test -tags kind -count=1 -v -timeout 15m -run '^TestKindAven$' \
    ./management/internals/karst/infraconnections/ 2>&1 | tee "$artifacts/test.log"
