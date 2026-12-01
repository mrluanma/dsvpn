#!/usr/bin/env bash
# End-to-end test: run the real server and client in separate Linux network
# namespaces connected by a veth pair, then send traffic through the tunnel.
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
server_binary="${DSVPN_SERVER_BIN:-$repo_root/dsvpn}"
client_binary="${DSVPN_CLIENT_BIN:-$repo_root/dsvpn}"

for binary in "$server_binary" "$client_binary"; do
    if [[ ! -x "$binary" ]]; then
        echo "Build dsvpn first (make): $binary is missing or not executable" >&2
        exit 1
    fi
done
echo "Server: $server_binary"
echo "Client: $client_binary"
for tool in ip ping; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Missing required tool: $tool" >&2
        exit 1
    fi
done

test_dir=$(mktemp -d)
key="$test_dir/vpn.key"
server_log="$test_dir/server.log"
client_log="$test_dir/client.log"
reconnect_log="$test_dir/reconnect.log"
server_capture="$test_dir/server-capture.log"
client_capture="$test_dir/client-capture.log"
dd if=/dev/urandom of="$key" bs=32 count=1 status=none

suffix=$$
server_ns="dsvpn-srv-$suffix"
client_ns="dsvpn-cli-$suffix"
veth_server="dsvpn-vs-$suffix"
veth_client="dsvpn-vc-$suffix"

server_pid=""
client_pid=""
server_capture_pid=""
client_capture_pid=""

netns() {
    local namespace=$1
    shift
    ip netns exec "$namespace" "$@"
}

cleanup() {
    local pid
    for pid in "$client_capture_pid" "$server_capture_pid" "$client_pid" "$server_pid"; do
        if [[ -n "$pid" ]]; then
            kill "$pid" 2>/dev/null || true
        fi
    done
    sleep 1
    for pid in "$client_pid" "$server_pid"; do
        if [[ -n "$pid" ]]; then
            kill -9 "$pid" 2>/dev/null || true
        fi
    done
    wait 2>/dev/null || true
    ip netns del "$client_ns" 2>/dev/null || true
    ip netns del "$server_ns" 2>/dev/null || true
    rm -rf "$test_dir"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    local log pid
    for pid in "$server_pid" "$client_pid"; do
        if [[ -n "$pid" ]]; then
            ps -o pid,stat,wchan:32,cmd -p "$pid" 2>/dev/null || true
        fi
    done
    for log in "$server_log" "$client_log" "$reconnect_log" "$server_capture" "$client_capture"; do
        if [[ -f "$log" ]]; then
            echo "--- $log ---" >&2
            cat "$log" >&2
        fi
    done
    exit 1
}

wait_for_log() {
    local log=$1 pattern=$2 seconds=$3 i
    for ((i = 0; i < seconds * 10; i++)); do
        if [[ -f "$log" ]] && grep -q -- "$pattern" "$log"; then
            return 0
        fi
        sleep 0.1
    done
    return 1
}

start_client() {
    local log=$1
    netns "$client_ns" stdbuf -oL -eL "$client_binary" client "$key" 10.99.0.1 443 auto auto auto auto \
        >"$log" 2>&1 &
    client_pid=$!
    if ! wait_for_log "$log" '^Connected$' 60; then
        fail "client did not connect"
    fi
    if ! kill -0 "$client_pid" 2>/dev/null; then
        fail "client exited after connecting"
    fi
}

check_tunnel() {
    local namespace=$1 destination=$2
    echo "Checking $namespace -> $destination through the tunnel"
    if ! netns "$namespace" ping -n -c 3 -i 0.5 -W 2 "$destination"; then
        fail "ping from $namespace to $destination failed"
    fi
}

ip netns add "$server_ns"
ip netns add "$client_ns"
netns "$server_ns" ip link set lo up
netns "$client_ns" ip link set lo up

ip link add "$veth_server" type veth peer name "$veth_client"
ip link set "$veth_server" netns "$server_ns"
ip link set "$veth_client" netns "$client_ns"
netns "$server_ns" ip addr add 10.99.0.1/24 dev "$veth_server"
netns "$client_ns" ip addr add 10.99.0.2/24 dev "$veth_client"
netns "$server_ns" ip link set "$veth_server" up
netns "$client_ns" ip link set "$veth_client" up
netns "$server_ns" ip route add default via 10.99.0.2
netns "$client_ns" ip route add default via 10.99.0.1

echo "Checking outer connectivity"
if ! netns "$client_ns" ping -n -c 2 -W 2 10.99.0.1; then
    fail "veth connectivity between namespaces failed"
fi

netns "$server_ns" tcpdump -ni any -l -vv -s 0 'ip proto 132' \
    >"$server_capture" 2>&1 &
server_capture_pid=$!
netns "$client_ns" tcpdump -ni any -l -vv -s 0 'ip proto 132' \
    >"$client_capture" 2>&1 &
client_capture_pid=$!

netns "$server_ns" stdbuf -oL -eL "$server_binary" server "$key" 10.99.0.1 443 auto auto auto auto \
    >"$server_log" 2>&1 &
server_pid=$!
if ! wait_for_log "$server_log" 'Listening to' 30; then
    fail "server did not start"
fi

start_client "$client_log"
check_tunnel "$client_ns" 192.168.192.254
check_tunnel "$server_ns" 192.168.192.1

echo "Checking reconnect"
kill "$client_pid"
wait "$client_pid" || true
client_pid=""
sleep 2
start_client "$reconnect_log"
check_tunnel "$client_ns" 192.168.192.254

echo "Integration test passed"
