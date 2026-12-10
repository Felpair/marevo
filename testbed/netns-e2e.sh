#!/usr/bin/env bash
# End-to-end check on one Linux machine. Three network namespaces:
#
#   mcli  ── 192.168.100.0/24 ──  mnode  ── 198.51.100.0/24 ──  mnet
#  client                         node                     "internet"
#
# The client routes everything through the tunnel; the node NATs it out to
# mnet, which knows nothing about the tunnel network, so any answer from
# mnet proves that tunnel + forwarding + NAT work.
#
#   sudo ./testbed/netns-e2e.sh [BIN_DIR]
#
# BIN_DIR holds marevo-node, marevo-client, marevo-ctl (default: ./bin).
# Needs: iproute2, iputils-ping, nftables, curl, python3.
set -euo pipefail

BIN=$(realpath "${1:-./bin}")
WORK=$(mktemp -d)
NODE_NS=mnode
CLI_NS=mcli
NET_NS=mnet
PORT=51820
INET=198.51.100.2

cleanup() {
  set +e
  for p in "${NODE_PID:-}" "${CLI_PID:-}" "${WEB_PID:-}" "${SMTP_PID:-}"; do
    [[ -n "$p" ]] && kill "$p" 2>/dev/null
  done
  wait 2>/dev/null
  for ns in "$NODE_NS" "$CLI_NS" "$NET_NS"; do ip netns del "$ns" 2>/dev/null; done
  rm -rf "$WORK"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
in_cli() { ip netns exec "$CLI_NS" "$@"; }
in_node() { ip netns exec "$NODE_NS" "$@"; }

fail() {
  echo "FAIL: $*"
  echo "--- node.log";   cat "$WORK/node.log" 2>/dev/null
  echo "--- client.log"; cat "$WORK/client.log" 2>/dev/null
  exit 1
}

step "namespaces"
for ns in "$NODE_NS" "$CLI_NS" "$NET_NS"; do
  ip netns add "$ns"
  ip -n "$ns" link set lo up
done
link() { # nsA ifA addrA nsB ifB addrB
  ip link add "$2" type veth peer name "$5"
  ip link set "$2" netns "$1"; ip link set "$5" netns "$4"
  ip -n "$1" addr add "$3" dev "$2"; ip -n "$4" addr add "$6" dev "$5"
  ip -n "$1" link set "$2" up;      ip -n "$4" link set "$5" up
}
link "$NODE_NS" mveth-n 192.168.100.1/24 "$CLI_NS" mveth-c 192.168.100.2/24
link "$NODE_NS" mveth-w 198.51.100.1/24  "$NET_NS" mveth-i "$INET/24"
ip -n "$NODE_NS" route add default via "$INET"
# The client's own default route points at the node's LAN address, like a
# home router would; without the tunnel it cannot reach mnet at all.
ip -n "$CLI_NS" route add default via 192.168.100.1

step "\"internet\" services in mnet"
head -c 2000000 /dev/urandom > "$WORK/blob"
WANT_SUM=$(sha256sum "$WORK/blob" | cut -d' ' -f1)
ip netns exec "$NET_NS" python3 -m http.server 8080 --bind "$INET" --directory "$WORK" >/dev/null 2>&1 &
WEB_PID=$!
ip netns exec "$NET_NS" python3 -m http.server 25 --bind "$INET" --directory "$WORK" >/dev/null 2>&1 &
SMTP_PID=$!

step "keys"
NODE_PUB=$("$BIN/marevo-ctl" genkey -out "$WORK/node.key")
CLI_PUB=$("$BIN/marevo-ctl" genkey -out "$WORK/client.key")
echo "$CLI_PUB 10.77.0.2 test-client" > "$WORK/peers.txt"

# Background jobs use `ip netns exec` directly: backgrounding a shell
# function would make $! the PID of a subshell, and kill would miss the
# real process.
start_node() {
  ip netns exec "$NODE_NS" "$BIN/marevo-node" -listen ":$PORT" -key "$WORK/node.key" \
    -peers "$WORK/peers.txt" -addr 10.77.0.1/24 >>"$WORK/node.log" 2>&1 &
  NODE_PID=$!
}
start_client() {
  ip netns exec "$CLI_NS" "$BIN/marevo-client" -server "192.168.100.1:$PORT" -server-key "$NODE_PUB" \
    -key "$WORK/client.key" -addr 10.77.0.2/24 >>"$WORK/client.log" 2>&1 &
  CLI_PID=$!
}
wait_ping() { # target tries
  for _ in $(seq "$2"); do
    in_cli ping -c 1 -W 1 "$1" >/dev/null 2>&1 && return 0
    sleep 0.5
  done
  return 1
}

step "start node and client"
start_node
sleep 0.5
start_client
sleep 0.5

step "routing on the client"
in_cli ip route
in_cli ip route get "$INET" | grep -q "dev marevo0" || fail "internet not routed into the tunnel"
in_cli ip route get 192.168.100.1 | grep -q "dev mveth-c" || fail "node address routed into the tunnel"

step "client -> node through the tunnel"
wait_ping 10.77.0.1 20 || fail "no tunnel"
in_cli ping -c 3 -i 0.2 10.77.0.1

step "node -> client"
in_node ping -c 3 -i 0.2 10.77.0.2 || fail "reverse direction"

step "client -> internet through the node (NAT)"
in_cli ping -c 3 -i 0.2 "$INET" || fail "no internet through the tunnel"

step "HTTP download, 2 MB, checksum"
in_cli curl -sS --max-time 20 -o "$WORK/got" "http://$INET:8080/blob" || fail "download failed"
GOT_SUM=$(sha256sum "$WORK/got" | cut -d' ' -f1)
[[ "$GOT_SUM" == "$WANT_SUM" ]] || fail "checksum mismatch"
echo "sha256 ok: $GOT_SUM"

step "TCP port 25 is blocked by the node"
if in_cli curl -sS --max-time 3 -o /dev/null "http://$INET:25/blob" 2>/dev/null; then
  fail "port 25 reachable"
fi
echo "port 25 refused, as configured"

step "restart node, client must reconnect"
kill "$NODE_PID"; wait "$NODE_PID" 2>/dev/null || true
in_node nft list tables | grep -q marevo && fail "nft table left after node exit"
start_node
wait_ping "$INET" 60 || fail "no reconnect"
in_cli ping -c 3 -i 0.2 "$INET"

step "client exit removes its route to the node"
kill "$CLI_PID"; wait "$CLI_PID" 2>/dev/null || true
if in_cli ip route show 192.168.100.1/32 | grep -q .; then
  fail "host route to the node left behind"
fi
echo "routes cleaned up"

step "logs"
echo "--- node.log";   cat "$WORK/node.log"
echo "--- client.log"; cat "$WORK/client.log"
echo
echo "PASS"
