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
# mnet does know the client's LAN (192.168.100.0/24) and the node forwards
# it, so a direct path around the tunnel exists: that is what the kill
# switch must block. Client and node also have IPv6 on their LAN to check
# that IPv6 cannot leak.
#
#   sudo ./testbed/netns-e2e.sh [BIN_DIR]
#   sudo OBFS=1 ./testbed/netns-e2e.sh [BIN_DIR]   # + shaper/padding check
#
# BIN_DIR holds marevo-node, marevo-client, marevo-ctl (default: ./bin).
# Needs: iproute2, iputils-ping, nftables, curl, python3.
# With OBFS=1 a final step restarts both ends with the shaper and
# per-datagram padding on (deterministic, seed=1) and checks the tunnel
# still carries traffic correctly; the earlier steps run without obfs.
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
ip -n "$NET_NS" route add 192.168.100.0/24 via 198.51.100.1
ip netns exec "$NODE_NS" sysctl -qw net.ipv4.ip_forward=1
HAVE_V6=0
if [[ -d /proc/sys/net/ipv6 ]]; then
  HAVE_V6=1
  ip -n "$NODE_NS" addr add fd00:100::1/64 dev mveth-n nodad
  ip -n "$CLI_NS" addr add fd00:100::2/64 dev mveth-c nodad
else
  echo "kernel without IPv6: IPv6 leak checks skipped"
fi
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

step "without the tunnel the client reaches mnet directly (the leak path)"
in_cli ping -c 1 -W 2 "$INET" >/dev/null || fail "direct path missing, leak test would prove nothing"
if (( HAVE_V6 )); then
  in_cli ping -6 -c 1 -W 2 fd00:100::1 >/dev/null || fail "IPv6 path missing"
fi
echo "direct path works"

step "keys"
NODE_PUB=$("$BIN/marevo-ctl" genkey -out "$WORK/node.key")
CLI_PUB=$("$BIN/marevo-ctl" genkey -out "$WORK/client.key")
echo "$CLI_PUB 10.77.0.2 test-client" > "$WORK/peers.txt"

# Obfuscation is off by default. OBFS=1 adds a final step that restarts
# node and client with the shaper + per-datagram padding on (seed=1,
# deterministic) and checks the tunnel still works; the steps before it
# run without obfs, so one OBFS=1 run proves both the default path and the
# obfs path. obfs_arg appends "-config obfs.toml" (a file holding only the
# [obfs] section) to the flag-based launches when USE_OBFS=1; flags still
# supply everything else, and [obfs] has no flag, so nothing else changes.
OBFS=${OBFS:-0}
obfs_arg() { (( ${USE_OBFS:-0} )) && printf -- '-config %s' "$WORK/obfs.toml"; }

# Background jobs use `ip netns exec` directly: backgrounding a shell
# function would make $! the PID of a subshell, and kill would miss the
# real process.
start_node() {
  ip netns exec "$NODE_NS" "$BIN/marevo-node" -listen ":$PORT" -key "$WORK/node.key" \
    -peers "$WORK/peers.txt" -addr 10.77.0.1/24 -metrics 127.0.0.1:9100 $(obfs_arg) >>"$WORK/node.log" 2>&1 &
  NODE_PID=$!
}
# The same node, described by a TOML file instead of flags.
start_node_config() {
  cat > "$WORK/node.toml" <<CFG
listen = ":$PORT"
private_key_file = "$WORK/node.key"
peers_file = "$WORK/peers.txt"
[tunnel]
address = "10.77.0.1/24"
[observability]
metrics_listen = "127.0.0.1:9100"
CFG
  ip netns exec "$NODE_NS" "$BIN/marevo-node" -config "$WORK/node.toml" >>"$WORK/node.log" 2>&1 &
  NODE_PID=$!
}
metric() { # name [label-filter] -> value of the first matching line
  ip netns exec "$NODE_NS" curl -s http://127.0.0.1:9100/metrics | grep "^$1" | grep -- "${2:-}" | head -1 | awk '{print $2}'
}
connects() { grep -c 'msg=connected' "$WORK/client.log" || true; }
start_client() {
  ip netns exec "$CLI_NS" "$BIN/marevo-client" -server "192.168.100.1:$PORT" -server-key "$NODE_PUB" \
    -key "$WORK/client.key" -addr 10.77.0.2/24 $(obfs_arg) >>"$WORK/client.log" 2>&1 &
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

step "kill switch: LAN allowed, IPv6 blocked"
in_cli nft list table inet marevo_client >/dev/null || fail "kill switch table missing"
in_cli ping -c 1 -W 2 192.168.100.1 >/dev/null || fail "LAN blocked despite -allow-lan"
if (( HAVE_V6 )); then
  if in_cli ping -6 -c 1 -W 2 fd00:100::1 >/dev/null 2>&1; then fail "IPv6 leaks"; fi
  echo "LAN ok, IPv6 rejected"
else
  echo "LAN ok (IPv6 not available here)"
fi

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

step "metrics"
[[ "$(metric marevo_sessions)" == 1 ]] || fail "marevo_sessions is not 1"
TX=$(metric marevo_peer_tx_bytes_total 'peer="test-client"')
[[ "${TX:-0}" -gt 2000000 ]] || fail "peer tx bytes $TX after a 2 MB download"
[[ "$(metric marevo_handshakes_total 'result="ok"')" -ge 1 ]] || fail "no ok handshake counted"
metric marevo_build_info >/dev/null
ip netns exec "$NODE_NS" curl -s http://127.0.0.1:9100/metrics | grep -E '^marevo_(sessions|peer_tx_bytes|handshakes_total\{result="ok"|build_info)'

step "reload: removing the client disconnects it, adding it back lets it in"
cp "$WORK/peers.txt" "$WORK/peers.bak"
: > "$WORK/peers.txt"
OTHER=$("$BIN/marevo-ctl" genkey -out "$WORK/other.key")
echo "$OTHER 10.77.0.9 someone-else" > "$WORK/peers.txt"
kill -HUP "$NODE_PID"
for _ in $(seq 40); do [[ "$(metric marevo_sessions)" == 0 ]] && break; sleep 0.25; done
[[ "$(metric marevo_sessions)" == 0 ]] || fail "removed client still connected"
grep -q 'msg="peers reloaded"' "$WORK/node.log" || fail "no reload in the log"
sleep 3   # the client retries and must be refused
[[ "$(metric marevo_handshakes_total 'result="unknown_key"')" -ge 1 ]] || fail "removed client was not refused"
BEFORE=$(connects)
cp "$WORK/peers.bak" "$WORK/peers.txt"
kill -HUP "$NODE_PID"
for _ in $(seq 160); do (( $(connects) > BEFORE )) && break; sleep 0.25; done
(( $(connects) > BEFORE )) || fail "client not readmitted after reload"
wait_ping "$INET" 20 || fail "no traffic after readmission"
echo "reload works both ways"

step "broken config on reload keeps the old peers"
echo "this is not a valid line" > "$WORK/peers.txt"
kill -HUP "$NODE_PID"
sleep 0.5
grep -q 'msg="reload failed' "$WORK/node.log" || fail "broken reload not reported"
[[ "$(metric marevo_sessions)" == 1 ]] || fail "broken reload dropped the client"
cp "$WORK/peers.bak" "$WORK/peers.txt"
echo "kept the old list"

step "restart node from a TOML config, client must reconnect"
kill "$NODE_PID"; wait "$NODE_PID" 2>/dev/null || true
in_node nft list tables | grep -q marevo && fail "nft table left after node exit"
start_node_config
wait_ping "$INET" 60 || fail "no reconnect"
in_cli ping -c 3 -i 0.2 "$INET"

step "client exit removes its route and kill switch"
kill "$CLI_PID"; wait "$CLI_PID" 2>/dev/null || true
if in_cli ip route show 192.168.100.1/32 | grep -q .; then
  fail "host route to the node left behind"
fi
in_cli nft list tables | grep -q marevo_client && fail "kill switch left after normal exit"
echo "routes and kill switch removed"

step "client crash: kill switch stays, nothing leaks"
BEFORE=$(grep -c 'msg=connected' "$WORK/client.log" || true)
start_client
# Pings prove nothing here: without the tunnel the client still reaches
# mnet and the node directly. Wait for the client's own "connected" line.
for _ in $(seq 40); do
  (( $(grep -c 'msg=connected' "$WORK/client.log" || true) > BEFORE )) && break
  sleep 0.25
done
(( $(grep -c 'msg=connected' "$WORK/client.log" || true) > BEFORE )) || fail "client did not come back"
in_cli nft list table inet marevo_client >/dev/null || fail "kill switch not installed"
kill -9 "$CLI_PID"; wait "$CLI_PID" 2>/dev/null || true
in_cli ip route get "$INET" | grep -q marevo0 && fail "tunnel route survived the crash?"
if in_cli ping -c 1 -W 2 "$INET" >/dev/null 2>&1; then fail "traffic leaks after a crash"; fi
echo "after crash: direct path exists, but traffic is rejected"
ip netns exec "$CLI_NS" "$BIN/marevo-client" -cleanup >>"$WORK/client.log" 2>&1 || fail "cleanup failed"
in_cli ping -c 1 -W 2 "$INET" >/dev/null || fail "still blocked after -cleanup"
echo "-cleanup restores direct access"

if (( OBFS )); then
  step "obfs: shaper + per-datagram padding on, tunnel stays correct"
  # A profile that pads every packet to the MTU (visible) and spaces writes
  # by 1-25 ms. seed=1 makes the shaper's delays reproducible (ablation Г6).
  cat > "$WORK/profile.toml" <<'PROF'
name = "netns-test"
mtu  = 1360
mode = "nearest"
[[size.c2s.bucket]]
upto = 1360
weight = 1.0
[[size.s2c.bucket]]
upto = 1360
weight = 1.0
[iat.c2s]
quantiles_ms = [1.0, 3.0, 6.0, 12.0, 25.0]
[iat.s2c]
quantiles_ms = [1.0, 3.0, 6.0, 12.0, 25.0]
PROF
  cat > "$WORK/obfs.toml" <<CFG
[obfs]
profile_file = "$WORK/profile.toml"
pad = true
modules = ["shaper"]
[obfs.params]
max_delay_ms = "50"
seed = "1"
CFG
  USE_OBFS=1
  kill "$NODE_PID" 2>/dev/null; wait "$NODE_PID" 2>/dev/null || true
  start_node
  sleep 0.5
  start_client
  wait_ping 10.77.0.1 60 || fail "obfs: no tunnel"
  in_cli ping -c 3 -i 0.2 "$INET" || fail "obfs: no internet through the tunnel"
  in_cli curl -sS --max-time 30 -o "$WORK/got-obfs" "http://$INET:8080/blob" || fail "obfs: download failed"
  [[ "$(sha256sum "$WORK/got-obfs" | cut -d' ' -f1)" == "$WANT_SUM" ]] || fail "obfs: checksum mismatch"
  for side in node client; do
    grep -q 'msg="obfs padding on"' "$WORK/$side.log" || fail "obfs: $side did not enable padding"
    grep -q 'msg="obfs modules on"' "$WORK/$side.log" || fail "obfs: $side did not enable the shaper"
  done
  echo "obfs active on both sides; tunnel + NAT + 2 MB download still correct (seed=1)"
fi

step "logs"
echo "--- node.log";   cat "$WORK/node.log"
echo "--- client.log"; cat "$WORK/client.log"
echo
echo "PASS"
