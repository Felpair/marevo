#!/usr/bin/env bash
# Minimal kernel WireGuard tunnel between the two VMs, as a baseline for
# benchmarks. Uses only `ip` and `wg`; keys stay in ~/wg.
#
#   node:    sudo ./wg-setup.sh node                     # prints node's public key
#   client:  sudo ./wg-setup.sh client NODE_PUB NODE_IP  # prints client's public key
#   node:    sudo ./wg-setup.sh peer CLIENT_PUB
#   both:    sudo ./wg-setup.sh down
#
# Addresses: node 10.78.0.1, client 10.78.0.2, UDP 51821. MTU 1420 is the
# WireGuard default (Marevo uses 1360; see testbed/README.md).
set -euo pipefail

DIR=${WG_DIR:-$HOME/wg}
IF=wg0
PORT=51821
MTU=${WG_MTU:-1420}

need_root() { (( EUID == 0 )) || { echo "run as root (sudo)" >&2; exit 1; }; }
key() {
  mkdir -p "$DIR"; chmod 700 "$DIR"
  [[ -f "$DIR/$1.key" ]] || (umask 077; wg genkey > "$DIR/$1.key")
  wg pubkey < "$DIR/$1.key"
}
up() { # role addr
  ip link del "$IF" 2>/dev/null || true
  ip link add "$IF" type wireguard
  ip addr add "$2/24" dev "$IF"
  wg set "$IF" listen-port "$PORT" private-key "$DIR/$1.key"
  ip link set "$IF" mtu "$MTU" up
}

case "${1:-}" in
  node)
    need_root
    command -v wg >/dev/null || { echo "install wireguard-tools" >&2; exit 1; }
    PUB=$(key node); up node 10.78.0.1
    echo "node up on 10.78.0.1, UDP $PORT. Public key:"; echo "$PUB" ;;
  client)
    need_root
    [[ $# -eq 3 ]] || { echo "usage: $0 client NODE_PUB NODE_IP" >&2; exit 2; }
    PUB=$(key client); up client 10.78.0.2
    wg set "$IF" peer "$2" endpoint "$3:$PORT" allowed-ips 10.78.0.1/32 persistent-keepalive 25
    echo "client up on 10.78.0.2. Public key (give it to the node):"; echo "$PUB" ;;
  peer)
    need_root
    [[ $# -eq 2 ]] || { echo "usage: $0 peer CLIENT_PUB" >&2; exit 2; }
    wg set "$IF" peer "$2" allowed-ips 10.78.0.2/32
    echo "peer added"; wg show "$IF" ;;
  down)
    need_root; ip link del "$IF" 2>/dev/null || true; echo "$IF removed" ;;
  *)
    sed -n '2,12p' "$0"; exit 2 ;;
esac
