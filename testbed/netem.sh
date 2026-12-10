#!/usr/bin/env bash
# Network condition profiles for benchmarks, applied in BOTH directions on
# one interface: egress with a netem qdisc, ingress by redirecting incoming
# packets to an ifb device that has its own netem. Delay is split in half
# per direction, so "delay50" adds 50 ms to the round trip.
#
#   sudo ./testbed/netem.sh PROFILE [IFACE]     # IFACE defaults to eth0
#   sudo ./testbed/netem.sh clear [IFACE]
#   ./testbed/netem.sh list
#
# Everything on the interface is affected, including your SSH session.
#
# Delay profiles need precise kernel timers. In VMs on a Mac they fire up to
# ~85 ms late (measured: `delay 25ms` gave 25.7 ms min but 83 ms average),
# so delay results there are noise; loss-only profiles are fine. Run delay
# profiles on bare metal or a Linux/KVM host.
set -euo pipefail

PROFILE=${1:-}
IFACE=${2:-eth0}
IFB=ifb-${IFACE:0:10}

# name → netem parameters for ONE direction. Delay profiles have no jitter
# on purpose: netem jitter reorders packets, and TCP reads reordering as
# loss. Only "mobile" reorders, deliberately.
declare -A P=(
  [clean]=""
  [loss1]="loss 1%"
  [loss5]="loss 5%"
  [delay50]="delay 25ms"
  [delay150]="delay 75ms"
  [wan]="delay 20ms loss 0.5%"
  [mobile]="delay 40ms 15ms distribution normal loss 2% reorder 1%"
)
TIMER_SENSITIVE="delay50 delay150 wan mobile"
DESC_clean="no impairment"
DESC_loss1="1% loss each way"
DESC_loss5="5% loss each way"
DESC_delay50="+50 ms RTT"
DESC_delay150="+150 ms RTT (intercontinental)"
DESC_wan="+40 ms RTT, 0.5% loss each way (typical broadband path)"
DESC_mobile="+80 ms RTT, high jitter, 2% loss, 1% reorder (bad mobile)"

clear_all() {
  tc qdisc del dev "$IFACE" root 2>/dev/null || true
  tc qdisc del dev "$IFACE" ingress 2>/dev/null || true
  ip link del "$IFB" 2>/dev/null || true
}

case "$PROFILE" in
  list)
    for k in clean loss1 loss5 delay50 delay150 wan mobile; do
      d="DESC_$k"; printf '%-9s %s\n' "$k" "${!d}"
    done
    exit 0 ;;
  clear)
    clear_all; echo "netem cleared on $IFACE"; exit 0 ;;
  check) # used by bench.sh: is $2 a known profile?
    [[ -n "${2:-}" && -v "P[$2]" ]] && exit 0
    echo "unknown profile '${2:-}' (try: $0 list)" >&2; exit 2 ;;
  "")
    echo "usage: $0 PROFILE|clear|list [IFACE]" >&2; exit 2 ;;
esac

[[ -v "P[$PROFILE]" ]] || { echo "unknown profile '$PROFILE' (try: $0 list)" >&2; exit 2; }
(( EUID == 0 )) || { echo "run as root" >&2; exit 1; }

clear_all
[[ "$PROFILE" == clean ]] && { echo "$IFACE: clean"; exit 0; }
if [[ " $TIMER_SENSITIVE " == *" $PROFILE "* ]] && systemd-detect-virt -q 2>/dev/null; then
  echo "warning: '$PROFILE' uses netem delay; inside a VM timers may be imprecise (see header)" >&2
fi

# limit: netem's own queue must not become the bottleneck at Gbit rates.
ARGS="limit 100000 ${P[$PROFILE]}"

modprobe sch_netem 2>/dev/null || true
modprobe ifb 2>/dev/null || true
# Undo half-applied state if any step fails.
trap 'echo "failed; cleaning up. On Ubuntu netem may need: sudo apt install linux-modules-extra-$(uname -r)" >&2; clear_all' ERR
ip link add "$IFB" type ifb
ip link set "$IFB" up
tc qdisc add dev "$IFACE" handle ffff: ingress
# matchall is the simplest classifier; some kernels lack it, u32 with an
# always-true match does the same.
tc filter add dev "$IFACE" parent ffff: protocol all matchall action mirred egress redirect dev "$IFB" 2>/dev/null ||
  tc filter add dev "$IFACE" parent ffff: protocol all u32 match u32 0 0 action mirred egress redirect dev "$IFB"
# shellcheck disable=SC2086
tc qdisc add dev "$IFB" root netem $ARGS
# shellcheck disable=SC2086
tc qdisc add dev "$IFACE" root netem $ARGS
echo "$IFACE: $PROFILE (${P[$PROFILE]} each way)"
