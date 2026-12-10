#!/usr/bin/env bash
# Benchmark matrix: the same tests over several paths and network profiles.
# Run on the client; the node must run `iperf3 -s` (listens on all its
# addresses, so one server covers every path).
#
#   sudo ./testbed/bench.sh [options]
#
#   -p PROFILES   netem profiles, e.g. "clean wan loss1" (default: clean)
#   -i IFACE      interface for netem (default: eth0)
#   -t SECONDS    iperf3 duration (default: 10)
#   -r RUNS       repetitions per test (default: 3)
#   -o FILE       CSV output (default: results/bench-<time>.csv)
#   -P PATHS      "name=addr ..." (default: direct, marevo, wireguard below)
#   -O            turn GSO/TSO/GRO off on IFACE for the run (restored after),
#                 so netem drops real packets on the direct path too
#
# Paths whose address does not answer ping are skipped, so it is fine to
# run without WireGuard set up. Needs: iperf3, ping, python3, tc (for -p).
set -euo pipefail

PROFILES=clean
IFACE=eth0
DUR=10
RUNS=3
OUT=""
PATHS="direct=192.168.252.2 marevo=10.77.0.1 wireguard=10.78.0.1"
NO_OFFLOAD=0

while getopts "p:i:t:r:o:P:Oh" o; do
  case $o in
    p) PROFILES=$OPTARG ;; i) IFACE=$OPTARG ;; t) DUR=$OPTARG ;;
    r) RUNS=$OPTARG ;; o) OUT=$OPTARG ;; P) PATHS=$OPTARG ;;
    O) NO_OFFLOAD=1 ;;
    *) sed -n '2,20p' "$0"; exit 2 ;;
  esac
done

is_pos_int() { [[ "$1" =~ ^[1-9][0-9]*$ ]]; }
is_pos_int "$RUNS" || { echo "-r must be a positive integer, got '$RUNS'" >&2; exit 2; }
is_pos_int "$DUR"  || { echo "-t must be a positive integer, got '$DUR'" >&2; exit 2; }
for pa in $PATHS; do
  [[ "$pa" == *=* ]] || { echo "-P entries must look like name=addr, got '$pa'" >&2; exit 2; }
done

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:-results/bench-$(date +%Y%m%d-%H%M%S).csv}
mkdir -p "$(dirname "$OUT")"
for c in iperf3 ping python3; do command -v $c >/dev/null || { echo "missing $c" >&2; exit 1; }; done

for prof in $PROFILES; do
  "$HERE/netem.sh" check "$prof" || exit 2
done

OFFLOAD_SAVED=""
restore() {
  [[ "$PROFILES" != clean ]] && "$HERE/netem.sh" clear "$IFACE" >/dev/null 2>&1
  if [[ -n "$OFFLOAD_SAVED" ]]; then
    # shellcheck disable=SC2086
    ethtool -K "$IFACE" $OFFLOAD_SAVED 2>/dev/null && echo "offloads restored on $IFACE"
  fi
  return 0
}
trap restore EXIT

if (( NO_OFFLOAD )); then
  command -v ethtool >/dev/null || { echo "-O needs ethtool" >&2; exit 1; }
  # Remember the current state of each feature to put it back afterwards.
  for f in tso gso gro; do
    long=$(case $f in tso) echo tcp-segmentation-offload;; gso) echo generic-segmentation-offload;; gro) echo generic-receive-offload;; esac)
    st=$(ethtool -k "$IFACE" 2>/dev/null | awk -v k="$long:" '$1==k {print $2}')
    [[ -n "$st" ]] && OFFLOAD_SAVED+=" $f $st"
  done
  ethtool -K "$IFACE" tso off gso off gro off 2>/dev/null || true
  echo "offloads off on $IFACE (was:$OFFLOAD_SAVED)"
fi

echo "profile,path,test,run,mbps,retransmits,rtt_avg_ms,rtt_mdev_ms,loss_pct" > "$OUT"

ping_stats() { ping -q -c 50 -i 0.1 -W 2 "$1" 2>/dev/null | python3 "$HERE/benchparse.py" ping; }

iperf() { # addr extra-args...
  local a=$1; shift
  timeout $((DUR + 20)) iperf3 -c "$a" -t "$DUR" -J "$@" 2>/dev/null | python3 "$HERE/benchparse.py" iperf
}

for prof in $PROFILES; do
  if [[ "$prof" == clean ]]; then "$HERE/netem.sh" clear "$IFACE" >/dev/null
  else "$HERE/netem.sh" "$prof" "$IFACE"; fi
  sleep 1
  for pa in $PATHS; do
    name=${pa%%=*}; addr=${pa#*=}
    if ! ping -c 1 -W 2 "$addr" >/dev/null 2>&1; then
      echo "[$prof] $name ($addr): unreachable, skipped"; continue
    fi
    for run in $(seq "$RUNS"); do
      p=$(ping_stats "$addr")
      echo "$prof,$name,ping,$run,,,$p" >> "$OUT"
      for test in up down up4; do
        case $test in
          up)   r=$(iperf "$addr") ;;
          down) r=$(iperf "$addr" -R) ;;
          up4)  r=$(iperf "$addr" -P 4) ;;
        esac
        echo "$prof,$name,$test,$run,$r,," >> "$OUT"
        printf '[%s] %-9s run %d %-4s %8s Mbit/s\n' "$prof" "$name" "$run" "$test" "${r%%,*}"
        sleep 1
      done
    done
  done
done

echo
echo "results: $OUT"
python3 "$HERE/summarize.py" "$OUT"
