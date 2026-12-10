#!/usr/bin/env bash
# Capture traffic for the traffic-analysis study (Г4, Г5, Г6).
#
#   sudo ./capture.sh IFACE "BPF FILTER" SECONDS OUT.pcap
#
# Writes a classic pcap that extract.py reads with no extra tools. Capture
# on the node's WAN interface (the side a censor sees), not on marevo0.
#
# Examples (node side, WAN = eth0):
#   # the tunnel over UDP
#   sudo ./capture.sh eth0 "udp port 51820" 120 marevo-udp.pcap
#   # the tunnel over HTTP/2
#   sudo ./capture.sh eth0 "tcp port 8443"  120 marevo-h2.pcap
#   # the cover service itself (browse/sync against it while this runs)
#   sudo ./capture.sh eth0 "tcp port 443"   120 cover.pcap
#
# For an honest comparison capture the same workload each time (e.g. the
# same file download or the same WebDAV sync), only changing what carries
# it. Then:
#   python3 extract.py marevo-udp.pcap --client <CLIENT_IP> -o marevo.csv
#   python3 extract.py cover.pcap      --client <CLIENT_IP> -o cover.csv
#   python3 analyze.py --reference cover.csv --tunnel marevo.csv
set -euo pipefail

if [[ $# -ne 4 ]]; then
  sed -n '2,20p' "$0"; exit 2
fi
IFACE=$1 FILTER=$2 SECS=$3 OUT=$4
command -v tcpdump >/dev/null || { echo "install tcpdump" >&2; exit 1; }

echo "capturing $IFACE '$FILTER' for ${SECS}s -> $OUT" >&2
# -s 128: headers only (sizes and timing, not payload); -w: classic pcap.
timeout "$SECS" tcpdump -i "$IFACE" -s 128 -w "$OUT" "$FILTER" 2>/tmp/tcpdump.$$ || true
grep -E "packets (captured|received)" /tmp/tcpdump.$$ >&2 || true
rm -f /tmp/tcpdump.$$
echo "done: $OUT" >&2
