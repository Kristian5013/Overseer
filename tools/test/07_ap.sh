#!/bin/sh
# 07_ap.sh — M3b host golden test: softap lifecycle over nl80211.
#
# wifi.ap.start (NEW_INTERFACE + link up + START_AP) / wifi.ap.stop /
# session undo / wifi.iface.add + wifi.status iftype checks.
#
# Run as root from the repo root:  pkexec sh tools/test/07_ap.sh
#
# Host notes (verified live, Dec 2026):
# - world regdomain (country 00) makes 5G channels no-IR => the AP can
#   only beacon on 2.4G; the test pins freq 2412 (ch1).
# - iwlwifi transmits the beacon-head template addresses verbatim:
#   ap_create fills addr1/2/3 (broadcast + vif MAC) — zeroed addr2/3
#   made the AP invisible over the air.
# - wpa_supplicant/NM grab foreign wifi vifs (AP flips to managed,
#   link-up EBUSY). Best with them stopped; the iftype assertion may
#   race otherwise.
# - DEL_INTERFACE is deferred: pause between ap.stop and a same-name
#   ap.start (~1.2s below).

set -u
cd "$(dirname "$0")/../.."

DEV=$(ip -o link 2>/dev/null | awk -F': ' '{print $2}' | grep '^wlp' | head -1)
if [ -z "$DEV" ]; then
  echo "SKIP: no wlp* wifi interface on this host"
  exit 0
fi

# wpa_supplicant/NetworkManager grab foreign wifi vifs (an AP vif flips
# to managed, link-up goes EBUSY). Stop them for the test and restore on
# exit — the EXIT trap covers every exit path below.
WPA_RESTORE=0
if systemctl is-active --quiet wpa_supplicant 2>/dev/null; then
  WPA_RESTORE=1
  systemctl stop wpa_supplicant NetworkManager 2>/dev/null
  trap '[ "$WPA_RESTORE" = "1" ] && systemctl start wpa_supplicant NetworkManager 2>/dev/null' EXIT
fi

TMPDIR_DIR="${TMPDIR:-/tmp}"
SOCK="$TMPDIR_DIR/ovs_m7.sock"
LOG="$TMPDIR_DIR/ovs_m7.log"
CLI="python3 tools/test/ovr_cli.py $SOCK"

pass=0
fail=0
ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; fail=$((fail + 1)); }

expect() {
  case "$2" in
  *"$1"*) ok "$3" ;;
  *) bad "$3 (got: $2)" ;;
  esac
}

./build/overseerd --socket "$SOCK" >"$LOG" 2>&1 &
D=$!
sleep 0.4
if kill -0 "$D" 2>/dev/null; then
  ok "daemon started"
else
  bad "daemon died: $(cat "$LOG")"
  exit 1
fi

# cleanup of leftovers from earlier runs (idempotent stop)
$CLI '{"cmd":"wifi.ap.stop","args":{"ifname":"ovsap0"}}' >/dev/null 2>&1
$CLI '{"cmd":"wifi.ap.stop","args":{"ifname":"ovsap1"}}' >/dev/null 2>&1
sleep 1.2

# 1. ap.start outside a session -> refused
r=$($CLI '{"cmd":"wifi.ap.start","args":{"parent":"'"$DEV"'","ifname":"ovsap0","ssid":"OVS-EVIL","freq_mhz":2412}}')
expect 'no active session' "$r" "ap.start without session refused"

# 2. session + ap.start
r=$($CLI '{"cmd":"session.start","args":{"name":"ap1"}}')
expect '"ap1"' "$r" "session start"
r=$($CLI '{"cmd":"wifi.ap.start","args":{"parent":"'"$DEV"'","ifname":"ovsap0","ssid":"OVS-EVIL","freq_mhz":2412}}')
expect '"ok":true' "$r" "ap.start ok"
expect 'ovsap0' "$r" "ap.start reports ifname"

# 3. the vif exists, is UP, and reads back as an AP
if ip link show ovsap0 2>/dev/null | grep -q 'UP'; then
  ok "ovsap0 exists and is UP"
else
  bad "ovsap0 missing or down"
fi
r=$($CLI '{"cmd":"wifi.status","args":{"dev":"ovsap0"}}')
expect '"iftype":"ap"' "$r" "status: ovsap0 is an AP"
expect 'OVS-EVIL' "$r" "status: AP ssid"
expect '"freq_mhz":2412' "$r" "status: AP freq 2412"

# 4. a station vif reads back as a station
r=$($CLI '{"cmd":"wifi.iface.add","args":{"parent":"'"$DEV"'","ifname":"ovsap1","iftype":"station"}}')
expect '"ok":true' "$r" "iface.add station ok"
r=$($CLI '{"cmd":"wifi.status","args":{"dev":"ovsap1"}}')
expect '"iftype":"station"' "$r" "status: ovsap1 is a station"

# 5. explicit stop + idempotency
r=$($CLI '{"cmd":"wifi.ap.stop","args":{"ifname":"ovsap0"}}')
expect '"removed":true' "$r" "ap.stop removes"
r=$($CLI '{"cmd":"wifi.ap.stop","args":{"ifname":"ovsap0"}}')
expect '"removed":true' "$r" "ap.stop idempotent"
$CLI '{"cmd":"wifi.ap.stop","args":{"ifname":"ovsap1"}}' >/dev/null 2>&1
sleep 1.2

# 6. session.stop: undo ap.del/iface.del on gone ifaces = clean
r=$($CLI '{"cmd":"session.stop","args":{}}')
expect '"failures":0' "$r" "session.stop undo clean"

# 7. ap.start again after a stop (deferred-delete pause)
r=$($CLI '{"cmd":"session.start","args":{"name":"ap2"}}')
expect '"ap2"' "$r" "session start 2"
r=$($CLI '{"cmd":"wifi.ap.start","args":{"parent":"'"$DEV"'","ifname":"ovsap0","ssid":"OVS-EVIL","freq_mhz":2412}}')
expect '"ok":true' "$r" "ap.start after stop ok"
$CLI '{"cmd":"wifi.ap.stop","args":{"ifname":"ovsap0"}}' >/dev/null 2>&1
r=$($CLI '{"cmd":"session.stop","args":{}}')
expect '"failures":0' "$r" "session.stop 2 clean"

kill "$D" 2>/dev/null
wait "$D" 2>/dev/null
echo "07_ap: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
