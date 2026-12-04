#!/bin/sh
# 06_wifi.sh — M3a host golden test: nl80211 read path
# (wifi.status / wifi.stations / wifi.scan / wifi.survey) against the
# host's real wifi device (wlp*).
#
# Run as root from the repo root:  pkexec sh tools/test/06_wifi.sh
# Skips cleanly when the host has no wifi interface.

set -u
cd "$(dirname "$0")/../.."

DEV=$(ip -o link 2>/dev/null | awk -F': ' '{print $2}' | grep '^wlp' | head -1)
if [ -z "$DEV" ]; then
  echo "SKIP: no wlp* wifi interface on this host"
  exit 0
fi

TMPDIR_DIR="${TMPDIR:-/tmp}"
SOCK="$TMPDIR_DIR/ovs_m6.sock"
LOG="$TMPDIR_DIR/ovs_m6.log"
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

# 0. version bump
r=$($CLI '{"cmd":"core.status","args":{}}')
expect '"0.2.0-m3"' "$r" "version 0.2.0-m3"

# 1. wifi.status
r=$($CLI "{\"cmd\":\"wifi.status\",\"args\":{\"dev\":\"$DEV\"}}")
expect '"ok":true' "$r" "wifi.status ok"
expect '"iftype"' "$r" "wifi.status has iftype"
if echo "$r" | grep -q '"iftype":"station"'; then
  expect '"bssid":"' "$r" "status: station mode has bssid"
  case "$r" in
  '"bssid":""'*) bad "status: bssid empty" ;;
  *) ok "status: bssid present" ;;
  esac
fi
case "$r" in
'"signal_mbm":-1'*) bad "status: no signal reported" ;;
*) ok "status: signal_mbm reported" ;;
esac
case "$r" in
'"freq_mhz":0'*) bad "status: freq_mhz missing" ;;
*) ok "status: freq_mhz reported" ;;
esac

# 2. wifi.stations
r=$($CLI "{\"cmd\":\"wifi.stations\",\"args\":{\"dev\":\"$DEV\"}}")
expect '"ok":true' "$r" "wifi.stations ok"
case "$r" in
*'"count":0'*) bad "stations: zero entries" ;;
*'"count":'*) ok "stations: entries present" ;;
*) bad "stations: no count (got: $r)" ;;
esac

# 3. wifi.scan — the AP we are associated with must appear
ASSOC_BSSID=$(iw dev "$DEV" link 2>/dev/null | awk '/AP / {print $2}')
r=$($CLI "{\"cmd\":\"wifi.scan\",\"args\":{\"dev\":\"$DEV\",\"wait_ms\":4000}}")
expect '"ok":true' "$r" "wifi.scan ok"
case "$r" in
*'"count":0'*) bad "scan: zero bss" ;;
*) ok "scan: bss present" ;;
esac
if [ -n "$ASSOC_BSSID" ]; then
  expect "$ASSOC_BSSID" "$r" "scan: associated BSSID visible"
fi
# an SSID must have been parsed from the IEs of at least one entry
echo "$r" | grep -q '"ssid":"[^"]' \
  && ok "scan: ssid parsed from IEs" || bad "scan: no ssid in any bss entry"
# BSS signal must be plausible mBm: negative, not an &0xFF artifact
if echo "$r" | grep -qE '"signal_mbm":-[0-9]+'; then
  ok "scan: bss signal is negative mBm"
else
  bad "scan: no negative bss signal (got: $r)"
fi

# 4. wifi.survey — the kernel may legitimately have no survey stats
# (mac80211 clears them on channel switch); require ok, and freq_mhz
# when entries are present.
r=$($CLI "{\"cmd\":\"wifi.survey\",\"args\":{\"dev\":\"$DEV\"}}")
expect '"ok":true' "$r" "wifi.survey ok"
case "$r" in
*'"count":0'*) ok "survey: empty (no kernel survey data)" ;;
*'"count":'*)
  if echo "$r" | grep -q '"freq_mhz":0'; then
    bad "survey: entry without freq_mhz"
  else
    ok "survey: channels with freq"
  fi
  ;;
*) bad "survey: no count (got: $r)" ;;
esac

# 5. invalid dev
r=$($CLI '{"cmd":"wifi.status","args":{"dev":"nosuchdev0"}}')
expect '"ok":false' "$r" "wifi.status rejects unknown dev"

kill "$D" 2>/dev/null
wait "$D" 2>/dev/null
echo "06_wifi: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
