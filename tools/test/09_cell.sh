#!/bin/sh
# 09_cell.sh — M5a cell read-path test (phone-driven).
#
# cell shells out to `dumpsys telephony.registry` + `dumpsys isub` (Android
# telephony; the host has neither, and the modem is radio-HAL-owned so there
# is no raw QMI/diag in userspace). Runs against the daemon on the phone over
# `adb forward tcp:12345`. SKIPs cleanly when the phone/daemon is absent.
#
# Run:  sh tools/test/09_cell.sh        (from the repo root)

set -u
cd "$(dirname "$0")/../.."

ADB="${ADB:-adb}"
command -v "$ADB" >/dev/null 2>&1 || ADB=/home/kristian/pt/platform-tools/adb
[ -x "$ADB" ] || { echo "SKIP: no adb"; exit 0; }

CLI="python3 tools/test/ovr_cli.py tcp:127.0.0.1:12345"

pass=0
fail=0
ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; fail=$((fail + 1)); }

has() {
  case "$2" in
  *"$1"*) return 0 ;;
  *) return 1 ;;
  esac
}

r=$($CLI '{"cmd":"cell.status","args":{}}' 2>/dev/null)
if ! has '"ok":true' "$r"; then
  echo "SKIP: phone daemon not reachable on tcp:12345 (got: $r)"
  exit 0
fi
ok "phone daemon reachable"

# cell.status: service state, operator, radio technology
has '"voice_reg"' "$r" && ok "cell.status: voice_reg" || bad "cell.status: voice_reg"
has '"data_reg"' "$r" && ok "cell.status: data_reg" || bad "cell.status: data_reg"
has '"operator"' "$r" && ok "cell.status: operator" || bad "cell.status: operator"
has '"rat_voice"' "$r" && ok "cell.status: rat_voice" || bad "cell.status: rat_voice"
has '"mcc"' "$r" && ok "cell.status: mcc" || bad "cell.status: mcc"
has '"data_conn_state"' "$r" && ok "cell.status: data_conn_state" ||
  bad "cell.status: data_conn_state"

# cell.signal: serving-cell signal strength
r=$($CLI '{"cmd":"cell.signal","args":{}}')
has '"rsrp"' "$r" && ok "cell.signal: rsrp" || bad "cell.signal: rsrp"
has '"rsrq"' "$r" && ok "cell.signal: rsrq" || bad "cell.signal: rsrq"
has '"rssi"' "$r" && ok "cell.signal: rssi" || bad "cell.signal: rssi"
has '"level"' "$r" && ok "cell.signal: level" || bad "cell.signal: level"
has '"rat":"1' "$r" && ok "cell.signal: rat numeric" || bad "cell.signal: rat"

# cell.cells: serving + neighbour cells
r=$($CLI '{"cmd":"cell.cells","args":{}}')
has '"cells"' "$r" && ok "cell.cells: cells array" || bad "cell.cells: cells"
has '"registered":"YES"' "$r" && ok "cell.cells: serving cell present" ||
  bad "cell.cells: serving cell"
has '"bands"' "$r" && ok "cell.cells: bands" || bad "cell.cells: bands"
has '"rssi"' "$r" && ok "cell.cells: cell signal" || bad "cell.cells: cell signal"

# cell.sim: subscription info
r=$($CLI '{"cmd":"cell.sim","args":{}}')
has '"active_modems"' "$r" && ok "cell.sim: active_modems" || bad "cell.sim: active_modems"
has '"default_sub"' "$r" && ok "cell.sim: default_sub" || bad "cell.sim: default_sub"
has '"iccid_slot0"' "$r" && ok "cell.sim: iccid" || bad "cell.sim: iccid"

# unknown cell cmd -> error, not a crash
r=$($CLI '{"cmd":"cell.nope","args":{}}')
has '"ok":false' "$r" && ok "cell.nope -> error" || bad "cell.nope -> error"

echo "09_cell: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
