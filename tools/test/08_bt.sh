#!/bin/sh
# 08_bt.sh — M4a Bluetooth read-path test.
#
# bt is PHONE-driven: the module shells out to `dumpsys bluetooth_manager`
# (Android-only; the host has no dumpsys and no hci dev). So this test runs
# against the daemon on the phone over `adb forward tcp:12345`.
#
# Prereq: an adb device + overseerd running on the phone
#   (--socket tcp:0.0.0.0:12345) + `adb forward tcp:12345 tcp:12345`.
# SKIPs cleanly when the phone/daemon is absent.
#
# Run:  sh tools/test/08_bt.sh        (from the repo root)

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

# Is the phone daemon reachable?
r=$($CLI '{"cmd":"bt.status","args":{}}' 2>/dev/null)
if ! has '"ok":true' "$r"; then
  echo "SKIP: phone daemon not reachable on tcp:12345 (got: $r)"
  exit 0
fi
ok "phone daemon reachable"

# bt.status: state + address + name + uptime
has '"state"' "$r" && ok "bt.status: state" || bad "bt.status: state"
has '"address"' "$r" && ok "bt.status: address" || bad "bt.status: address"
has '"name"' "$r" && ok "bt.status: name" || bad "bt.status: name"
has '"uptime"' "$r" && ok "bt.status: uptime" || bad "bt.status: uptime"

# bt.paired: count + devices with addr/name/class
r=$($CLI '{"cmd":"bt.paired","args":{}}')
has '"devices"' "$r" && ok "bt.paired: devices array" || bad "bt.paired: devices"
has '"class":"0x' "$r" && ok "bt.paired: class has 0x prefix" ||
  bad "bt.paired: class 0x prefix"
has '"name"' "$r" && ok "bt.paired: device name" || bad "bt.paired: device name"

# bt.nearby: count + shown + truncated flags
r=$($CLI '{"cmd":"bt.nearby","args":{}}')
has '"count"' "$r" && ok "bt.nearby: count" || bad "bt.nearby: count"
has '"shown"' "$r" && ok "bt.nearby: shown" || bad "bt.nearby: shown"
has '"truncated"' "$r" && ok "bt.nearby: truncated flag" ||
  bad "bt.nearby: truncated flag"

# bt.profiles: non-empty profile list
r=$($CLI '{"cmd":"bt.profiles","args":{}}')
has '"profile"' "$r" && ok "bt.profiles: profiles present" ||
  bad "bt.profiles: profiles present"

# unknown bt cmd -> error, not a crash
r=$($CLI '{"cmd":"bt.nope","args":{}}')
has '"ok":false' "$r" && ok "bt.nope -> error" || bad "bt.nope -> error"

echo "08_bt: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
