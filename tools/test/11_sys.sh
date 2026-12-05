#!/bin/sh
# 11_sys.sh — sys-domain test (phone-driven).
#
# sys shells out to /sys + /proc reads and getprop/setprop/dumpsys
# (SELinux / Doze / AppOps / setprop / LKM loading). Runs against the
# daemon on the phone over `adb forward tcp:12345`. SKIPs when the
# phone/daemon is absent.
#
# Run:  sh tools/test/11_sys.sh        (from the repo root)

set -u
cd "$(dirname "$0")/../.."

ADB="${ADB:-adb}"
command -v "$ADB" >/dev/null 2>&1 || ADB=/home/kristian/pt/platform-tools/adb
[ -x "$ADB" ] || { echo "SKIP: no adb"; exit 0; }
SERIAL="${SERIAL:-R3CY10HC0LB}"
[ "$("$ADB" -s "$SERIAL" get-state 2>/dev/null)" = "device" ] || {
  echo "SKIP: phone $SERIAL not present"; exit 0; }

CLI="python3 tools/test/ovr_cli.py tcp:127.0.0.1:12345"
pass=0
fail=0
ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; fail=$((fail + 1)); }
has() { case "$2" in *"$1"*) return 0 ;; *) return 1 ;; esac; }

r=$($CLI '{"cmd":"sys.selinux","args":{}}' 2>/dev/null)
if ! has '"ok":true' "$r"; then
  echo "SKIP: phone daemon not reachable (got: $r)"; exit 0
fi
ok "phone daemon reachable"

# sys.selinux: mode + enforce
has '"mode"' "$r" && ok "sys.selinux: mode" || bad "sys.selinux: mode"
has '"enforce"' "$r" && ok "sys.selinux: enforce" || bad "sys.selinux: enforce"

# sys.doze: doze state
r=$($CLI '{"cmd":"sys.doze","args":{}}')
has '"doze_state"' "$r" && ok "sys.doze: doze_state" || bad "sys.doze: doze_state"

# sys.lkm: loaded kernel modules
r=$($CLI '{"cmd":"sys.lkm","args":{}}')
has '"modules"' "$r" && ok "sys.lkm: modules array" || bad "sys.lkm: modules"
has '"count"' "$r" && ok "sys.lkm: count" || bad "sys.lkm: count"

# sys.getprop: a property value
r=$($CLI '{"cmd":"sys.getprop","args":{"name":"ro.build.version.release"}}')
has '"value"' "$r" && ok "sys.getprop: value" || bad "sys.getprop: value"
has '"value":"1' "$r" && ok "sys.getprop: android version" ||
  bad "sys.getprop: version"

# sys.setenforce: session-gated flip + undo restores
r0=$($CLI '{"cmd":"sys.selinux","args":{}}')
prior=$(printf '%s' "$r0" | sed -n 's/.*"enforce":\([01]\).*/\1/p')
$CLI '{"cmd":"session.start","args":{"name":"t-sys"}}' >/dev/null
r=$($CLI '{"cmd":"sys.setenforce","args":{"mode":"permissive"}}')
has '"ok":true' "$r" && ok "sys.setenforce: ok" || bad "sys.setenforce: ok"
r=$($CLI '{"cmd":"sys.selinux","args":{}}')
has '"enforce":0' "$r" && ok "sys.setenforce: permissive applied" ||
  bad "sys.setenforce: applied"
r=$($CLI '{"cmd":"session.stop","args":{}}')
has '"failures":0' "$r" && ok "sys.setenforce undo: 0 failures" ||
  bad "sys.setenforce undo"
sleep 0.5
r=$($CLI '{"cmd":"sys.selinux","args":{}}')
if [ "$prior" = "1" ]; then
  has '"enforce":1' "$r" && ok "sys.setenforce undo: restored Enforcing" ||
    bad "sys.setenforce undo: restore"
else
  has '"enforce":0' "$r" && ok "sys.setenforce undo: restored" ||
    bad "sys.setenforce undo: restore"
fi

# error branches
r=$($CLI '{"cmd":"sys.nope","args":{}}')
has '"ok":false' "$r" && ok "sys.nope -> error" || bad "sys.nope -> error"
r=$($CLI '{"cmd":"sys.getprop","args":{}}')
has 'name' "$r" && ok "sys.getprop no-name -> error" || bad "getprop no-name"
$CLI '{"cmd":"session.start","args":{"name":"t-sys2"}}' >/dev/null
r=$($CLI '{"cmd":"sys.setenforce","args":{"mode":"weird"}}')
has 'enforcing|permissive' "$r" && ok "sys.setenforce bad-mode -> error" ||
  bad "setenforce bad-mode"
$CLI '{"cmd":"session.stop","args":{}}' >/dev/null
r=$($CLI '{"cmd":"sys.setenforce","args":{"mode":"permissive"}}')
has 'no active session' "$r" && ok "sys.setenforce no-session -> error" ||
  bad "setenforce no-session"

echo "11_sys: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
