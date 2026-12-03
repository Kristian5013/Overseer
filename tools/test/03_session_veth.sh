#!/bin/sh
# 03_session_veth.sh — M2 host golden test.
#
# Golden state (spec section 11): session apply -> verify -> stop ->
# residual diff 0, plus the SIGTERM auto-restore path.
#
# Root-qdisc model: kernel default root has handle 0 and is never
# deleted, only replaced; deleting a non-zero root re-installs it.
# Session qdiscs use handle 1: — so residual diff 0 = root back to
# "0:4294967295 <default kind>".
#
# Run as root from the repo root:   pkexec sh tools/test/03_session_veth.sh

set -u
cd "$(dirname "$0")/../.."

DEV=vethovs
PEER=vethovs_p
SOCK=/tmp/ovs_m2.sock
CLI="python3 tools/test/ovr_cli.py $SOCK"

pass=0
fail=0
ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; fail=$((fail + 1)); }

expect() { # expect <needle> <haystack> <label>
  case "$2" in
    *"$1"*) ok "$3" ;;
    *) bad "$3 (got: $2)" ;;
  esac
}

expect_not() {
  case "$2" in
    *"$1"*) bad "$3 (got: $2)" ;;
    *) ok "$3" ;;
  esac
}

ip link del "$DEV" 2>/dev/null
ip link add "$DEV" type veth peer name "$PEER" || { echo "cannot create veth"; exit 1; }
ip link set "$PEER" down
ip link set "$DEV" up

./build/overseerd --socket "$SOCK" >/tmp/ovs_m2.log 2>&1 &
D=$!
sleep 0.4
if kill -0 "$D" 2>/dev/null; then ok "daemon started"; else bad "daemon died: $(cat /tmp/ovs_m2.log)"; fi

# baseline: kernel default root qdisc, handle 0
r=$($CLI '{"cmd":"net.tc.show","args":{"dev":"vethovs"}}')
expect 'noqueue' "$r" "baseline: kernel default root qdisc present"
expect '0:4294967295' "$r" "baseline: root handle is 0"

# 1. mutation outside a session -> refused, kernel untouched
r=$($CLI '{"cmd":"net.tc.add","args":{"dev":"vethovs","kind":"pfifo_fast"}}')
expect 'no active session' "$r" "tc.add without session refused"
r=$($CLI '{"cmd":"net.tc.show","args":{"dev":"vethovs"}}')
expect '0:4294967295' "$r" "refusal left kernel state untouched"

# 2. session: apply -> verify -> stop -> residual diff 0
r=$($CLI '{"cmd":"session.start","args":{"name":"m2test"}}')
expect '"ok":true' "$r" "session.start"
r=$($CLI '{"cmd":"net.tc.add","args":{"dev":"vethovs","kind":"noqueue"}}')
expect '"ok":true' "$r" "tc.add inside session"
expect '"before":"noqueue"' "$r" "before-state captured"
r=$($CLI '{"cmd":"net.tc.show","args":{"dev":"vethovs"}}')
expect '1:4294967295 noqueue' "$r" "session qdisc grafted at handle 1:"
r=$($CLI '{"cmd":"session.status"}')
expect 'vethovs:root:qdisc:noqueue' "$r" "mutation recorded in session"
r=$($CLI '{"cmd":"session.stop"}')
expect '"failures":0' "$r" "session.stop clean"
r=$($CLI '{"cmd":"net.tc.show","args":{"dev":"vethovs"}}')
expect '0:4294967295' "$r" "residual diff = 0: root back to handle 0"
expect 'noqueue' "$r" "residual diff = 0: default kind restored"

# 3. SIGTERM auto-restore
$CLI '{"cmd":"session.start","args":{"name":"m2term"}}' >/dev/null
$CLI '{"cmd":"net.tc.add","args":{"dev":"vethovs","kind":"pfifo_fast"}}' >/dev/null
kill -TERM "$D"
sleep 0.6
grep -q "auto-restore on exit" /tmp/ovs_m2.log && ok "SIGTERM triggered auto-restore" || bad "no auto-restore log"
r=$($CLI '{"cmd":"net.tc.show","args":{"dev":"vethovs"}}' 2>/dev/null)
case "$r" in
  CONNECTION_FAILED|"") ok "daemon exited (socket gone)" ;;
  *) bad "daemon still running after SIGTERM ($r)" ;;
esac

# 4. final kernel state: default root, handle 0
tc qdisc show dev "$DEV" 2>/dev/null | grep -q 'noqueue 0: root' && ok "kernel clean: default root restored" || bad "kernel not clean: $(tc qdisc show dev $DEV 2>/dev/null)"

rm -f "$SOCK"
ip link del "$DEV" 2>/dev/null
echo "== $pass passed, $fail failed =="
[ "$fail" -eq 0 ]
