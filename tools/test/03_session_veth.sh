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

# 3. throttle session: htb root + class + u32 filter, cross-checked
#    against the iproute2 CLI (independent reader of kernel state)
r=$($CLI '{"cmd":"session.start","args":{"name":"m2throttle"}}')
expect '"ok":true' "$r" "throttle: session.start"
r=$($CLI '{"cmd":"net.tc.add","args":{"dev":"vethovs","kind":"htb"}}')
expect '"ok":true' "$r" "throttle: htb root grafted"
r=$($CLI '{"cmd":"net.tc.class","args":{"dev":"vethovs","minor":10,"rate_bps":2000000}}')
expect '"ok":true' "$r" "throttle: htb class 1:10 @2mbit"
# iproute2 >=7 displays classid minors in hex: minor 10 decimal = "1:a";
# the dump line is "class htb 1:a root ..." (kind before classid)
tc class show dev "$DEV" 2>/dev/null | grep -qE '^class htb 1:(a|10) ' \
  && ok "throttle: kernel shows 1:10 htb (tc CLI)" \
  || bad "throttle: tc class show: $(tc class show dev $DEV 2>/dev/null)"
r=$($CLI '{"cmd":"net.tc.filter","args":{"dev":"vethovs","dst":"192.168.45.142","minor":10}}')
expect '"ok":true' "$r" "throttle: u32 filter -> 1:10"
f=$(tc filter show dev "$DEV" 2>/dev/null)
expect 'u32' "$f" "throttle: kernel shows u32 filter"
# 192.168.45.142 as u32 hex = c0a82d8e (iproute2 may show either form)
case "$f" in
  *c0a82d8e*|*192.168.45.142*) ok "throttle: filter matches dst 192.168.45.142" ;;
  *) bad "throttle: filter dst missing (got: $f)" ;;
esac
case "$f" in
  *"flowid 1:a"*|*"flowid 1:10"*) ok "throttle: filter diverts to class 1:10" ;;
  *) bad "throttle: no flowid 1:10 (got: $f)" ;;
esac
r=$($CLI '{"cmd":"session.stop"}')
expect '"failures":0' "$r" "throttle: session.stop clean (filter->class->root undo)"
tc qdisc show dev "$DEV" 2>/dev/null | grep -q 'noqueue 0: root' \
  && ok "throttle: root back to default noqueue" \
  || bad "throttle: root not default: $(tc qdisc show dev $DEV 2>/dev/null)"
[ -z "$(tc class show dev $DEV 2>/dev/null)" ] \
  && ok "throttle: classes cleaned up" || bad "throttle: residual classes: $(tc class show dev $DEV)"
[ -z "$(tc filter show dev $DEV 2>/dev/null)" ] \
  && ok "throttle: filters cleaned up" || bad "throttle: residual filters: $(tc filter show dev $DEV)"

# 4. tc.class refused when root is not htb
$CLI '{"cmd":"session.start","args":{"name":"m2nhtb"}}' >/dev/null
$CLI '{"cmd":"net.tc.add","args":{"dev":"vethovs","kind":"noqueue"}}' >/dev/null
r=$($CLI '{"cmd":"net.tc.class","args":{"dev":"vethovs","minor":10,"rate_bps":2000000}}')
expect 'need htb' "$r" "tc.class on non-htb root refused"
r=$($CLI '{"cmd":"session.stop"}')
expect '"failures":0' "$r" "nhtb session stop clean"

# 5. SIGTERM auto-restore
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

# 6. final kernel state: default root, handle 0
tc qdisc show dev "$DEV" 2>/dev/null | grep -q 'noqueue 0: root' && ok "kernel clean: default root restored" || bad "kernel not clean: $(tc qdisc show dev $DEV 2>/dev/null)"

rm -f "$SOCK"
ip link del "$DEV" 2>/dev/null
echo "== $pass passed, $fail failed =="
[ "$fail" -eq 0 ]
