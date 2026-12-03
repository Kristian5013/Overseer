#!/bin/sh
# 05_route_nat.sh — M2 host golden test: default-route + MASQUERADE
# session mutations (net.route / net.nat) with clean undo.
#
# Covers the M2 live recipe (docs/poc-network.md): Android main table
# needs an explicit default (net.route), and the victim's outbound flow
# must be MASQUERADEd at the phone (net.nat).
#
# Run as root from the repo root:  pkexec sh tools/test/05_route_nat.sh

set -u
cd "$(dirname "$0")/../.."

DEV=vethovs5
PEER=vethovs5_p
GW=10.7.1.1
VICTIM=10.7.1.99
SOCK=/tmp/ovs_m5.sock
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

expect_not() {
  case "$2" in
  *"$1"*) bad "$3" ;;
  *) ok "$3" ;;
  esac
}

ip link del "$DEV" 2>/dev/null
ip link add "$DEV" type veth peer name "$PEER" || { echo "cannot create veth"; exit 1; }
ip link set "$PEER" down
ip link set "$DEV" up
ip addr add "$GW/24" dev "$DEV"

# clean pre-state
iptables -t nat -D POSTROUTING -s "$VICTIM" -j MASQUERADE 2>/dev/null
ip route del default via "$GW" dev "$DEV" 2>/dev/null

./build/overseerd --socket "$SOCK" >/tmp/ovs_m5.log 2>&1 &
D=$!
sleep 0.4
if kill -0 "$D" 2>/dev/null; then ok "daemon started"; else bad "daemon died: $(cat /tmp/ovs_m5.log)"; fi

# 1. mutations outside a session -> refused
r=$($CLI '{"cmd":"net.route","args":{"dev":"'"$DEV"'","gw":"'"$GW"'"}}')
expect 'no active session' "$r" "net.route without session refused"
r=$($CLI '{"cmd":"net.nat","args":{"src":"'"$VICTIM"'"}}')
expect 'no active session' "$r" "net.nat without session refused"

# 2. session: apply both, verify kernel state, stop, verify residual
r=$($CLI '{"cmd":"session.start","args":{"name":"routenat"}}')
expect '"ok":true' "$r" "session.start"
r=$($CLI '{"cmd":"net.route","args":{"dev":"'"$DEV"'","gw":"'"$GW"'"}}')
expect '"ok":true' "$r" "net.route add"
ip route show table main | grep -q "default via $GW dev $DEV" \
  && ok "kernel: default route in main table" || bad "kernel: default route not installed"
r=$($CLI '{"cmd":"net.nat","args":{"src":"'"$VICTIM"'"}}')
expect '"ok":true' "$r" "net.nat add"
iptables -t nat -C POSTROUTING -s "$VICTIM" -j MASQUERADE 2>/dev/null \
  && ok "kernel: MASQUERADE rule present" || bad "kernel: MASQUERADE rule missing"
r=$($CLI '{"cmd":"net.neigh","args":{"dev":"'"$DEV"'","ip":"'"$VICTIM"'","mac":"02:aa:bb:cc:dd:ee"}}')
expect '"ok":true' "$r" "net.neigh pin"
ip neigh show "$VICTIM" dev "$DEV" 2>/dev/null | grep -q PERMANENT \
  && ok "kernel: neighbour entry PERMANENT" || bad "kernel: neighbour entry not PERMANENT"
r=$($CLI '{"cmd":"session.status"}')
expect "route:default:via:$GW" "$r" "session.status lists route mutation"
expect "MASQUERADE:$VICTIM" "$r" "session.status lists nat mutation"
expect "neigh:$VICTIM" "$r" "session.status lists neigh mutation"

# 3. stop -> both undone
r=$($CLI '{"cmd":"session.stop"}')
expect '"ok":true' "$r" "session.stop"
expect_not 'failed' "$r" "stop report: no undo failures"
ip route show table main | grep -q "default via $GW dev $DEV" \
  && bad "residual: default route still in main" || ok "residual: default route gone"
iptables -t nat -C POSTROUTING -s "$VICTIM" -j MASQUERADE 2>/dev/null \
  && bad "residual: MASQUERADE rule still present" || ok "residual: MASQUERADE rule gone"
ip neigh show "$VICTIM" dev "$DEV" 2>/dev/null | grep -q PERMANENT \
  && bad "residual: neighbour pin still present" || ok "residual: neighbour pin gone"

# 4. re-add via session, stop again -> idempotent undo on second stop
r=$($CLI '{"cmd":"session.start","args":{"name":"routenat2"}}')
r=$($CLI '{"cmd":"net.route","args":{"dev":"'"$DEV"'","gw":"'"$GW"'"}}')
expect '"ok":true' "$r" "net.route re-add"
r=$($CLI '{"cmd":"net.nat","args":{"src":"'"$VICTIM"'"}}')
expect '"ok":true' "$r" "net.nat re-add"
r=$($CLI '{"cmd":"net.neigh","args":{"dev":"'"$DEV"'","ip":"'"$VICTIM"'","mac":"02:aa:bb:cc:dd:ee"}}')
expect '"ok":true' "$r" "net.neigh re-add"
r=$($CLI '{"cmd":"session.stop"}')
expect '"ok":true' "$r" "second session.stop"
expect_not 'failed' "$r" "second stop report: no undo failures"

kill "$D" 2>/dev/null
sleep 0.2
ip link del "$DEV" 2>/dev/null

echo "----"
echo "05_route_nat: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
