#!/bin/sh
# 04_throttle_func.sh — functional check: traffic through the u32 filter
# actually lands in the htb class (kernel-side counter), on a veth pair.
#
# Topology: DEV (host) = 10.7.0.1 carries the session (htb root + class +
# filter). The peer end lives in a netns (10.7.0.2). Pings from the netns to
# the host make the HOST's replies traverse DEV's root qdisc (dst=10.7.0.2),
# which the filter diverts to class 1:10.
#
# NOTE: pinging between two IPs on the SAME host takes the local/loopback
# path and never touches the veth TX qdisc — that is why the peer side is in
# a netns.
set -u
cd "$(dirname "$0")/../.."
DEV=vethovs4
PEER=vethovs4_p
NS=ovs7
SOCK=/tmp/ovs_m4.sock
CLI="python3 tools/test/ovr_cli.py $SOCK"
pass=0; fail=0
ok() { echo "PASS: $1"; pass=$((pass+1)); }
bad() { echo "FAIL: $1"; fail=$((fail+1)); }

cleanup() {
  kill -TERM "$D" 2>/dev/null
  sleep 0.3
  rm -f "$SOCK"
  ip netns del "$NS" 2>/dev/null
  ip link del "$DEV" 2>/dev/null
}
trap 'cleanup' EXIT

ip netns del "$NS" 2>/dev/null
ip link del "$DEV" 2>/dev/null
ip link add "$DEV" type veth peer name "$PEER" || exit 1
ip netns add "$NS"
ip link set "$PEER" netns "$NS"
ip netns exec "$NS" ip addr add 10.7.0.2/24 dev "$PEER"
ip netns exec "$NS" ip link set "$PEER" up
ip netns exec "$NS" ip link set lo up
ip link set "$DEV" up
ip addr add 10.7.0.1/24 dev "$DEV"

./build/overseerd --socket "$SOCK" >/tmp/ovs_m4.log 2>&1 &
D=$!
sleep 0.4

$CLI '{"cmd":"session.start","args":{"name":"func"}}' >/dev/null
$CLI '{"cmd":"net.tc.add","args":{"dev":"vethovs4","kind":"htb"}}' >/dev/null
$CLI '{"cmd":"net.tc.class","args":{"dev":"vethovs4","minor":10,"rate_bps":2000000}}' >/dev/null
$CLI '{"cmd":"net.tc.filter","args":{"dev":"vethovs4","dst":"10.7.0.2","minor":10}}' >/dev/null

# kernel-visible dump must say "protocol ip"
f=$(tc -s filter show dev "$DEV" 2>/dev/null)
case "$f" in
  *"protocol ip"*) ok "kernel dump shows protocol ip" ;;
  *) bad "kernel dump protocol (got: $f)" ;;
esac
# minor 10 decimal is displayed as 1:a in hex by iproute2
case "$f" in
  *"flowid 1:a"*|*"flowid 1:10"*) ok "filter diverts to class 1:10" ;;
  *) bad "no flowid 1:10 in: $f" ;;
esac
# rate must be ~2Mbit, not 16Mbit (tc_ratespec.rate is bytes/sec)
c=$(tc class show dev "$DEV" 2>/dev/null)
case "$c" in
  *"rate 2Mbit"*) ok "class rate is 2Mbit (no x8 error)" ;;
  *) bad "class rate wrong (got: $c)" ;;
esac

# 40 pings from the netns: the host's 40 replies must all be counted on
# class 1:10 (they are the packets that traverse DEV's root qdisc)
sleep 0.5
ip netns exec "$NS" ping -c 40 -i 0.05 10.7.0.1 >/dev/null 2>&1
sent=$(tc -s class show dev "$DEV" 2>/dev/null | grep "Sent" | head -1)
case "$sent" in
  "Sent 0 bytes"*) bad "class sent 0 (filter not matching): $sent" ;;
  *"40"*) ok "class counted all 40 packets: $sent" ;;
  *) bad "class counter unexpected: $sent" ;;
esac

# session stop must clean up: filter, class, root — all rc 0
r=$($CLI '{"cmd":"session.stop"}')
case "$r" in
  *'"failures":0'*) ok "session.stop clean" ;;
  *) bad "session.stop: $r" ;;
esac
tc qdisc show dev "$DEV" 2>/dev/null | grep -q "noqueue 0: root" \
  && ok "root restored" || bad "root not restored"
[ -z "$(tc class show dev $DEV 2>/dev/null)" ] && ok "classes clean" || bad "residual classes"
[ -z "$(tc filter show dev $DEV 2>/dev/null)" ] && ok "filters clean" || bad "residual filters"

echo "== $pass passed, $fail failed =="
[ "$fail" -eq 0 ]
