#!/bin/sh
# Overseer M1 capability probe. Run as root on the device:
#   adb shell su -c 'sh /data/local/tmp/01_caps.sh'
set -u

echo "== identity =="
id

echo "== netns =="
readlink /proc/self/ns/net 2>/dev/null || cat /proc/self/ns/net 2>/dev/null || true

echo "== interfaces =="
ip -br link 2>/dev/null || ip link

echo "== addresses =="
ip -br addr 2>/dev/null || ip addr

echo "== default route =="
ip route 2>/dev/null

echo "== tc: netem / tbf / clsact on veth =="
ip link add ovs0 type veth peer name ovs1 2>&1
ip link set ovs0 up 2>&1
ip link set ovs1 up 2>&1
tc qdisc add dev ovs0 root netem delay 5ms 1ms 2>&1 && echo NETEM_OK || echo NETEM_FAIL
tc qdisc add dev ovs0 handle 10: parent 1: tbf rate 2mbit burst 32kbit latency 40ms 2>&1 && echo TBF_OK || echo TBF_FAIL
tc qdisc add dev ovs0 ingress 2>&1 && echo CLSACT_INGRESS_OK || echo CLSACT_INGRESS_FAIL
ip link del ovs0 2>&1

echo "== nftables / iptables =="
command -v nft >/dev/null 2>&1 && nft list ruleset 2>&1 | head -5 || echo "nft binary: absent"
command -v iptables >/dev/null 2>&1 && iptables -w -L -n 2>&1 | head -5 || echo "iptables binary: absent"
command -v ip6tables >/dev/null 2>&1 && ip6tables -w -L -n 2>&1 | head -3 || true

echo "== wifi netlink tools =="
command -v iw >/dev/null 2>&1 && iw dev 2>&1 || echo "iw absent (nl80211 direct)"

echo "== bluetooth =="
command -v hcitool >/dev/null 2>&1 && hcitool dev || ls /dev/hci* 2>/dev/null || echo "bt devices not visible"

echo "== selinux =="
getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || echo "selinux info n/a"
