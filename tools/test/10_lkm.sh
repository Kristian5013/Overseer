#!/bin/sh
# 10_lkm.sh — M6 LKM test: the nf_hook flow-marking fast path.
#
# Builds tools/lkm/overseer.ko against the GKI tree (android15-6.6), loads
# it on the phone via KernelSU `ksud insmod` (kallsyms access), and verifies
# the nf_hook fast path: the PRE_ROUTING load message, the `marked` counter
# climbing with traffic, and the mark/proto module params (insmod args and
# sysfs writes). SKIPs when the phone or the build deps are absent.
#
# Run:  sh tools/test/10_lkm.sh        (from the repo root)

set -u
cd "$(dirname "$0")/../.."

ADB="${ADB:-adb}"
command -v "$ADB" >/dev/null 2>&1 || ADB=/home/kristian/pt/platform-tools/adb
[ -x "$ADB" ] || { echo "SKIP: no adb"; exit 0; }
SERIAL="${SERIAL:-R3CY10HC0LB}"
[ "$("$ADB" -s "$SERIAL" get-state 2>/dev/null)" = "device" ] || {
  echo "SKIP: phone $SERIAL not present"; exit 0; }

KSU=/data/adb/ksu/bin/ksud
KO_REMOTE=/data/local/tmp/overseer.ko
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
# sh <command> — run as root on the phone (no single quotes inside).
sh() { "$ADB" -s "$SERIAL" shell "su -c '$1'" 2>&1; }
num() { sh "$1" | tr -d ' \r' | tail -1; }

# Build overseer.ko against the GKI tree when the deps are present.
GKI=/mnt/data/gki/common
NDKBIN=/home/kristian/pt/android-ndk-r30/toolchains/llvm/prebuilt/linux-x86_64/bin
if [ -d "$GKI" ] && [ -x "$NDKBIN/clang" ]; then
  (cd tools/lkm && PATH="$NDKBIN:$PATH" make >/dev/null 2>&1)
fi
[ -f tools/lkm/overseer.ko ] || { echo "SKIP: no overseer.ko (GKI/NDK absent)"; exit 0; }
"$ADB" -s "$SERIAL" push tools/lkm/overseer.ko "$KO_REMOTE" >/dev/null 2>&1

# Fresh load with default params (mark=0x1, proto=0 = mark all IPv4).
sh "rmmod overseer 2>/dev/null; $KSU insmod $KO_REMOTE" >/dev/null
r=$(sh "dmesg | grep -i overseer | tail -1")
has "nf_hook@PRE_ROUTING" "$r" && ok "insmod: nf_hook@PRE_ROUTING registered" ||
  bad "insmod: nf_hook registered ($r)"
has "LKM loaded" "$r" && ok "insmod: load message" || bad "insmod: load message"

# The marked counter climbs with inbound traffic (5 pings -> 5 replies).
# 8.8.8.8 (not the wifi gateway) so the test holds whether the phone is on
# wlan0 or cellular — inbound IPv4 hits the PRE_ROUTING hook either way.
m0=$(num "cat /sys/module/overseer/parameters/marked")
sh "ping -c 5 -W 1 8.8.8.8 >/dev/null 2>&1" >/dev/null
m1=$(num "cat /sys/module/overseer/parameters/marked")
if [ "${m1:-0}" -ge "$(( ${m0:-0} + 5 ))" ] 2>/dev/null; then
  ok "marked counter climbs ($m0 -> $m1)"
else
  bad "marked counter ($m0 -> $m1)"
fi

# Default params are readable.
mk=$(num "cat /sys/module/overseer/parameters/mark")
pr=$(num "cat /sys/module/overseer/parameters/proto")
[ "$mk" = "1" ] && [ "$pr" = "0" ] && ok "params default mark=1 proto=0" ||
  bad "params default (mark=$mk proto=$pr)"

# insmod args override the params.
sh "rmmod overseer 2>/dev/null; $KSU insmod $KO_REMOTE mark=0x7 proto=17" >/dev/null
mk=$(num "cat /sys/module/overseer/parameters/mark")
pr=$(num "cat /sys/module/overseer/parameters/proto")
[ "$mk" = "7" ] && [ "$pr" = "17" ] && ok "insmod args mark=7 proto=17" ||
  bad "insmod args (mark=$mk proto=$pr)"

# A sysfs write changes the mark live.
sh "echo 3 > /sys/module/overseer/parameters/mark" >/dev/null
mk=$(num "cat /sys/module/overseer/parameters/mark")
[ "$mk" = "3" ] && ok "sysfs mark write" || bad "sysfs mark write ($mk)"

# Leave the module loaded with defaults for the rest of the session.
sh "rmmod overseer 2>/dev/null; $KSU insmod $KO_REMOTE" >/dev/null

echo "10_lkm: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
