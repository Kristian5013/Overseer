# M1 network PoC — S25 Ultra runbook

Goal: prove "significantly stronger than NetCut" on a live network with minimal
artifacts: (1) gateway ARP spoof, (2) per-destination tc throttle, (3) clean
auto-restore.

## Prerequisites

- S25 Ultra: KernelSU root (allow-all), phone on home Wi-Fi.
- Victim device on the same L2 subnet (any phone/laptop).
- `adb` on the laptop.

## Step 0 — capability probe (`tools/poc/01_caps.sh`)

```sh
adb push tools/poc/01_caps.sh /data/local/tmp/01_caps.sh
adb shell su -c 'sh /data/local/tmp/01_caps.sh'
```

Pass criteria: `NETEM_OK`, `TBF_OK`, `CLSACT_INGRESS_OK` (or documented fallback),
`wlan0` visible in the root netns, default route present, nft/iptables backend identified.

Live results (2026-12-03, S25 Ultra / SM-S938N, kernel 6.6.127, home Wi-Fi 192.168.45.0/24):

- root: `uid=0`, `u:r:ksu:s0`, SELinux Enforcing
- netns: **initial netns** (`4026531840`) — `wlan0` directly visible, no netd
  namespace split. No netns work needed for M1.
- `wlan0`: 192.168.45.98/24, MAC `c2:b3:99:d4:e3:10`; default route
  `via 192.168.45.1 dev wlan0` (table `wlan0`); gateway MAC
  `38:f4:5e:13:d9:41` already REACHABLE in the ARP cache.
- tc: `NETEM_OK`, `NETEM_RATE_OK`, `ROOT_TBF_OK`, `CLSACT_INGRESS_OK`.
  Child-level tbf is ENOENT — use root-level htb + classes (verified below).
- Throttle topology verified live: `htb root handle 1:` +
  `class 1:10 htb rate 2mbit` + `tc filter ... handle 0x101 fw classid 1:10`
  (fw filter wants **hex** handle; decimal fails). u32 filters OK; matchall
  not built. Class counters readable via `tc -s class show dev <if>`.
- nftables: no `nft` binary; `iptables` (nft backend) present with Android's
  built-in mangle chains (`connmark_mangle_INPUT`, `wakeupctrl_mangle_INPUT`, …).
  M1 uses iptables mangle MARK; C core goes to libnftnl directly.
- wifi: no `iw` → raw nl80211 netlink (as specced).
- bt: no `/dev/hci*` nodes (qbt2000 nodes present) — investigate in M4.
- Extras: Tailscale `tun1` active, cellular `rmnet_data1` UP.

**All pass criteria met.**

## Step 1 — discovery

`ip neigh` / `ip -s link`: victim MAC + IP, gateway MAC, interface stats.

## Step 2 — gateway spoof

`tools/poc/arp_spoof.c` (AF_PACKET, 802.3): answer every WhoHas(gw_ip) with our MAC
+ 1 Hz keepalive broadcast. Runs as root, stops on SIGTERM.
Verify on victim: `ip neigh show <gw>` → our MAC. Traffic now transits the phone.

## Step 3 — per-destination throttle

- **down:** iptables mangle `POSTROUTING -d <victim> -j MARK --set-mark 0x101` →
  `tc` on `wlan0` egress: `root htb handle 1:` + `class 1:10 htb rate 2mbit`
  (+ netem child for delay/jitter), `tc filter ... handle 0x101 fw classid 1:10`.
  Verified on-device 2026-12-03.
- **up:** `clsact` ingress on `wlan0` + fwmark (depends on `CLSACT_INGRESS_OK`);
  otherwise document the limit and proceed with down only.

## Step 4 — telemetry

`tc -s class dev wlan0` (per-victim byte counters) at 1 s tick → JSON.
This is the prototype of the M2 event feed.

## Step 5 — auto-restore

SIGTERM to `overseerd`: `tc qdisc del`, nft flush, stop the spoof task. Verify:

- `tc -s qdisc show dev wlan0` → baseline
- nft/iptables → empty mangle additions
- victim: gateway MAC back to original within ~10 s (ARP refresh), ping OK,
  throughput back to baseline.

## Risks

- **netd** may reconfigure qdiscs on network events (Wi-Fi roam, DHCP): M1 = short
  sessions; M2 = session netns option.
- **SELinux** denials for AF_PACKET/nft from the KernelSU context: watch `dmesg`.
- **Wi-Fi** quirks: active-only spoof, no monitor mode.

## Device findings (2026-12-03, validated on S25 Ultra)

- **`/sys` is EACCES for processes whose executable lives in `/data/local/tmp`
  (label `shell_data_file`) under the KernelSU context** — while the *same* binary
  from `/system/bin` reads `/sys/class/net/*` fine. `/proc` and `/dev` are unaffected.
  Workaround used: read MAC via RTNETLINK `RTM_GETLINK` (in `arp_spoof.c`), which
  is also the M2 production path. For M2, keep `overseerd`'s executable in a
  location with a permissive label, or go netlink-only.
- **All netlink classes are OK as true root** (ROUTE, GENERIC=nl80211, TC, DEV,
  XFRM). Earlier GENERIC/TC EACCES was an artifact of running as uid 2000 (shell),
  not a ksu-context restriction.
- **`su -c` chain quirk:** commands *after* an external binary in the same
  `su -c` string run as uid 2000 (`u:r:shell:s0`), not root. Use
  `su -c 'sh -c "<binary> ..."'` or run a script as the first command
  (`tools/poc/02_run_spoof.sh` does this).
- **Kernel headers:** NDK r30's `struct ifinfomsg` is the minimal 16-byte form;
  wire size verified empirically on kernel 6.6.127 (hexdump of `RTM_GETLINK`
  dump: attributes start at offset 32 = nlmsghdr 16 + ifinfomsg 16, parsed
  clean with `IFLA_RTA`/`RTA_OK`/`RTA_NEXT`). Use
  `NLMSG_PAYLOAD(h, sizeof(*ifm))`, not `ifi_u.len`.
- **`rtattr` is not `nlattr`:** link attributes use `struct rtattr`
  (`__u16 rta_len; __u16 rta_type;` — len first, type second, 4-byte header,
  type's high byte = flags). Hand-rolled parsers that read it the `nlattr`
  way (`type, flags, len`) produce garbage attribute names. Use the kernel
  macros (`RTA_OK`, `RTA_NEXT`, `RTA_PAYLOAD`, `RTA_DATA`).
