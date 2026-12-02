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

Live results (2026-12-03): <fill>

## Step 1 — discovery

`ip neigh` / `ip -s link`: victim MAC + IP, gateway MAC, interface stats.

## Step 2 — gateway spoof

`tools/poc/arp_spoof.c` (AF_PACKET, 802.3): answer every WhoHas(gw_ip) with our MAC
+ 1 Hz keepalive broadcast. Runs as root, stops on SIGTERM.
Verify on victim: `ip neigh show <gw>` → our MAC. Traffic now transits the phone.

## Step 3 — per-destination throttle

- **down:** nft/iptables mangle `POSTROUTING -d <victim> -j MARK --set-mark 101` →
  `tc` on `wlan0` egress: root htb + class per mark, tbf rate 2 mbit (+ netem delay
  option).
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
