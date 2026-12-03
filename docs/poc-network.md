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

## Live M1 results (2026-12-03, S25 Ultra + ROG Strix SCAR 18 victim)

End-to-end demo completed: gateway hijack via phone + HTB throttle, measured
throughput on victim 80 Mbit (wired baseline) / ~39 Mbit (Wi-Fi direct) →
**1.5 Mbit through the phone** with `class 1:10 htb rate 2mbit`
(3.2 MB in class counter, 3053 overlimits; iptables FORWARD counters moved).

### What actually works (verified)

- GARP keepalive (`tpa==spa`, `tha==sha`) flips the victim's gateway entry:
  `ip neigh show <gw>` → phone MAC `REACHABLE`. Kernel accepts it as GARP
  (`arp_is_garp` → `NEIGH_UPDATE_F_OVERRIDE`), even while the entry is
  REACHABLE; LOCKTIME (1 s) does not block GARP.
- The victim's egress (`.1 → phone MAC`) and the return path (router →
  victim IP → phone MAC) both transit the phone: phone `ip_forward=1` +
  FORWARD rules (`-s <victim> -j ACCEPT`, `-d <victim> -m conntrack
  --ctstate RELATED,ESTABLISHED -j ACCEPT`), no NAT. ICMP redirects from the
  phone are cosmetic (kernel `send_redirects`); disabled with
  `net.ipv4.conf.wlan0.send_redirects=0`.
- HTB throttle on phone egress matches the forwarded download
  (`match ip dst <victim>`) — without NAT the victim IP is the destination,
  not the source.

### Findings / gotchas

- **arm64 struct padding silently corrupts ARP frames.** `uint32_t spa`
  after `uint8_t sha[6]` gains 2 pad bytes under
  `aarch64-linux-android` clang → 30-byte frame, kernel sees shifted IPs
  (`0.0.192.168`-style garbage), `tip != sip` → not GARP → ignored.
  Fix: `#pragma pack(push, 1)` + `_Static_assert(sizeof == 28)`. Rule for
  all wire-format structs in this codebase.
- **AP loopback:** the home AP (SK modem, `38:f4:5e:13:d9:4x`) loops client
  ARP broadcasts back to the sender. GARP keepalives therefore create local
  entries in the sender's own cache (harmless with PERMANENT pins, but
  poison risk: the phone once learned `<victim> → its own MAC` and its own
  internet broke until PERMANENT entries were pinned on both sides).
- **Router ARP pinning + probe cadence:** the router continuously re-probes
  both clients (`who-has <victim>` / `who-has <phone>` ~ every 4 s, visible
  as `REQ .1→.142 sha=38:f4` broadcasts) and re-confirms its own
  IP→MAC table from the *first* reply it receives. A responding victim
  always wins the re-resolution race; GARP alone loses it.
  **Working recipe:** silence the victim's replies
  (`sysctl net.ipv4.conf.<if>.arp_ignore=8` — mode 8 = "do not reply" on
  current kernels; modes 4–7 are reserved/no-op, 5 is NOT "never reply"
  anymore) + spoofer answers the router's probes → router adopts the phone
  MAC for the victim IP. Restore: `arp_ignore=0`.
- **Android AF_PACKET RX:** `SOCK_DGRAM` bound to `ETH_P_ARP` intermittently
  delivers nothing; `SOCK_RAW` + `ETH_P_ALL` (filter ethertype in
  userspace) is reliable. The spoofer's `SOCK_RAW`/`ETH_P_ARP` socket works
  (recv with `SO_RCVTIMEO` 20 ms) but a capture companion tool should use
  the RAW/ALL pattern.
- **`/proc/net/arp` flags:** REACHABLE prints `0x2`, PERMANENT prints `0x6`
  — match `flags & 2` (ATF_COM), not `flags == 2`.
- **Dual-NIC victim:** the ROG laptop has a wired `enp130s0` (metric 100)
  that shadows the Wi-Fi default route (metric 600). Any throughput test
  must bind the route (`curl --interface wlp129s0f0`) or it silently uses
  the cable and the whole PoC looks broken (phone rx delta = 0).
- **`su -c` + `nohup`:** `nohup <bin> & echo ok` inside `sh -c` intermittently
  drops the argument ("nohup: Needs 1 argument"); run a pushed script file
  instead. `pkill -f <name>` from an `su -c sh -c` line matches the shell's
  own command line — use `pkill -x`.

### Demo state (restored 2026-12-03)

Restore performed after the M2 host-CI commit (`ab7fc8b`):

- Laptop: `arp_ignore` back to 0; `.1` re-pinned to the router's real MAC
  (`ip neigh del` + `ip neigh replace ... nud reachable` — `neigh change`
  on a PERMANENT entry keeps the PERMANENT flag).
- Phone: `arp_spoof` killed; FORWARD flushed; htb root removed (kernel
  re-installed the default `mq` root — on a multiqueue device the
  default is `mq`, not `noqueue`); `ip_forward=0`; PERMANENT pins
  `.1`/`.142` removed. **`ip neigh flush` does NOT remove PERMANENT
  entries — `ip neigh del` them explicitly.**
- Router: re-confirmed victim → router MAC on its next probe cycle.

## M2 live throttle through the phone (2026-12-03, continuation)

End state: **stable 1.88 Mbit on the victim through `class 1:a htb rate 2mbit`**
(3 MB downloads in 12.7 s, three consecutive runs, zero stalls; class
`overlimits` non-zero but no visible impact; retransmission ratio
CF→phone vs phone→victim = **1.000**, was ~24× before the fixes below).

### Root causes found (in order of impact)

1. **Android policy routing: the main table has no default route.**
   `ip route` on the phone shows only `192.0.0.0/27` (LTE) and
   `192.168.45.0/24` (Wi-Fi) in `main`; the real default lives in
   dedicated tables (`table wlan0: default via 192.168.45.1`), selected by
   per-UID fwmark rules. Forwarded packets carry no mark, hit rule
   `10500: from all iif wlan0 lookup main` → main → **no default** →
   `32000: unreachable` → kernel answers the victim with
   **ICMP type 3 code 0 (net-unreachable)** → every connect() dies with
   EHOSTUNREACH. Fix: `ip route add default via <gw> dev wlan0` in main.
   (netd sometimes puts a default in main itself; when it disappears the
   whole PoC breaks silently — session engine must add/undo this route.)
2. **AP ARP oscillation on the victim IP.** The SK AP (modem-router)
   learns the victim IP from three sources at once: the victim's own
   frames (smac=victim), the phone's forwarded frames (smac=phone), and
   the spoofer's GARP. Its ARP entry for the victim IP flips between the
   two MACs; replies addressed to the victim IP are intermittently sent to
   the wrong MAC (or dropped) — observed as ping loss windows that heal
   and re-break on a ~2–5 s cadence, and as the earlier "bursty download".
   Fix: **MASQUERADE the victim's outbound flow at the phone**
   (`iptables -t nat -A POSTROUTING -s <victim> -j MASQUERADE`). The AP
   then sees only the phone's own stable lease (.98); return traffic is
   de-NATted by the phone's conntrack and handed to the victim. The AP's
   victim-IP ARP table becomes irrelevant. (NAT rules are evaluated once
   per connection; established packets ride the conntrack cache — the
   iptables counter is ~1–2 per flow, not per packet.)
3. **htb pacing mechanics (v6.6 source, s_htb.c + sch_api.c):** the htb
   token refill runs on the qdisc watchdog, an **hrtimer** scheduled by
   `qdisc_watchdog_schedule_ns`. If the qdisc is deactivated
   (`__QDISC_STATE_DEACTIVATED`, set when the driver's TX queue goes
   idle), `qdisc_watchdog_schedule_range_ns` **returns without arming the
   hrtimer** — the backlog is then only served on the next enqueue. With a
   Wi-Fi driver that drops its busy-ref quickly after each burst this
   yields "burst then pause" micro-pacing; harmless now that the path is
   stable, but a candidate for the M3 quantum/burst tuning if fine-grained
   pacing needs to be tighter. `direct_packets_stat`/`direct_qlen`
   counters on the htb root track non-classified traffic (phone's own
   mDNS etc.), not the victim flow.

### Live recipe (what the session must install)

Phone (all as root):
1. `sysctl -w net.ipv4.ip_forward=1`
2. `iptables -A FORWARD -s <victim> -j ACCEPT`
   `iptables -A FORWARD -d <victim> -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT`
3. `ip route add default via <gw> dev wlan0` (main table — undo: `del`)
4. `iptables -t nat -A POSTROUTING -s <victim> -j MASQUERADE` (undo: delete)
5. PERMANENT neigh pins: `<victim> → victim-mac`, `<gw> → gw-mac`
   (`ip neigh replace ... nud permanent`)
6. htb root + `class 1:<minor> rate <rate>` + u32 `dst <victim>` → class
   (session engine: `net.tc.add`/`net.class.add`/`net.filter.add`)
7. `arp_spoof <if> <gw> -k 2000 -t <victim>` (GARP keepalive; the slower
   2 s cadence measurably reduces AP load vs 500 ms)

Victim (laptop):
8. `sysctl net.ipv4.conf.<if>.arp_ignore=8` (silence the victim's ARP
   replies so the router adopts the phone MAC — see M1 findings above)
9. `ip neigh replace <gw> lladdr <phone-mac> nud permanent` (root;
   keeps the victim's gateway pinned even when GARP cadence gaps out)

### Open questions

- **Spoofer who-has counter stays 0** while tcpdump on the same interface
  sees the victim's who-has(gw) probes: the spoofer's
  `SOCK_RAW`/`ETH_P_ARP` socket reliably receives its own GARP traffic and
  the router's who-has, but never the victim's unicast who-has(gw).
  Not blocking (the victim's gateway entry is held by GARP keepalives +
  the PERMANENT pin, so probes are rare and answered by GARP broadcast),
  but a second AF_PACKET socket test suggests the loss is in the kernel
  delivery path, not the app. Worth one more look in M3.
- `class overlimits` (11k in a 10 s window) is cosmetically high;
  throughput is smooth. Revisit with `burst`/`cburst`/`quantum` tuning
  in M3 if the htb watchdog deactivation turns out to matter.


## M2 live recipe, session-engine driven (2026-12-03, evening)

The manual M2 recipe is now owned by the session engine. Three new
mutation types joined the tc ones, all with undo:

- `net.route {dev, gw}` — `ip route add/replace default via <gw> dev <if>`
  hand-rolled over RTNETLINK (iproute2 `iproute_modify()` wire format:
  RTM_NEWROUTE + `rtmsg{family,table=main,proto=boot,scope=universe}`,
  attrs `RTA_DST 0.0.0.0`/`RTA_GATEWAY`/`RTA_OIF`; add uses
  `NLM_F_CREATE|REPLACE` so it is idempotent on a phone that already
  carries the route from a manual recipe).
- `net.nat {src}` — system `iptables -t nat -A/-D POSTROUTING -s <src>
  -j MASQUERADE` (argv-only exec of netd's own binary; exit-1 on `-D`
  means "rule absent" = clean undo end state). Native legacy wire
  (SO_SET_REPLACE whole-table blob on an AF_INET raw socket) is the M3
  target.
- `net.neigh {dev, ip, mac}` — `ip neigh replace <ip> lladdr <mac> nud
  permanent dev <if>` hand-rolled over RTNETLINK. **Wire gotcha:
  `struct ndmsg` in the v6.6 UAPI is 12 bytes**
  (`{u8 family; u8 pad; u16 pad; s32 ifindex; u16 state; u8 flags;
  u8 type}`) — older memory of an 8-byte `{family,state,flags,ifindex}`
  layout is pre-v6.6. NDA_DST + NDA_LLADDR attrs; undo = RTM_DELNEIGH
  with NDA_DST only.

**Verified end-to-end:** session `live5` with all six mutations
(route + nat + neigh + htb root + class 2mbit + u32 dst-victim) applied
through the engine, **2 MBit-class throttle: 3 MB in 12.98 s =
231129 B/s ≈ 1.85 Mbit**, consecutive runs; relay ping 6/6 0% loss.
`session.stop` then rolled back all six (route gone, MASQUERADE gone,
pin → INCOMPLETE, root back to `mq 0: root`), and the download
collapsed to 0B — the engine now owns the whole live state.

### New root causes found in this session

1. **AP power-save delivery: an idle phone STA gets client-to-client
   frames slowly.** After a Wi-Fi re-association the phone's STA sits
   in AP power-save; the router then buffers frames that the laptop
   sends toward the phone and delivers them at a trickle (5–58 KB/s on
   the relayed download, 50% loss on relayed pings). Differential proof:
   the phone's *own* download from the internet is fast (928 KB/s,
   7.4 Mbit) through the same STA; the laptop's `wpa_supplicant`
   power-save is off; the AP proxy-answers ARP and even ICMP echo for
   the phone's IP while the STA sleeps (a "ping 4/4" that does not
   touch the phone — verified by the phone's wlan0 rx counter staying
   flat while pings "succeed", and by `WifiScoreReport` bcnCnt
   dropping from 32–62 to 3–4). **Fix: GARP keepalive at 200 ms**
   (`arp_spoof -k 200`) — the spoofer's continuous TX keeps the AP's
   client entry in the "awake" state and delivery returns to full
   speed (214 KB/s → 231 KB/s, 1.72 → 1.85 Mbit, 0% relay-ping loss).
   The original 2 s cadence (M1) predates the re-association; after a
   fresh association it is not enough. M3: make the keepalive an
   explicit session element, and revisit a proper AP-PS disable.
2. **Netd wipes `main`-table routes and neigh pins on every Wi-Fi
   re-association; tc objects survive.** After `svc wifi disable/enable`
   the session engine still *believes* it owns the route/nat/neigh
   mutations while the kernel no longer has them (state divergence).
   The tc tree (htb root + class + filter) re-associates intact.
   M3: re-assert mutations on interface up events, or make the daemon
   detect the divergence on `session.status`.
3. **First-connect ARP race.** Without the pin, the phone's entry for
   the victim is FAILED/INCOMPLETE; the laptop runs `arp_ignore=8`
   (silent to who-has), so the phone's own who-has(victim) never gets
   an answer and the first TCP connect after a quiet period dies in
   the ARP queue (SYN arrives at the phone — visible on the capture —
   SYN-ACK never leaves). Re-pinning via adb breaks the deadlock.
   **Chicken-and-egg at `session.stop`:** stop undoes the pin as part
   of the session, which makes the CLI itself unreachable until the
   pin is re-established out-of-band. The pin should either stay
   outside the session (permanent demo state) or stop should leave it
   until the CLI asks.
4. **Radio rate stickiness after re-association.** The first
   `svc wifi disable/enable` cycle left the link at Rx 6 Mbps /
   Tx 648 Mbps with ~30% TX retries; a second cycle restored
   Rx 576–1200 Mbps. Transient, but worth a "verify link speed,
   cycle once more" step in the bring-up recipe.
