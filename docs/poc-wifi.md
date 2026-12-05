# M3 — wifi domain (nl80211, hand-rolled)

**Status (2026-12-04):** read path (M3a) verified on host (golden test
`06_wifi` 17/17) and live on the S25 Ultra (station stats + fresh scan
through `wlan0`, kernel 6.6.127). Softap evil-twin (M3b) is next.

Wire references: kernel v6.6.95 `include/uapi/linux/nl80211.h` +
`net/wireless/nl80211.c` (git.kernel.org). NDK r30 sysroot's nl80211.h
enum names drift from the uapi — the kernel source is the authority.

## nl80211 is generic netlink — the two traps that ate the first day

1. **The family id is dynamic.** `nlmsg_type` for nl80211 is *not* a
   constant: `0x10` is the **nlctrl** family, and the id nl80211 gets at
   boot was observed as `0x2b` on the host. Sending requests with
   `nlmsg_type = 0x10` made the kernel answer `NLMSG_ERROR −95
   (EOPNOTSUPP)` from `genl_get_cmd()` — every dump hung our
   `recvfrom` loop (we looped until NLMSG_DONE/ERROR, and the error
   message was only noticed after stracing). Resolution: ask nlctrl
   `CTRL_CMD_GETFAMILY` (3) for the family name `"nl80211"` and cache
   `CTRL_ATTR_FAMILY_ID` (`wfi_resolve_family()`, process-local cache in
   `s_family_id`). Both `/usr/include/linux/genetlink.h` and the NDK
   sysroot carry the CTRL enum — no extra dependency.

2. **The command is in a `genlmsghdr` prefix**, not in `nlmsg_type`.
   Every nl80211 request starts with `struct genlmsghdr {u8 cmd; u8
   version; u16 resv;}` after the 16-byte `nlmsghdr` (`nlmsg_len`
   includes it). The kernel does **not** check the request version in
   v6.6 (`genl_family_rcv_msg` → `genl_get_cmd` only); responses carry
   version 1.

## Parsers

- Top-level attrs of `NL80211_CMD_NEW_INTERFACE` / `NEW_STATION` /
  `NEW_SCAN_RESULTS` / `NEW_SURVEY_RESULTS` walk with `RTA_OK`/`RTA_NEXT`
  over `struct rtattr` (len-first, 4-byte header, type high byte =
  flags) — same wire as rtnetlink attrs, `#pragma pack(1)` not needed
  (kernel struct is 4 bytes).
- **Nested attrs carry `NLA_F_NESTED` (bit 15) in `rta_type`** on the
  wire (e.g. `NL80211_ATTR_STA_INFO` arrives as `0x8015`). All type
  compares mask with `NLA_TYPE_MASK`.
- **`RTA_NEXT(a, len)` *decrements* `len`** (kernel macro semantics:
  `len -= RTA_ALIGN(rta_len)`). Two consecutive top-level walks over the
  same message need `len` recomputed for the second pass — the station
  parser silently returned all-zero stats until this was fixed. The
  scan parser had the identical latent bug; both patched.
- Station stats live in nested `NL80211_ATTR_STA_INFO`:
  `RX_BYTES/TX_BYTES` (u32, 32/33) and 64-bit twins (0x17/0x18),
  `CONNECTED_TIME` (0x10), `INACTIVE_TIME` (0x1, u64 via
  nla_put_u64_64bit — PAD attr after it), `SIGNAL` (0x7) and
  `SIGNAL_AVG` (0x8).
  **Signal encoding is driver-dependent** (verified on-wire, strace +
  iw cross-check, Dec 2026):
  - `NL80211_ATTR_STA_SIGNAL`/`_AVG`: the wcn/qualcomm driver puts a
    **signed dBm byte** in the low 8 bits of the u32 container
    (−36 ⇒ 0xFFFFFFDC). Other drivers send plain mBm. The parser is
    adaptive: `|v| ≤ 1000` ⇒ dBm byte (`mbm_to_signed`), otherwise
    already mBm.
  - `NL80211_BSS_SIGNAL_MBM` (scan results): canonical uapi —
    **signed u32, mBm** (e.g. −3468 ⇒ −34.68 dBm; iw divides by 100).
    Read as a plain int32; no byte trick. `NL80211_BSS_SIGNAL_UNSPEC`
    (type 8, u8, opaque scale) is a ×100 fallback.
  - The old `&0xFF` heuristic applied to BSS mBm produced +11600 "dBm"
    out of raw −3468 — the symptom that led to the wire audit.
  Verified against `strace -s 4000 iw dev <if> scan` captures.
- Scan: BSSID at top level, nested `NL80211_ATTR_BSS` carries
  `BSS_INFORMATION_ELEMENTS` — SSID is element id 0, parsed
  length-prefixed. Signal/frequency/seens/status live **inside the
  nested BSS attr** (`BSS_SIGNAL_MBM` type 7, `BSS_FREQ` type 2,
  `BSS_SEEN_MS_AGO` type 10, `BSS_STATUS` type 9) — the kernel's
  `cfg80211_inform_bss` dump nests them; there is no top-level signal.
- GET_STATION/GET_SURVEY dumps are **not** ifindex-filtered server-side
  on v6.6 (GET_STATION dumps *all* stations of all interfaces; the
  `IFINDEX` attr in `NEW_STATION` is the filter, client-side — we match
  it). GET_INTERFACE behaves the same.
- Survey is often legitimately empty (mac80211 clears survey stats on
  channel switch; `iw survey dump` returns nothing on a connected
  station). `wifi.survey` reports `ok` + `count`; the golden test
  accepts zero.

## Commands (client → daemon, `wifi.*`)

| cmd | kernel | note |
|---|---|---|
| `wifi.status` | GET_INTERFACE + GET_STATION(self) | iftype/ssid/bssid/freq/tx_power + own signal & rates from the station entry. **BSSID source is driver-dependent**: mac80211 puts the AP in the station entry, the wcn driver puts the phone's own MAC — so status resolves the BSSID from the scan cache (BSS whose SSID+freq match the client config, strongest signal wins), falling back to the station MAC. Verified both sides: phone bssid = dumpsys BSSID = 38:f4:5e:13:d9:42. |
| `wifi.stations` | GET_STATION, filter by ifindex | nested STA_INFO stats; AP MAC + assoc stations |
| `wifi.scan` | TRIGGER_SCAN + poll GET_SCAN | EPERM (non-root) → cached results with `"stale":true` instead of an error. After a trigger the cache is **polled** (500ms steps, budget `wait_ms`+5s, cap 15s) and the read with the most BSSes wins: the wcn driver fills the kernel scan cache progressively over a long scan, and a GET_SCAN dump *blocks* while a scan is in flight — each `recv` is bounded with `SO_RCVTIMEO` (2s) so a blocked dump yields a partial cache instead of hanging. |
| `wifi.survey` | GET_SURVEY | channel stats, may be empty |

Read-only — no session required. `OVERSEER_LINE_MAX=4096` bounds the
reply: scan sorts by signal desc and caps at 24 BSS.

## Verification

- Host (ROG laptop, `wlp129s0f0`, kernel 7.3.5-arch1-1): `06_wifi`
  17/17 — daemon boot/version, status (station mode, bssid, signal,
  freq), stations (count>0, stats populated: signal −43 dBm,
  tx/rx bytes+packets, connected time, rates), scan (BSS + SSID from
  IEs + associated BSSID visible + negative mBm signal), survey
  (ok, empty = legal), unknown-dev rejection. BSS signal cross-checked
  against `iw scan` in the same window: −28.00 vs −33.00 dBm
  (5 GHz wcn, fast fluctuation; magnitude exact, old parser gave
  +116.00 "dBm" from the same capture).
  Scan-depth note: the kernel scan cache on this host is sparse —
  the wcn driver's scan runs over minutes (PSC) and BSS entries
  expire quickly; a `wait_ms` window returns whatever the cache held
  then (typically the associated BSS, sometimes 4–6). The associated
  BSS is reliably present.
- Phone (S25 Ultra, `wlan0`, Qualcomm wcn, kernel 6.6.127, root):
  status/stations live (−36 dBm, 1200/1080 Mbps, tx/rx counters),
  fresh scan `stale:false` with 4 BSS incl. both SK_D940 SSIDs.
  `connected_time_s:0` on the vendor driver — driver quirk, not a bug.
- Regression: `03` 30/30, `04` 8/8, `05` 23/23 unchanged.

## Gotchas

- `strace -s 2000` truncates nl80211 payloads (station dump ≈ 2.4 KB in
  one message); use `-s 4000+` for wire captures.
- `pkill -f overseerd` inside `sudo sh -c` kills the wrapper shell —
  `pkill -x`.
- Phone daemon restart rolls back any active session (auto-restore =
  undo on exit, **not** resume): the M2 demo session was re-applied as
  `live6` (route+nat+neigh+htb root+class 2mbit+u32 dst-victim,
  6 mutations, spoofer −k 200) — 1.86 Mbit sustained through the phone,
  matching M2's 1.85.

## M3b — softap evil-twin

AP flow: `NEW_INTERFACE` (WIPHY=parent, IFNAME, IFTYPE=AP) → link up
(SIOCSIFFLAGS ioctl) → `START_AP` (BEACON_INTERVAL/DTIM_PERIOD +
BEACON_HEAD required; WIPHY_FREQ/SSID optional). Undo = STOP_AP +
DEL_INTERFACE via the session engine (`ap.del:` / `iface.del:` undo
cmds, idempotent). `SET_BSS` (cmd 25) is the change-association hook
for the evil-twin half (not yet used).

Commands: `wifi.ap.start {parent, ifname, ssid[, freq_mhz,
beacon_interval_tu]}` (session-gated mutation), `wifi.ap.stop {ifname}`
(idempotent, ungated), `wifi.iface.add {parent, ifname, iftype}`
(station|ap|monitor|mesh_point|p2p_go — the victim-side vif),
`wifi.connect {dev, ssid[, freq_mhz]}` (NL80211 connect, async),
`wifi.assoc {dev, bssid, ssid[, freq_mhz]}` (AUTHENTICATE+ASSOCIATE
against an explicit BSSID), `wifi.disconnect {dev}`.

### Wire facts verified live (Dec 2026)

- **BEACON_HEAD is a full 36-byte mgmt beacon header** (frame control,
  duration, addr1/2/3, seq, timestamp, beacon interval, capability)
  followed by the IEs — `validate_beacon_head` walks IEs from byte 36.
  An IE-only blob is EINVAL.
- **addr2/addr3 must be filled with the vif MAC** (addr1 = broadcast):
  iwlwifi transmits the template addresses verbatim — zeroed addr2/3
  made the AP "up" but invisible over the air (the phone never saw the
  beacon; wcn overwrites them, which is why the phone-side AP worked
  first try).
- **Regdomain can veto beaconing**: world reg (country 00) marks the
  5 GHz ranges PASSIVE-SCAN / no-IR → START_AP EINVAL on 5180/5785,
  works on 2.4G ch1. `iw phy` prints `(no IR)` per frequency — that is
  the check to trust.
- **A single radio cannot see its own AP's beacon in its own scan**
  (TX and RX are exclusive; the co-located beacon is never RX-ed). The
  AP is visible to *external* radios only. Consequence: a client vif on
  the same radio stalls in CONNECT (BSS never found), while an external
  device associates fine.
- **CONNECT picks a BSS by SSID+freq** and can latch onto a stale
  zero-BSSID cache entry (from before an addr fix) — dmesg showed
  `Connect with 00:00:00:**:**:00 ... FAILURE`. The deterministic path
  is AUTHENTICATE+ASSOCIATE with an explicit BSSID: `nl80211_assoc_bss`
  looks the BSS up by (chan, bssid, ssid), skipping selection.
- **DEL_INTERFACE is deferred** (cfg80211 destroy work): pause ~1.2s
  between an ap.stop and a same-name ap.start, else EEXIST/EINVAL.
- **NetworkManager + wpa_supplicant grab foreign wifi vifs on the host**
  (AP vif flips to managed, link-up EBUSY, "couldn't grab this
  interface"). For AP tests run with them stopped, or expect the flip.
- AUTHENTICATE/ASSOCIATE (v6.6): cmd 37/38; both require MAC + SSID +
  WIPHY_FREQ (assoc via `nl80211_assoc_bss`); open system = auth type 0.
  CONNECT=46, DISCONNECT=48.
- **The START_AP SSID attribute must be strlen-exact (no NUL).** wcn
  rebuilds the beacon's SSID IE from this attribute, so a NUL-terminated
  attr makes the over-air SSID IE one byte longer than the scan/assoc
  SSID — `is_bss` compares `ssid_elem->datalen != ssid_len` and fails,
  and AUTHENTICATE/ASSOCIATE answer "BSS not found in scan results"
  (extack) even though the scan lists the BSS. Found via ftrace
  function_graph on `__cfg80211_get_bss` + `iw scan` showing
  `SSID: OVS-EVIL\x00`.
- **AUTH→ASSOC needs a gap.** The AUTHENTICATE ack means "accepted",
  not "authenticated"; the AP's auth response lands ~20 ms later. An
  ASSOCIATE fired immediately hits the driver mid-auth → EBUSY.
  `ovr_wifi_auth_assoc` sleeps 150 ms between the two.
- **SCAN_FLAG_FLUSH (attr 158, val 2)** expires previous-scan BSS
  entries (`__cfg80211_bss_expire`); without it, stale entries (e.g. a
  zero-BSSID beacon from before an addr fix) stay immortal and CONNECT
  latches onto them. `wifi.scan {flush:1}`. Also: wpa/NM background
  scans make a concurrent TRIGGER answer EBUSY — retry or stop them.
- **NETLINK_EXT_ACK** (setsockopt on the nl socket) makes the kernel
  embed `NLMSGERR_ATTR_MSG` error strings; the daemon prints them under
  `OVR_WIFI_DEBUG`. That extack ("BSS not found" vs "expired" vs
  "cannot be used") is what finally localised the SSID-NUL bug.

### Live status — E2E VERIFIED

Cross-device association works and is confirmed from **both** sides:

- **Host victim → phone AP**: host station vif `ovscl3` (iwlwifi)
  associates with the phone's `ovsap0` AP vif (wcn) @ 2412.
  `iw dev ovscl3 link` → `Connected to 0c:32:3a:f2:79:39, SSID OVS-EVIL,
  freq 2412, RX 14584 B / TX 800 B`; daemon status bssid/signal match;
  **phone `wifi.stations ovsap0` → 1 station `94:b6:09:63:d8:15`
  (the host vif), −14 dBm**.
- **Phone AP → host visibility**: phone AP beacon visible to the host
  at −12…−15 dBm; host AP beacon visible to the phone at −5 dBm.
- The reverse victim (phone station vif → host AP) is blocked by a wcn
  limitation, not a protocol one: **wcn will not connect a second STA
  vif** — `ovsap1` fails against any AP (`Connect with 00:00:00… FAILURE
  reason 1 status 65528`) even with an explicit BSSID and wlan0 down.
  So on this phone the victim must live on the *other* device.
- Host regression: **95/95** (03:30, 04:8, 05:23, 06:17, 07:17).
  `07_ap` is self-contained — it stops wpa/NM and restores them on
  EXIT, so the whole suite passes in one run.


