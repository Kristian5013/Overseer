# Overseer core spec (M0)

## 1. Goals

- One root C daemon (`overseerd`) = the single control plane for five domains:
  **net, wifi, bt, cell, sys**.
- Discover, monitor, control (throttle / latency / loss / block / MITM) per device and
  per flow.
- Declarative rules (DSL) → deterministic kernel state (nft + tc + ARP tasks) with
  **full auto-restore**.
- Live telemetry to the UI (JSON events over a unix socket).
- LKM-powered extensions: nf fast-path marking, diag tap (M6+).

**Non-goals:** not a general-purpose bettercap; no remote multi-host orchestration
(phase 2+); no Wi-Fi monitor-mode magic on a phone controller (active only; passive
sniffing is an external Ubertooth/Comet job).

## 2. Principles

1. **Auto-restore first.** Every mutation is recorded with a before-snapshot.
   exit / panic / app-death → replay in reverse → verify residual diff = 0.
2. **Safety by default.** Explicit root, socket-only control plane, dry-run mode,
   per-domain locks.
3. **Single control plane.** Only `overseerd` mutates network state; the UI is a client.
4. **Declarative.** Rules are data (DSL), not scripts — idempotent application.
5. **Live telemetry.** Everything observable streams as events; the dashboard renders state.
6. **Leverage LKM.** KernelSU Jailbreak/LKM mode loads our own kernel modules —
   a capability almost no Android toolkit has.

## 3. Architecture

```
 app (Kotlin/Compose)
   |
   |  unix socket (JSON lines, 0660)
   v
 overseerd (C, root)
   +-- engine: rule DSL -> session state diff -> apply / restore
   +-- netlink: RTNETLINK (link/neigh/route), TC (netem/tbf/clsact), NL80211
   +-- nftables: libmnl + libnftnl (mark rules, counters)
   +-- bt:     dumpsys/cmd BluetoothManagerService (M4a reads + M4b adapter
   |           control; no hci dev on S25 Ultra: QTI HAL owns the chip, raw
   |           HCI dead; poc-bt.md)
   +-- cell:   dumpsys telephony/isub + cmd phone (M5a reads + M5b control;
   |           modem radio-HAL-owned, no raw QMI/diag in userspace;
   |           poc-cell.md)
   +-- sys:    SELinux/Doze + getprop/setprop + LKM insmod/rmmod (/sys,
   |           /proc reads, shell-out; poc-sys.md)
   +-- state store: /data/adb/overseer/state (sessions, snapshots, logs)
   v
 kernel: nft, tc, veth, clsact, nl80211, our LKM (M6 nf_hook fast path;
        GKI android15-6.6 build + ksud insmod; poc-lkm.md)
```

## 4. Modules (C API)

```c
typedef struct overseer_ctx overseer_ctx_t;   /* M1+: engine state */

typedef struct {
  const char *name;   /* "net", "wifi", "bt", "cell", "sys" */
  int (*init)(overseer_ctx_t *ctx);
  int (*shutdown)(overseer_ctx_t *ctx);
  int (*dispatch)(overseer_ctx_t *ctx, const char *cmd,
                  const char *args_json, char *out, size_t out_len);
} overseer_module_t;
```

Modules register `init` / `shutdown` / `dispatch`. The engine routes IPC commands
`<domain>.<cmd>` to the owning module; bare commands (`status`, `modules`, `ping`)
fall through to the core module. `ctx` carries engine state from M1 onward
(M0 passes `NULL`).

## 5. State engine and auto-restore

- A **session** is a named set of mutations. Each mutation is
  `{kind, target, before, after, inverse}`.
- Kinds: `tc.qdisc`, `tc.filter`, `nft.rule`, `arp.spoof_task`, `link.state`,
  `netns.member`, `prop`.
- Apply: snapshot before → apply → record.
- Restore: inverse in reverse order → re-snapshot → residual diff report (target: empty).
- Triggers: IPC `session.stop`; SIGTERM/SIGINT; panic (any mutation failing mid-apply
  rolls back the session); app heartbeat loss (UI pings every 2 s; > 5 s →
  auto-restore + exit).
- Verify: `session.verify` re-reads kernel state and diffs against the expected empty.

## 6. Rule DSL (M2)

```
session "net-lab"
  arp.spoof gateway
  throttle dest 192.168.0.42
    down 2 mbit
    up   1 mbit
  drop   dest 192.168.0.43 port 443 proto tcp
```

Lowering:

- `arp.spoof gateway` → background task: answer every WhoHas(gw_ip) with our MAC,
  plus a 1 Hz keepalive; stop on session end.
- `throttle dest X down Y` → egress: nft mangle `daddr X → mark N`; tc class with
  tbf/netem on `wlan0` egress, selected by `match handle 0: mark N`.
- `up Z` → ingress: `clsact` on `wlan0` + fwmark (verified in M1 capability probe).
- `drop …` → nft rule with counters.

Idempotency: re-applying the same session is a no-op (dedup by rule fingerprint).

## 7. IPC protocol

- Unix file socket `/data/local/overseer/sock` (0660, root:system) or abstract
  `@overseer`. No TCP by default.
- JSON lines. Request `{"id":1,"cmd":"net.status","args":{...}}` →
  response `{"id":1,"ok":true,"data":{...}}`.
- Pushed events: `{"event":"flow.updated","data":{...}}` — device discovery,
  flow counters (1 s tick), session state changes.
- Heartbeat: the app sends `{"cmd":"ping"}` every 2 s.

## 8. Safety

- **Netns (M1):** assume `wlan0` lives in the init netns on S25 — verified in the
  M1 capability probe. If netd owns it, M2 option: dedicated session netns + veth.
- **SELinux:** `overseerd` runs via `su -c` in the KernelSU context; app in the
  allowlist. Watch `dmesg` for denials during PoC.
- No exposure: no TCP listener by default.
- Watchdog: mutation failure mid-apply → session rollback → report.

## 9. LKM roadmap (M6+)

- **nf_hook fast path:** flow marking in kernel instead of iptables (faster, less
  netd noise).
- **Diag USB/serial tap:** baseband diagnostics for the cell domain.
- Deployment: KernelSU LKM mode (already active on the target device) —
  `insmod` of our module, no kernel-image repack.

## 10. App

- Kotlin/Compose, target S25 Ultra first.
- Root: KernelSU allowlist (allow-all) → app starts
  `su -c /data/adb/overseer/overseerd` as a detached daemon (setsid, log to
  `/data/local/overseer/log`).
- Screens: Devices (live), Rules, Sessions (state/restore), Telemetry (per-flow),
  Domains (wifi/bt/cell later).
- Socket client: raw unix socket + kotlinx.serialization.

## 11. Testing

- **Host CI (Linux):** veth pairs, netem/tbf/clsact, nft mark — golden-state tests
  (apply → verify → restore → verify empty).
- **On-device:** `tools/poc` scripts, one per M1 step, each with expected output.
- **Matrix:** S25 Ultra (primary) first; kernel 6.6.x.

## 12. Phases

- **M0 (now):** scaffold, spec, host build, on-device capability probe.
  Accept: repo layout + `overseerd` host build + capability report.
- **M1:** network PoC on S25 — `arp_spoof.c` tool (AF_PACKET), gateway spoof,
  per-destination netem down/up, auto-restore.
  Accept: victim's gateway MAC = phone MAC; victim download capped (verified on
  victim); kill `overseerd` → victim back to original gateway < 10 s, no residual
  tc/nft.
- **M2:** net MVP — DSL, session engine, dashboard data, DPI-lite (mark by 5-tuple).
- **M3:** wifi domain (nl80211 stats, station discovery, softap evil-twin).
- **M4:** bt domain.
- **M5:** cell domain (QMI/diag).
- **M6:** LKM hooks.
- **M7:** packaging, docs, public release.
