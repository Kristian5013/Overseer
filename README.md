# Overseer

Multi-domain offensive root toolkit for Android: **network + Wi-Fi + Bluetooth + cellular**, LKM-powered.

One control plane over everything your phone can reach: discover, monitor, throttle, block,
MITM — and **cleanly restore** the network when you're done. Auto-restore is a kill feature,
not an afterthought.

Built for rooted Android (KernelSU, Jailbreak/LKM mode — validated on Samsung Galaxy S25
Ultra, Android 17, kernel 6.6.x). One C core daemon (`overseerd`), one Kotlin/Compose UI on top.

> Repo name is `overseer`; the tagline disambiguates from `skx/overseer` and `sct/overseerr`.
> We are not a BetterCap clone — BetterCap is the benchmark we measure against, and we go
> where it can't: multi-domain on a phone, LKM hooks, per-flow control with clean auto-restore.

## Positioning

- **Not a NetCut**: per-flow (DPI-lite) control, not just per-IP; live telemetry; declarative
  rules; clean auto-restore on exit/panic/app-death.
- **Not a BetterCap port**: multi-domain (net + wifi + bt + cell) in one kernel, phone-native.
- **Safety by default**: explicit root, socket-only control plane, dry-run mode,
  per-domain locks, restore-verified.

## Domains

| domain  | what the phone does (root)                                                                  | hard limit (needs external)                |
|---------|----------------------------------------------------------------------------------------------|--------------------------------------------|
| net/ARP | gateway spoof, per-destination/flow throttle-latency-loss (tc/netem + nft fwmark), block, DPI-lite, discovery + fingerprint | DAI / client-isolation / VLAN        |
| wifi    | nl80211/iw: station stats, TX power, scan, softap → evil-twin                                | mass L2 capture                              |
| bt      | active: pairing exploits, GATT MITM, MAC spoof, relay; EIR/AD fingerprint                    | passive full-spectrum (Ubertooth/Comet)      |
| cell    | client-side: IMEI/SIM, force RAT, RSRP/SINR/RSSI map, QMI + diag, SIM APDU                   | becoming a BTS (OsmoBSS/SDR)                 |
| sys     | SELinux/Doze/AppOps, setprop, **LKM** module loading (nf hooks, diag tap)                    | —                                          |

## Layout

```
core/       C core: overseerd (engine + module registry + IPC). GPLv3.
lib/        shared MIT helpers (if split).
app/        Kotlin/Compose UI — IPC over unix socket to overseerd.
tools/poc/  live PoC probes + C tools (capability check, ARP spoof, throttle).
examples/   rule DSL samples.
docs/       core-spec.md (architecture), poc-network.md (M1 runbook).
tests/      host + on-device tests.
```

## Status

- **M0** — scaffold, core spec, host build, on-device capability probe
- **M1** — network PoC on S25 Ultra: gateway ARP spoof + per-destination netem + auto-restore
- **M2** — network MVP: live dashboard, rule DSL, DPI-lite per-flow
- **M3+** — wifi → bt → cell → LKM hooks

Spec: [docs/core-spec.md](docs/core-spec.md). M1 runbook: [docs/poc-network.md](docs/poc-network.md).

## License

GPLv3 (toolkit), MIT (`lib/` if split).
