# app — Kotlin/Compose UI

Planned (M2+). For M0–M1 the UI is optional; everything works via the socket/CLI.

- Root: KernelSU allowlist (allow-all) → app starts
  `su -c /data/adb/overseer/overseerd` as a detached daemon.
- IPC: unix socket, JSON lines (see `docs/core-spec.md` §7).
- Screens: Devices, Rules, Sessions, Telemetry, Domains.
