# Tests

- `tools/poc/*.sh` — on-device capability probes (run as root on the phone).
- `host/` — CI golden-state tests for the engine (M2+):
  apply session → verify → restore → verify empty.
