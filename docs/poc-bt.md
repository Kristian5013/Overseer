# M4a — Bluetooth read path (poc-bt)

## Control-path verdict (probed on S25 Ultra, Dec 2026)

The kernel bt stack is **loaded** (`bluetooth`, `hci_uart`, `btbcm`,
`btqca`, `btsdio`, `rfcomm`, `hidp`, `btpower`) and the vendor HAL is
present (`/vendor/bin/hw/android.hardware.bluetooth@aidl-service-qti`,
Qualcomm). bt State = ON. **But:**

- no `btmgmt` (Android is not BlueZ — no mgmt socket);
- **no registered hci dev**: `bind(hci0..hci3, RAW)` → `ENOTDEV` for all,
  `/sys/class/bluetooth` empty, `hci_uart` refcount 0;
- no `/dev/hci*`.

So the QTI bt HAL owns the chip and the kernel hci interface is not
exposed to userspace. **Raw HCI (BTPROTO_HCI) is dead**; the control
path is Android's **BluetoothManagerService**:

- `dumpsys bluetooth_manager` → reads (status, bonded, nearby, profiles);
- `cmd bluetooth_manager` → adapter control (`enable`/`disable`/
  `enableBle`/`disableBle`/`factoryReset`/`wait-for-state`) — **no**
  discovery / GATT / pairing subcommands.

Architecture consequence: **bt = shell-out + parse** (the `iptc_nat.c`
pattern — fork+pipe+execv over a path list), *not* hand-rolled nl80211/HCI
wire like the net/wifi modules. `tools/poc/bt_probe.c` is the capability
probe that established this.

## The module (`core/bt.c`)

`bt_module` registers as `"bt"` (5th module; OVERSEER_MAX_MODULES 8).
M4a is **reads-only, argless**:

| cmd | source section | output |
|-----|----------------|--------|
| `bt.status` | `Bluetooth Status:` block | state, address, name, uptime |
| `bt.paired` | `Bonded devices: N` + lines | count, devices[] {addr, name, class, dual, le} |
| `bt.nearby` | `Other devices: N` + lines | count, shown, truncated, devices[] |
| `bt.profiles` | `Enabled Profile Services:` | count, profiles[] {profile} |

`bt_run()` captures the first 256 KB of `dumpsys bluetooth_manager`
stdout and drains the rest — the full dump is ~2 MB but every section we
parse lives in the first ~100 lines. `undo = NULL` (M4b adds adapter-control
undo).

## Parsing quirks (verified live)

- **Device lines** (bonded + nearby): `XX:..:B4:B9(Public ) => XX:..
  [ DUAL ] [0x7C010C] [Pairing ..] [ACL ..] [ Encryption status(..): .. ]
  <NAME>`. addr = leading mac-ish token; **class = the `[0x......]` token
  (start at the `0`, i.e. `strstr("[0x")+1`, not `+2` — a `+2` yields
  `x7C010C`)**; dual/le from the `[ DUAL ]`/`[  LE  ]` flag; **name = text
  after the final `Encryption status .. ]`** (names may contain `[TV] …`).
- **Profiles**: `Enabled Profile Services:` is followed by **indented bare
  names** (`  GATT`, `  A2DP`, …), *not* `Profile: X` lines — collect the
  indented lines, stop at the first non-indented line. Start scanning at
  the line *after* the header (the header line itself is empty after the
  colon, so scanning from the colon hits a zero-length non-indented line
  and breaks immediately — that was the count=0 bug).
- **Addresses are privacy-masked** by dumpsys (`XX:XX:XX:XX:79:38` — only
  the last two octets). Names + classes + UUIDs are full.
- Korean device names pass through UTF-8 (`KRISTIAN의 S25 Ultra`); `jesc`
  escapes `"`/`\`/control chars and passes UTF-8 bytes through.

## Limits / M4b

- `nearby` capped at 20 devices per call (the IPC resp buffer is
  `OVERSEER_LINE_MAX` = 4096); `truncated` flags the rest.
- **M4b (active)**: adapter on/off/BLE via `cmd bluetooth_manager`
  (session-gated mutations + undo) is feasible. **GATT-MITM / relay /
  discovery / pairing-exploits are NOT exposed by cmd/dumpsys** — they
  need the Bluetooth API (app/Kotlin) or the QTI HAL binder, so the
  "active" half is bounded on this phone until one of those is wired.
- Host has no `dumpsys` → bt commands return `dumpsys rc=127` there; the
  module is phone-oriented (like the wifi AP path). `08_bt.sh` is the
  phone-driven regression (13/13).
