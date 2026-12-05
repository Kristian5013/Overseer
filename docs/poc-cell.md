# M5 — Cell domain: read path + control (poc-cell)

## Control-path verdict (probed on S25 Ultra, Dec 2026)

The modem is owned by the **radio HAL** (`android.hardware.radio.*` AIDL:
`IRadioConfig`, `IRadioModem/slot1+slot2`, `IRadioNetwork`, `IRadioData`,
`IRadioMessaging` — dual-SIM, plus Samsung `ImsBase`). The SMD ports exist
(`/dev/smd11` radio, `/dev/smdcntl8`, `/dev/smd4` bridge) but **no
`/dev/diag` and no userspace QMI client** — the raw QMI/diag surface is
wrapped by the HAL, exactly like bt's hci dev being HAL-owned.

So, as with bt, the control path is Android's **telephony stack**:

- `dumpsys telephony.registry` → reads (service state, signal, cells);
- `dumpsys isub` → SIM / subscription (modem count, slots, ICCID, sub ids);
- `cmd phone` → control (M5b: `set-allowed-network-types-for-users` force
  RAT, `restart-modem`, `ims enable/disable`, `radio …`, `data …`).

Architecture consequence: **cell = shell-out + parse** (the `bt.c`
pattern), *not* hand-rolled QMI/diag wire. M5b adds the `cmd phone`
mutations; the raw QMI/diag over `/dev/smd11` stays a deeper, HAL-bound
layer (like bt's GATT/relay half).

## The module (`core/cell.c`)

`cell_module` registers as `"cell"` (5th module; OVERSEER_MAX_MODULES 8).
M5a is **reads-only, argless**:

| cmd | source | output |
|-----|--------|--------|
| `cell.status` | `mServiceState` block | voice/data reg state, operator, RAT (voice+data), manual-sel, mcc/mnc, data conn state/activity |
| `cell.signal` | `mSignalStrength` mLte block | rat, rssi, rsrp, rsrq, rssnr, cqi, level |
| `cell.cells`  | `mCellInfo=[…]` array | count, cells[] {registered, bands, mcc, mnc, rssi, rsrp, rsrq, level} |
| `cell.sim`    | `dumpsys isub` | active_modems, default_sub, slot0, iccid |

`cell_run()` captures the first 256 KB of `dumpsys telephony.registry`
(the dump is huge — a "last known state" block plus a growing
`notifyServiceStateForSubscriber` event log) and drains the rest. Every
field we parse is taken at its **first occurrence**, which lives in the
last-known-state block.

## Parsing quirks (verified live)

- **`dumpsys telephony.registry` is enormous** and grows with the event
  log; parse the first occurrence of each key, never scan the whole dump.
- **Cell identity is privacy-masked**: `mCi`/`mPci`/`mTac`/`mEarfcn` are
  `[****]`; only `mBands`, `mMcc`, `mMnc` + the signal (rssi/rsrp/rsrq/
  level) come through. So `cell.cells` reports those, not the PCI/ARFCN.
- **Reg-state / RAT names** are the `=(<name>)` paren content:
  `val_paren("mVoiceRegState=")` → `IN_SERVICE`,
  `val_paren("getRilVoiceRadioTechnology=")` → `LTE`.
- **`rat=` must stop at `,`** — the field is `rat=14,primary=…` (no space),
  so `val_after(…, ' ')` swallows `,primary=…`; use endc `,`.
- **`level=` vs `lteLevel=` / `parametersUseForLevel=`**: only the lowercase
  `level=` matches the mLte signal bar; the capital-L variants are
  distinct substrings.
- **Operator** = `mOperatorAlphaLong=` up to `,` (`SKTelecom`); mcc/mnc
  from the first `CellIdentityLte` in the registration infos (`450`/`05`).

## M5b — control (`cmd phone`)

- **`cell.network-types {mask}`** — force RAT via
  `cmd phone set-allowed-network-types-for-users -s 0 <mask>`. The mask is
  a **20-char 0/1 binary string** parsed base-2 (`Long.parseLong(s,2)`);
  `-s 0` (slot) is required or the set resolves subId −1 and fails.
  Session-gated (MUT_CELL): the prior mask is read via `get-…` (names) →
  converted to binary, and the undo re-sets it. The bit layout was decoded
  live: index 0 = NR, 4 = GSM, 5 = HSPA+, **7 = LTE (covers LTE_CA)**,
  10 = HSPA, 11 = HSUPA, 12 = HSDPA, 17 = UMTS, 18 = EDGE, 19 = GPRS.
  LTE-only = `00000001000000000000`; the full SK set =
  `10001101001110000111`.
- **`cell.modem {action: "restart"}`** — `cmd phone restart-modem`; a
  direct action (not session-gated). On this phone it returns **Permission
  denied** (rc 255) — the daemon reports it honestly.
- **`cell.ims {state}`** — `cmd phone ims enable|disable`; direct action,
  rc 0 (silent success; `dumpsys ims` exposes no readable state here).
- **`cell.data {state}`** — mobile data via `svc data enable|disable`
  (not `cmd phone`). Session-gated (MUT_CELL): the prior state is read
  from `settings get global mobile_data` (1 = on) and the undo re-runs
  `svc data` to restore it.

## Limits

- **Raw QMI/diag** — `/dev/smd11` (modem SMD, radio-owned) exists but
  there is **no `/dev/diag` and no QMI binder service**; the radio HAL
  wraps the modem, so raw QMI would need a QMI client over SMD (deeper
  layer, like bt's GATT/relay half). The diag tap is an M6 LKM item.
- **IMEI / device identity** — `dumpsys iphonesubinfo` is empty and
  `cmd iphonesubinfo` has "No shell command implementation"; the IMEI is
  only via the `IPhoneSubInfo` binder (`getDeviceId`), i.e. app-bound.
- Host has no `dumpsys`/`cmd phone`/`svc` → cell commands return `rc=127`
  there; the module is phone-oriented. `09_cell.sh` is the phone-driven
  regression (36/36).