# M5a — Cell read path (poc-cell)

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

## Limits / M5b

- **M5b (control)**: `cmd phone set-allowed-network-types-for-users` (force
  RAT: the current set is
  `GPRS|EDGE|UMTS|HSDPA|HSUPA|HSPA|LTE|HSPA+|GSM|LTE_CA|NR`),
  `restart-modem`, `ims enable/disable` — session-gated mutations + undo,
  mirroring M4b's adapter control.
- **Raw QMI/diag** (`/dev/smd11`) is the deeper modem layer — HAL-bound,
  like bt's GATT/relay half; not exposed to a userspace C daemon here.
- Host has no `dumpsys` → cell commands return `dumpsys rc=127` there; the
  module is phone-oriented. `09_cell.sh` is the phone-driven regression
  (20/20).