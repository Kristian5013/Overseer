# M6 — LKM: nf_hook fast path (poc-lkm)

## The GKI build environment

The S25 Ultra runs the GKI kernel `6.6.127-android15-8-…` (android15-6.6,
KernelSU). There is **no `/lib/modules`, no compiler and no kernel headers
on the device**, so the module is built host-side against a GKI tree:

- `git clone --depth 1 -b android15-6.6-2026-10
  https://android.googlesource.com/kernel/common` → `/mnt/data/gki/common`
  (that branch is 6.6.143; the 16-patch delta vs the device's 6.6.127 is
  fine because `ksud insmod` resolves symbols through **kallsyms**, not
  Module.symvers CRCs).
- Pull the device config: `adb exec-out su -c 'zcat /proc/config.gz' >
  .config`, then `make ARCH=arm64 LLVM=1 olddefconfig`.
- `make ARCH=arm64 LLVM=1 modules_prepare` — needs `bc` (timeconst.h).
- Toolchain: the NDK r30 LLVM (`clang` 21 / `ld.lld` / `llvm-ar`) on PATH.

`tools/lkm/Makefile` builds `overseer.ko` with `KBUILD_MODPOST_WARN=1`:
vmlinux was never built so Module.symvers is empty and modpost would fail
on `_printk`/`module_layout`; kallsyms access makes those CRCs irrelevant.

## The module (`tools/lkm/overseer.c`)

The **nf_hook fast path**: an `NF_INET_PRE_ROUTING` IPv4 hook that stamps
`skb->mark` on matching flows, replacing the iptables mark rules (faster,
less netd noise). A later clsact/qdisc classifies by mark with no
userspace round-trip.

- Module params: `mark` (the nf mark), `proto` (IP protocol filter,
  0 = any), `marked` (a live counter, read-only).
- Settable at insmod (`ksud insmod overseer.ko mark=0x7 proto=17`) and
  live via sysfs (`/sys/module/overseer/parameters/{mark,proto,marked}`).
- `struct nf_hook_ops` has **no `.owner` field on 6.6** (removed); the hook
  registers via `nf_register_net_hook(&init_net, …)`.
- A `/* … parameters/* … */` comment trips `-Wcomment` (the `/*` inside);
  keep wildcard paths out of block comments.

## Deploy: `ksud insmod`

KernelSU LKM mode is active (`kernelsu` in /proc/modules). `ksud insmod
overseer.ko` loads it "with kallsyms access" — the vermagic mismatch
(6.6.143 vs 6.6.127) is tolerated and there is no CRC check. Verified:
dmesg `overseer: LKM loaded, nf_hook@PRE_ROUTING …`, the module live in
/proc/modules, and the `marked` counter climbing with traffic.

## Diag tap (M6b)

The core-spec also lists a **diag tap** (baseband diagnostics for the cell
domain). `/dev/diag` is absent on this device (the radio HAL owns the
modem), so the diag tap is the deeper M6b piece — it needs the baseband
diag path (a kernel diag-char OR a USB/serial diag tap), not the
userspace dumpsys/cmd route the cell module uses.

## Testing

`10_lkm.sh` (phone-driven, 6/6): build → push → `ksud insmod` → the
PRE_ROUTING load message, the `marked` counter climbing with 5 pings, the
default params, insmod-arg overrides, and a live sysfs mark write. The
build artifacts (`*.o *.ko Module.symvers …`) are gitignored — only the
source + Makefile are committed.