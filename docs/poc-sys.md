# sys domain (poc-sys)

The "sys" row of the domains table: **SELinux / Doze / AppOps, setprop, LKM
module loading (nf hooks, diag tap)**. Like bt/cell the state lives in the
kernel / framework, so `core/sys.c` is shell-out + read (the bt.c pattern):
read `/sys` and `/proc` files directly, shell out to getprop/setprop and
dumpsys for the rest.

## Commands

| cmd | source | output |
|-----|--------|--------|
| `sys.selinux` | `/sys/fs/selinux/enforce` | mode (Enforcing/Permissive), enforce (1/0) |
| `sys.doze` | `dumpsys deviceidle` `mState=` | doze_state |
| `sys.lkm` | `/proc/modules` | count, modules[] (names) |
| `sys.getprop {name}` | `getprop <name>` | name, value (trailing \n trimmed) |
| `sys.setprop {name} {value}` | `setprop` | ok |
| `sys.insmod {path}` | `insmod` | ok, rc |
| `sys.rmmod {name}` | `rmmod` | ok, rc |
| `sys.setenforce {mode}` | write `/sys/fs/selinux/enforce` | **session-gated (MUT_SYS) + undo** |

`sys.lkm` on the S25 Ultra lists 60 modules (overseer, kernelsu, camera, …) —
the KernelSU LKM mode + the vendor stack. `sys.setenforce` flips
Enforcing↔Permissive within a session; `session.stop` restores the prior
mode (undo writes the prior value back).

## Notes

- AppOps (`dumpsys appops`) and the diag tap are the deeper sys pieces —
  AppOps is a large dump (a summary command later); the diag tap lands with
  the M6 LKM diag work.
- `11_sys.sh` is the phone-driven regression (16/16).