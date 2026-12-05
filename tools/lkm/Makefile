# tools/lkm/Makefile — build the Overseer LKM against the GKI kernel.
#
# The kernel tree is a shallow clone of android15-6.6 (GKI common kernel);
# modules_prepare was run against the device config pulled from
# /proc/config.gz. Override KDIR if the tree lives elsewhere:
#   make KDIR=/path/to/common
#
# The NDK LLVM toolchain (clang 21 / ld.lld / llvm-ar) must be on PATH:
#   export PATH=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH
#   make

obj-m += overseer.o

KDIR ?= /mnt/data/gki/common

# KBUILD_MODPOST_WARN=1: the GKI tree here is modules_prepare'd but vmlinux
# was never built, so Module.symvers is empty and modpost would fail on the
# core symbols (_printk, module_layout). We load via KernelSU's `ksud
# insmod`, which resolves symbols through kallsyms — no CRC matching — so
# demoting those to warnings is correct for this workflow.
all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) ARCH=arm64 LLVM=1 KBUILD_MODPOST_WARN=1 modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
