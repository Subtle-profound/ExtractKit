<!-- SPDX-License-Identifier: GPL-2.0-only -->
<!-- Copyright (C) 2026 woshigenm <woshigenm@gmail.com> -->

# CVE-2026-53361 — AF_UNIX GC/oob_skb UAF (Android LPE)

English | [简体中文](README.zh-CN.md)

Android local privilege escalation (LPE) research. This repository contains a
clean-room Rust harness for the AF_UNIX garbage-collector use-after-free in
`__unix_gc()` / `unix_stream_recv_urg()`. Starting from a `uid 2000` shell
under SELinux enforcing, the chain opens a permissive window with the same
primitive, writes the exec child's credentials, and loads a KernelSU-compatible
manager LKM followed by the manager's `ksud` userspace.

Upstream project: <https://github.com/Aoki-Shinshi/CVE-2026-53361> (MPL-2.0).

## Status

| Item | Value |
|---|---|
| CVE | CVE-2026-53361 |
| Class | LPE, use-after-free (CWE-416) |
| Component | `net/unix/garbage.c` (`__unix_gc()`), `net/unix/af_unix.c` (`unix_stream_recv_urg()`) |
| Target | HONOR YLP-W00 (arm64, 4 KiB pages) |
| Verified kernel | `6.12.58-android16-6-g142ddad31e60-abogki576095858-4k` |
| Start | `uid 2000` shell, SELinux enforcing, bootloader locked, no `su` |
| Gate | `seen=512 confirmed=true`; cold boot needed 281/300 attempts for the SELinux gate, 37 for the credential gate |
| Result | `uid 0` with `CapPrm/CapEff/CapBnd=0xffffff88`, `kernelsu` LKM live, `ksud` installed, SELinux restored to enforcing |
| Profile | `profiles/cve53361-g142ddad31e60.profile` (exact release match required) |
| Verified | 2026-11-30, warm boot and cold boot; cold-boot slide `0x252b000000` |
| Upstream | <https://github.com/Aoki-Shinshi/CVE-2026-53361> |

Only a profile whose `release=` exactly matches `uname -r` is accepted; any
other kernel build fails closed.

## Root cause

A `MSG_OOB` byte on an `AF_UNIX` stream socket stores an skb in both
`unix_sock->oob_skb` and the receive queue. When `__unix_gc()` frees that skb
from the GC hitlist it does not clear `oob_skb`. A later `recv(MSG_OOB)`
enters `unix_stream_recv_urg()` with the dangling pointer, clears the stale
field, and uses `oob_skb->prev` as a live skb. If the freed 256-byte skb slot
is reclaimed by attacker data, `__skb_unlink()` performs two linked-list
stores (an arbitrary 8-byte write) and `consume_skb()` supplies a 32-bit
dataref decrement.

The harness uses the decrement on `selinux_state.enforcing` (1 → 0) and the
paired write on the credential capability words. The full local analysis
notes are kept outside the published repository.

## Exploit chain

**Stage 1 — native SELinux safegate**

1. The gate races `__unix_gc()` against `recv(MSG_OOB)`. It waits for the
   GC's real `skb:kfree_skb(S)` record, flushes the watch CPU's skbuff partial
   list, and arms 512 kmalloc-256 carriers (fsetxattr / UHID) containing the
   fake sk_buff.
2. The destructive receive only fires after a carrier is confirmed at the
   freed slot's address. A successful hit decrements
   `selinux_state.enforcing` to 0.

**Stage 2 — credential write**

3. The UHID/Wacom anchor provides the KASLR slide and the `uhid_device` heap
   base. The engine then leaks the exec child's private `struct cred` address
   from `kmem_cache_alloc` records.
4. One UAF hit performs the paired write at `cred+0x44` (`cap_bset`) and
   `cred+0x34` (`cap_permitted`). File capabilities survive `exec` even with
   the shell's locked securebits, so the child keeps `CAP_SYS_MODULE`.
5. The child calls `setuid(0)`, verifies `uid=0`, and re-execs the engine with
   file capabilities. `/data` is remounted without `MS_NOSUID` in a private
   mount namespace only.

**Stage 3 — KernelSU hand-off**

6. `ko_patch` resolves the manager LKM's imported symbols for this boot's
   slide and rewrites its vermagic for the running `uname -r`.
7. The post script copies `ksud`, patches the LKM's late-load enforcing
   branch, calls `finit_module`, installs the userspace, applies KSU features,
   optionally runs `ksud late-load`, and restores enforcing.

## Build

Requirements:

- Rust toolchain with the `aarch64-linux-android` target
- Android NDK r29 at `/opt/android-ndk-r29` (override with `NDK=`)
- GNU make
- adb for deployment

```sh
make                         # cargo build --release --target aarch64-linux-android
make NDK=/path/to/ndk
make push                    # engine, profile and harness to /data/local/tmp
make help
```

The binary is written to
`target/aarch64-linux-android/release/cve53361`. It uses no external crates.

## Usage

The repository does not bundle the manager LKM, `ksud`, kernel symbol tables
or the patcher. The harness expects these files under `/data/local/tmp`:

| File | Meaning |
|---|---|
| `hb-manager.ko` | manager LKM (the manager APK's embedded `kernelsu.ko`) |
| `syms_kernel.txt` | symbol table for the exact running release |
| `ko_patch` | patcher built from the companion `ko_patch.c` source |
| `ksud-cleanroom` | manager APK's `lib/arm64-v8a/libksud.so` |
| `cve53361-post.sh` | post/KSU installer |
| `ksu_chain.sh` | full-chain wrapper |
| `cve53361.profile` | profile matching `uname -r` |

Extracting the module from an installed manager follows the embedded binary
extraction flow:

```sh
pm path me.weishu.kernelsu
cp <base>/lib/arm64-v8a/libksud.so /data/local/tmp/ksud
/data/local/tmp/ksud debug extract-binary android16-6.12_kernelsu.ko /data/local/tmp/kernelsu.ko
/data/local/tmp/ko_patch /data/local/tmp/kernelsu.ko /data/local/tmp/hb-manager-patched.ko \
  /data/local/tmp/syms_kernel.txt 0x<boot slide> "$(uname -r)"
```

`ksu_chain.sh` performs the `ko_patch` step itself with the slide the engine
leaked, so only the unpatched `hb-manager.ko`, `syms_kernel.txt` and
`ko_patch` need to be staged.

Cold-boot staging from a persistent directory:

```sh
# /sdcard/cccodroid/cve53361 holds the engine, harness, profile and manager assets
CVE53361_MANAGER_PKG=me.weishu.kernelsu \
  sh /sdcard/cccodroid/cve53361/stage_and_run.sh
```

Already-staged run:

```sh
HB53361_ENGINE=/data/local/tmp/cve53361/cve53361 \
CVE53361_KSUD=/data/local/tmp/ksud-cleanroom \
CVE53361_MANAGER_PKG=me.weishu.kernelsu \
sh /data/local/tmp/ksu_chain.sh
```

`CVE53361_MANAGER_PKG` enables the optional late-load manager registration
step. It is not needed for the `su` result; without it the post reports
`HB53361_LATELOAD=skipped`.

### Expected output

Key milestones from the verified cold-boot run:

```text
[chain2] safe gate S=0xffffff8871b44f00 carriers=512 armed=512 seen=512 inpage=32 confirmed=true
[credchild-proof] uid=0 setuid_rc=0 unshare_rc=0 mount_rc=0 file_ok=true
HB53361_LOADKO=rc=0
HB53361_KS_INSTALL=0
HB53361_LATELOAD=ok
HB53361_DONE=1 rc=0 enforce=1
```

After the run, `su -c id` reports `uid=0(root)` with `context=u:r:ksu:s0`,
`/proc/modules` lists `kernelsu`, and `/sys/fs/selinux/enforce` is `1`.

## Kernel adaptation

`profiles/` carries the per-kernel facts: link-time symbol addresses, `struct
cred` offsets and the UHID/Wacom anchor offsets. This repository ships only the
verified YLP-W00 profile, `profiles/cve53361-g142ddad31e60.profile`. The engine
selects it by exact `uname -r` and refuses any other build; offsets are never
reused across releases. A new build needs its own profile generated from the
matching `vmlinux` and BTF.

## KernelSU bootstrap

The post path reuses the manager's own userspace instead of bundling it:

1. extract the KMI module with `ksud debug extract-binary` and copy
   `libksud.so` as `ksud`;
2. patch the module for this boot with `ko_patch` (all 226 imported symbols
   resolved, vermagic rewritten to `uname -r`);
3. load it with `finit_module(..., "allow_shell=1", 0)`;
4. run `ksud install`, apply the configured KSU features, and register the
   manager package through `ksud late-load`;
5. restore `/sys/fs/selinux/enforce` to 1.

The verified run loaded `kernelsu` (221184 bytes) and returned
`HB53361_ENFORCE=1` at the end. The manager LKM, `ksud` and symbol tables are
external inputs and are not distributed with this repository.

## Trace state

The vendor tracing setup leaves about 90 events enabled with `tracing_on=1`
and 15–18 MB per-CPU ring buffers. A "read until empty" drain therefore never
terminates. The gate resets the per-CPU buffers through the writable `trace`
file immediately before arming `skb:kfree_skb`; this leaves only records
produced after the reset, which fit in the arm's read cap. The reset also runs
before the cred-child exec so the cred allocation is not buried under stale
vendor records.

## Mitigations (this build)

| Mitigation | State |
|---|---|
| KASLR | on — slide leaked through the UHID/Wacom serial-enforce OOB read |
| PAN | on — `ARM64_PAN` and `ARM64_SW_TTBR0_PAN` |
| KCFI (`CFI_CLANG`) | on — no indirect-call hijack; the chain only performs data writes |
| SELinux | Enforcing at rest; stage 1 clears `selinux_state.enforcing` and the post restores it to 1 |
| Heap hardening | `INIT_ON_ALLOC_DEFAULT_ON`, `SLAB_FREELIST_RANDOM`, `SLAB_FREELIST_HARDENED` |
| STATIC_USERMODEHELPER | `""` — usermodehelper is a no-op; the chain does not use it |

## Limitations

- Exploitation is probabilistic. The SELinux safegate needed 281 of 300
  attempts on the verified cold boot; the wrapper retries up to three such
  runs. The credential gate is usually faster.
- The chain requires the exact g142 profile, a writable tracefs setup, and
  external manager assets. Any missing input fails closed.
- It rewrites kernel credentials, clears SELinux enforcement for the module
  load, and can panic or reboot the device if a reclaim misses.
- Root is temporary: a reboot clears the LKM, the permissive window and the
  kernel credential state. No partition or persistent root is created.
- Manager UI registration was not inspected; `ksud late-load` returns rc=0
  with `runtime_mode: late-load`, but the user-visible manager state is not
  verified.

## Repository layout

```text
.
├── Makefile                  # NDK cross build, push and run targets
├── README.md
├── README.zh-CN.md           # Chinese version
├── LICENSE                   # GPL-2.0-only
├── LICENSE-MPL               # MPL-2.0 (upstream files)
├── NOTICE                    # mixed-license and third-party notices
├── Cargo.toml / Cargo.lock
├── profiles/                 # exact-release g142 profile
├── harness/                  # cold-boot staging, post and KSU chain
├── src/                      # Rust engine and chain modules
├── docs/                     # local analysis notes (not distributed)
├── logs/                     # runtime logs (git-ignored)
└── target/                   # build output (git-ignored)
```

## Disclaimer

Provided for authorized security research and education only. Do not use
against devices you do not own or have explicit permission to test. Kernel
excerpts and third-party components remain under their own licenses.

## License

This repository is licensed under GPL-2.0-only (see `LICENSE`), except for
the files under `src/`, `harness/` and `profiles/`, and `Cargo.toml` /
`Cargo.lock`, which come from the upstream project
<https://github.com/Aoki-Shinshi/CVE-2026-53361> and remain MPL-2.0 (see
`LICENSE-MPL`). Modified upstream files carry a `Modified` notice in their
header. The combined work is distributed as a whole under GPLv2.

The source form of the MPL-2.0 files is this repository. Third-party
components are not bundled: the KernelSU manager LKM and `ksud` (GPL-3.0),
the `ko_patch` source from a companion research branch (GPL-2.0), and the
Google kernelCTF submission (Apache-2.0) are external inputs or references.
See `NOTICE` for the file list and third-party attribution.
