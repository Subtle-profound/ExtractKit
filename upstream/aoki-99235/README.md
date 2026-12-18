<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 Aoki-Shinshi -->

# CVE-2026-99235 — tracefs hist field-var UAF to tracepoint write (Android LPE)

English | [简体中文](README.zh-CN.md)

Clean-room Rust harness for CVE-2026-99235. A tracefs hist field-variable
use-after-free is reclaimed with an AF_UNIX skb, yielding one controlled
8-byte write per action. The chain uses five writes to swap the task
credentials, restore SELinux state, and load a manager LKO with
`finit_module()`. It is kernel-build specific and only runs with a matching
profile.

## Status

| Item | Value |
|---|---|
| CVE | CVE-2026-99235 |
| Class | LPE, tracefs hist `field_var_hist` use-after-free (CWE-416) |
| Component | tracefs hist / tracepoint static call |
| Target | Android arm64 |
| Verified kernel | `6.12.58-android16-6-g142ddad31e60-abogki576095858-4k` |
| Start | uid 2000 shell, no `su` |
| Gate | forged slot read back with the in-process 99163 reader before `del_h2` |
| Result | uid 0 credentials + `finit_module()` of a patched manager LKO |
| Write | one 8-byte write per trigger via `__static_call_update()` |
| Profile | exact per-release profile via `CVE99235_PROFILE`; g142 defaults retained |
| Verified | 2026-12-04, five-write chain; `finit_module` rc=0 |

## Root cause

The harness creates two hist triggers:

- `H1` — a named hist on `power/suspend_resume`.
- `H2` — a hist on `kmem/rss_stat` with
  `onmatch(power.suspend_resume).cc_99235(val)`.

Deleting `H1` frees its `hist_trigger_data` (kmalloc-2048). `H2` still holds a
`field_var_hist` entry that points at `H1`'s `event_file`. Deleting `H2`
enters `unregister_field_var_hists()`, which dereferences the dangling
`event_file` pointer.

The freed 2024-byte slot is reclaimed with an AF_UNIX `SOCK_DGRAM` skb data
buffer (1600-byte payload → kmalloc-2048). The payload forges a
`trace_event_file`, a `trace_event_call` whose `class->reg` is the real
CFI-compatible `trace_event_reg()`, and a fake `tracepoint`.
`tracepoint_probe_unregister()` → `tracepoint_update_call()` →
`__static_call_update()` then performs one controlled 8-byte write:
`*(u64 *)tp->static_call_key = tp->iterator`.

The freed slot is read back with the in-process 99163 synth-string reader
before any trigger; `del_h2` is only issued when the forged bytes are
confirmed in place.

## Exploit chain

Five writes on the same primitive:

| # | Target | Value |
|---|---|---|
| A | `ok_to_free_tracepoints` | 0 (park payloads) |
| E | `selinux_state.enforcing` | 0 |
| B | `task->real_cred` | fake cred |
| C | `task->cred` | fake cred (uid 0, full caps) |
| R | `selinux_state.enforcing` | 1 (restore after `finit_module`) |

The fake cred in the payload copies the shell cred's `security`, `user`,
`user_ns`, `ucounts` and `group_info`, then sets uid/gid 0 and the full
capability set. `finit_module()` is called with a pre-opened fd.

## Gate routes

### AVC node — `CVE99235_MODE=avcpatch`

Finds the `(init, system, module_load)` AVC deny node and performs two
8-byte writes: `node+8` (`allowed`, default `0xffffffff00000004`) and
`node+0x10` (`auditdeny`, default `0xffffffff00000000`). The node is
verified fail-closed before the writes (`q=0x0000005600000056`,
`tclass=4`).

```sh
CVE99235_MODE=avcpatch CVE99235_AVC_NODE=0x<node> \
  ./target/release/cve99235 <slide_hex>
```

`CVE99235_AVC_V1` / `CVE99235_AVC_V2` override the values.
`CVE99235_MODE=avcaddr` with `CVE99235_AVC_HEAD` prints the derived
targets without writing.

### Ebitmap — via the `w8` primitive

99235 does not ship a dedicated fake-ebitmap builder. The generic single
8-byte write mode can update `policydb.permissive_map`: use
`CVE99235_MODE=w8` with `CVE99235_W8_T` / `CVE99235_W8_V` (and optional
`CVE99235_W8_OFF`) to write the map's node pointer or highbit. A complete
permissive-map route needs an externally prepared fake ebitmap node and two
writes (node + highbit); the dedicated builders are the 99233 `perm` route
and the 99490 `P3_EBITMAP` route.

## Build

```sh
make            # cargo build --release
make test
make push       # adb push the engine to /data/local/tmp
```

The binary is written to `target/release/cve99235`; it uses no external
crates.

## Usage

```sh
/data/local/tmp/cve99235 <slide_hex> [maxwalk]

CVE99235_KO=/data/local/tmp/cve99235-manager-patched.ko \
  /data/local/tmp/cve99235 <slide_hex> [maxwalk]
```

Exit status: 64 on success; 64+errno if `finit_module` fails; 70 if the KO is
missing (the harness refuses before any kernel write).

## Kernel adaptation

The harness loads an exact per-release profile (`CVE99235_PROFILE`). The
profile provides the trace call sites and seven link addresses; a missing
field or release mismatch fails before any kernel write. Historical g142
defaults are retained when no profile is supplied.

A 6.6 profile must state `trace_layout=66` and declare all four task_struct
offsets (`ts_off_tasks`, `ts_off_pid`, `ts_off_real_cred`, `ts_off_cred`).
`6.6.139-android15-8-g160d27909d27-abogki586174352-4k` uses 0x550/0x618/
0x818/0x820 (offline static adaptation, not device-verified); missing layout
or task keys fail closed before any write.

## KernelSU bootstrap

The chain writes a per-boot patched manager LKO with `finit_module()`. The
manager LKO, `ksud`, kernel symbol tables and prebuilt binaries are not
bundled; `CVE99235_KO` points at the patched module supplied by the operator.

## Trace state

The harness creates only the hist triggers it needs, verifies the reclaimed
slot with the in-process 99163 reader, and removes its triggers on both
success and failure paths.

## Mitigations

Built for kernels with KASLR, SELinux enforcing, CFI and `panic_on_oops=1`.
The harness does not modify partitions and does not create persistent root.

## Limitations

- Kernel-build specific; a profile for the exact running release is required.
- A lost race or an incorrect target can panic the device.
- The manager LKO, `ksud`, symbol tables and prebuilt binaries are not
  bundled.

## Repository layout

```
src/        chain engine and in-process 99163 reader
```

## Disclaimer

Authorized testing only. The chain rewrites kernel credentials, changes
SELinux state, loads an unsigned module, and can panic or reboot the device.
Use only on devices you own or are explicitly authorized to test.

## License

MPL-2.0. See `LICENSE`, `LICENSES/` and `THIRD-PARTY-NOTICES.md`.
