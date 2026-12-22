# PROVENANCE —— 出厂字节来源与可重建性

核对：`python tools/check-artifacts.py`（5 条原生资产指纹）；改资产后 `python tools/check-artifacts.py --write` 再 `python tools/gen-sums.py --write`（生成 `app/src/main/assets/SHA256SUMS.txt` 与 `payload/SHA256SUMS.txt`）。

## 1. 原生资产

| 资产（`app/src/main/assets/` 下） | size | sha256 | 出处 | 本仓可重建 |
|---|---|---|---|---|
| `payload/ek53361/EK-53361` | 675,208 | `813c65c9df22424e43d0e03e8653218c664fec70e1ce279e7a3640eb3fcf4afd` | 上游/第三方 53361 引擎（静态 aarch64），vm 侧只读 | 否（无完整 Rust 源） |
| `payload/ek53361/EK-53361-SIG` | 621,832 | `8caa18ff3a650d0347724661212dadc3431d04daf88e65a467c8340904dff2ef` | 同上 `sig_enforce` 变体 | 否 |
| `payload/ek99235/ek99235` | 395,096 | `9e23e02842b951479272b1ca52633e9967d4c2e42c1b81fcc86ce0e37c4ea621` | 第三方 99235 引擎 | 否 |
| `payload/ek99491tracefs/ek99491tracefs-6.6` | 129,176 | `ddffc12abfeeb2de858a9d2b8f9607cafb8647461ad94952dd80c5b9222850f4` | 本仓 `payload/src/ek99491`（`exp.c` 加 `EK_FINALIZE_SH` 交接后）NDK r30 重编 strip | 是（见下） |
| `payload/ek143204/uar` | 350,104 | `b0b7d24fcd8422d1e72241e769f7d2e5f20746686181b6d0c6da6b17c23db300` | `payload/src/ek143204`（上游 `uar.c` + `lateload.inc` `UAR_POST_SH` 集成）NDK clang `-O2 -s -static` | 是（同 NDK 逐字节） |
| `payload/ek-loader/ek-loader` | 447,656 | `3eb4f698d2f54c54a62c7b86b3cca6c8a0177189a2af7117092e30edeb1011c6` | 本仓自写 `payload/src/ek-loader/ek-loader.c`，NDK clang `-O2 -s -static`；子命令 `patch/load/probe/anchor/extractko` | 是 |

## 2. EK-98260 官方 timer 链（`app/src/main/assets/payload/ek98260/`）

仅随包 `bin/` 与 `scripts/`；旧 M6+Forge 的漏洞二进制、profiles、syms 与旧脚本均已移出产品。

| 文件 | size | sha256 | 来源与可重建 |
|---|---|---|---|
| `bin/ek98260` | 310,400 | `b3c328a6605b60b7bb1832b98967871fd241b72ede776ad720b657072bc54b13` | `payload/src/ek98260/timer.c`，YuKongA/CVE-2026-98260（MIT，上游 main `ddea8125eeda2dfaf374764ccaf7c45ddc441394`）；本仓只留官方提取的 `D:/boot` 22 个 kbuilds 头。两处最小补丁：`EXTRACTKIT_FINALIZE_SH` 存在时由官方 fake worker 写 enforce=0、回读并输出 `EK98260_ROOT_WINDOW uid=0 euid=0 enforce=0` 后 exec 统一 finalizer；此模式不调用官方 `write_ksu_script()`，不触碰上游 stage。官方 timer 自身不调用 `finit_module`/`ksud`，装载与注册由 finalizer 完成。NDK r27b clang `--target=aarch64-linux-android35 -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -ffunction-sections -fdata-sections -Wl,--gc-sections -Wl,-s -Wl,--build-id=none -Wl,-z,norelro -pthread`；`sh tools/rebuild-98260.sh` 重建，两次产物哈希一致（是）。 |
| `bin/ek98260prep` | 605,512 | `85a487e4f0fad91dbcc8654e2f9602463fc9fa1061490bc3d61e22b9f92a3128` | M6+Forge 1.2.19 APK 资源原样提取；只从已安装管理器 APK 抽取 `manager.ko`/`ksud`/meta，不参与提权与装载。上游无构建源（否）。 |

- `scripts/ek98260_common.sh`、`scripts/ek98260_chain.sh` 是随包唯一文本源（LF）：链脚本只启动官方 timer、等待并核验 root 窗口与 finalizer 精确回执，不直接装载或注册。
- `Ek98260Runner.SUPPORTED` 与 vendored `kbuilds/*.h` 一致，只含 `D:/boot` 中官方 timer 提取成功的 22 个 release；其中 21 个有 `payload/ksyms/ek-g<token>.ksyms` 可用于 kopatch，`6.1.157-android14-11-maybe-dirty` 无 token 与全符号表，只能 lateload。提权前未到 uid=0+Permissive 不会进入装载器。
- `ek_finalize.sh`、`ksu_stage.sh` 为纯文本，随包唯一源；改后跑 `python tools/gen-ksu-stage.py --write`。

## 3. 可重建步骤（旧链 NDK r30；98260 用上面的 rebuild-98260.sh 与 NDK r27b）

```bash
# ek143204 uar（必须在其目录内编，两个 .inc 不能搬走）
cd payload/src/ek143204
"$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe" --target=aarch64-linux-android33 -O2 -s -static -Wall -Wextra -Wno-unused-parameter -pthread -ffunction-sections -fdata-sections -Wl,--gc-sections -o uar uar.c profile.c
# ek-loader
cd payload/src/ek-loader && "$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe" --target=aarch64-linux-android33 -O2 -s -static -o ek-loader ek-loader.c
# ek99491（见 payload/src/ek99491 与 Makefile）
```

`payload/src/` 只保留仍被随包资产使用的源码：`ek-loader/`、`ek99491/`、`ek143204/`、`ek98260/`（官方 timer + kbuilds + LICENSE）、`ksu_stage.h`（生成物）。98937/99490 的旧源码与产品资产已删除；`upstream/` 仅为历史参考快照，不进入 APK。
