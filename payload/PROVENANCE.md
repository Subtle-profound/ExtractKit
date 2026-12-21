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
| `payload/ek-loader/ek-loader` | 899,888 | `b6a9bd4a12fa69bc068662c64bf123710806108c2758e301a7b8c5a2af31be7a` | 本仓自写 `payload/src/ek-loader/ek-loader.c`，NDK clang `-O2 -s -static`；子命令 `patch/load/probe/anchor/extractko` | 是 |

## 2. M6+Forge 链资产（`app/src/main/assets/payload/m6/`）

来自 M6+Forge 1.2.19 APK 资源原样提取，随包服务于 98260 与 99490 两条链；上游未附构建源，本仓不可重建。全部经 `tools/gen-sums.py` 纳入两份 SHA256SUMS。

| 文件 | size | sha256 |
|---|---|---|
| `bin/exploit-98260` | 467,264 | `4997e5cf7491bc9f304e54e9b16900119e724f2413090889018c58e4fa4a6629` |
| `bin/exploit-98260-g7db` | 467,264 | `d659d148f42679952a195cc3660e9005e7efc49f02f06232abb29a831ccdf15e` |
| `bin/cve99490` | 1,062,536 | `15e7b19e9672839cf92edf813aeaf497d91a46a15645bb99ab7416025693ab55` |
| `bin/dynload` | 421,728 | `91357db958e1175482fdd1c849b25bfd02a3e740ee88002e4e85f6d6c5cb150e` |
| `bin/su98260` | 418,016 | `7ae96298d21d6190a037968805b6b16b5bf24b6e7ed3f985c3af188017d80b22` |
| `bin/sucall` | 417,184 | `7928c097cfc967fc65dce3f02e9ebd5ec0ffb5e32c6859234fa8af6ea2ac61b8` |
| `bin/m6prep` | 605,512 | `85a487e4f0fad91dbcc8654e2f9602463fc9fa1061490bc3d61e22b9f92a3128` |
| `bin/kopatch` | 462,144 | `77748764945077d529a32d167c87bb4021e4b6657615f924a6f1d4335f3cf2dd` |
| `bin/ksuhook.ko` | 28,946 | `3bac7e5ad49174e8a0e18b52f9ab0bd1986fb9950fa49660323fd86d382065ca` |
| `bin/ksuselhide.ko` | 24,470 | `a574c4aa3e05a0de91fbb9c1774c11915158a2c80db3b0971557fc4bd19762b0` |
| `bin/ksufeature.ko` | 11,290 | `0b1816d5cd7e0f16d5c875dff70e0b4d7f71e7f153a011816045dfa7a6f125b8` |
| `bin/hme_fix.ko` | 11,069 | `e5cb355d25c0c24e164335b400643ec0c26a1ec8078a87c547a7f37692097f36` |

- 动态 98260 三件套（9.703）：`bin/exploit-98260-dyn`（8,240 B，`ff3dfd60c495f0b18486796eac35f93e944bd4acbdfe0b0b7699675953ec520f`）、`bin/libmagicroot.so`（84,080 B，`ab1400cf5ee207389b6ee384f08b3d96502ccc4eef7d4606f827e6b835bc0ea3`）由 `tools/rebuild-98260.sh` + `tools/upstream-98260/`（NDK r30 clang 21）逐字节重建；`scripts/route98260-dyn.sh`（4,364 B，`6d7ca37d3bceccfc13a439b3fbf6ed923b191fcf74b9dc051998bdb5331dadc5`）为纯文本脚本，随包唯一源。
- `scripts/common.sh`、`scripts/ensure_manager.sh`：原样；`scripts/route98260.sh` 增补 `EXTRACTKIT_LOADER` 分支（lateload 经 `su98260` 调 `ek_finalize.sh`）；`scripts/route99490.sh` latch 守卫仅接受 kopatch。
- `profiles/` 5 份、`syms/` 3 份：原样。
- `ek_finalize.sh`、`ksu_stage.sh` 为纯文本，随包唯一源；改后跑 `python tools/gen-ksu-stage.py --write`。

## 3. 可重建步骤（NDK r30，`D:/dsh tool/android-ndk-r30`）

```bash
# ek143204 uar（必须在其目录内编，两个 .inc 不能搬走）
cd payload/src/ek143204
"$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe" --target=aarch64-linux-android33 -O2 -s -static -Wall -Wextra -Wno-unused-parameter -pthread -ffunction-sections -fdata-sections -Wl,--gc-sections -o uar uar.c profile.c
# ek-loader
cd payload/src/ek-loader && "$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe" --target=aarch64-linux-android33 -O2 -s -static -o ek-loader ek-loader.c
# ek99491（见 payload/src/ek99491 与 Makefile）
```

`payload/src/` 只保留仍被随包资产使用的源码：`ek-loader/`、`ek99491/`、`ek143204/`、`ksu_stage.h`（生成物）。98260/98937/99490 的旧源码与文档已删除或仅留上游快照于 `upstream/`。
