# PROVENANCE —— 每个出厂字节从哪来、能不能重建

这份清单回答一个问题：**随包的 .so / 可执行文件 / 脚本，哪一个能在本仓库从源码重建，哪一个不能。**
不能重建的要写清出处，并且由 `tools/check-artifacts.py` 盯住字节。

核对命令：

```
python tools/check-artifacts.py          # 5 个原生资产 vs 指纹基线，任何不符 exit 1
python tools/check-artifacts.py --write  # 改完资产后重写 size/sha256，随后必须跑 gen-sums.py --write
python tools/gen-sums.py                 # assets/ 全部 121 个文件的两份 SHA256SUMS
python tools/gen-upstream-sums.py        # upstream/ 169 个上游快照文件 vs upstream/VENDOR.sha256
```

## 1. 原生资产（payload/artifacts/fingerprint.json 是机器可读版）

| 资产 | size | sha256 | 出处 | 可重建 |
|---|---|---|---|---|
| `payload/ek53361/EK-53361` | 675,208 | 813c65c9df22… | LingRoot 2.4.0 / woshigenm `CVE-2026-53361` 分支，Rust 静态链，Windows 构建 | **否** |
| `payload/ek53361/EK-53361-SIG` | 621,832 | 8caa18ff3a65… | 同一分支的 exp53361，多 `sig_enforce` 目标与 `copy_file_range`，Termux 构建 | **否** |
| ~~`payload/ek53361/EK-53361-LLPATCH`~~ | 257,928 | 5cbe5da02d7b… | 同分支；与 `ek53361_post.sh` 内嵌 base64 逐字节相同 | **否**（但可从脚本还原）。2026-12-18：已移出 `assets/`（从不下发，258 KB 只是打包死重）→ `app/src/test/resources/EK-53361-LLPATCH`，只作 `Ek53361AdaptiveTest` 的比对基准 |
| ~~`payload/ek98260`~~ | ~~496,336~~ | ~~2e2f67efb508…~~ | 9.688（m11708）整链下架，随包字节与源码（`ek-core-uid0.c`、`ek98260-6.12/`）一并删除 | **已删** |
| `payload/ek99235/ek99235` | 395,096 | 9e23e02842b9… | `_dl99235` 更晚修订（9.54x/9.64x 世代） | **否** |
| `payload/ek99491tracefs/ek99491tracefs-6.6` | 131,776 | 862425225847… | `_upstream-live` 99491 **revision C**（第三方 KSU 段无源码） | 部分 |
| `payload/ek-loader/ek-loader` | 899,696 | 见 `fingerprint.json` | 本仓库 `payload/src/ek-loader/ek-loader.c` 自写（21,368 B），NDK clang `-O2 -s -static` 编出 aarch64 静态 ELF；子命令 `patch/load/probe/anchor`：把 ko 的 UND 符号按 `/proc/kallsyms`+slide 重定位成 SHN_ABS、改 vermagic release 前缀、`--no-enforce` 时 NOP 掉 `setenforce` 调用点，`load` 走 `finit_module`。9.694 起取代 bindko/patchko/loadko | **是**（源码在盘上，NDK r30 重建） |
| `payload/ek143204/uar` | 350,104 | b0b7d24fcd84… | AwesomeHyper `CVE-2026-143204`（GPL-2.0）**上游原字节**：`uar.c` 67,625 B 编出，仅保留本仓库 `lateload.inc` 的 `UAR_POST_SH` 集成改动。9.688（m11708）把 9.683–9.687 的十处保护性补丁（门禁取证、建连自检、自适应过滤器、成对探测）全部撤回 | **上游**：源码与字节都在盘上，本机 NDK 不在时可取上游发行字节 |

### 为什么大部分「不可重建」

1. **上游源码不在盘上。** 53361 两个引擎都需 `bindko.rs` / `mgrreg.rs` / `extractko.rs`，三份本地快照全缺；
   99235 随包二进制来自一个比手上源码树更晚、未公开的修订（源码树编出来连 `cmd` 模式都不存在）。
2. **不同代（9.688 起只剩历史意义）。** 曾经的 `payload/src/ek-core-uid0.c`（9.213 代）与随包 `ek98260`（9.211 代）不是一代；
   9.688（m11708）随 98260 整链下架，源码与字节都已删除，这一条不再约束任何出货资产。
3. **工具链不同。** 98260 6.12 支曾是 clang 21.0.0（r563880c）编的 ET_DYN（本机 NDK r30 是 r574158c），该支已删；
   本机无 rustc（`stable-x86_64-pc-windows-msvc` 缺 `rustc.exe`），53361/99235 的 Rust 引擎无法重编
   （98937 整组已于 2026-12-18 删除，见 §4）。

### 1.1 ek143204 uar：源码齐，字节可复现

随包 `payload/ek143204/uar` = 350,104 B，sha256 `b0b7d24fcd8422d1e72241e769f7d2e5f20746686181b6d0c6da6b17c23db300`。
它由 `payload/src/ek143204/` 编出：上游 `uar.c`（67,625 B，与 AwesomeHyper 仓库快照相同）+ `profile.c` / `profile.h`
+ 本仓库两个 include —— `stageb.inc` 与 `lateload.inc`（只在 uar 拿到 uid0 后拉起 `ksu_stage.sh`，即 `UAR_POST_SH` 钩子）。

9.683–9.687 期间 uar.c 上叠过十处保护性补丁（门禁取证、建连自检、自适应热过滤器、成对探测），9.688（m11708）全部撤回，
`uar.c` 回到上游快照；因此 `tools/check-artifacts.py` 的 required 只剩 `CVE-2026-143204` / `late-load` / `UAR_POST_SH` /
`--allow-shell` / `--profile` 这几个上游与集成都有的串，`forbidden` 反向禁止 `[!] gate a=` / `UAR_LEAK_SWEEP_MAX` /
`UAR_FILTER_INSNS` / `[*] hot filter` / `FILTER_FAIL` 回来。

```
cd payload/src/ek143204
D:/dsh tool/android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe \
  --target=aarch64-linux-android33 -O2 -s -static -Wall -Wextra -Wno-unused-parameter \
  -pthread -ffunction-sections -fdata-sections -Wl,--gc-sections -o uar uar.c profile.c
```

2026-12-19 实测（本机 NDK r30）：产物 350,104 B / `b0b7d24fcd84…`，与随包字节**逐字节相同**（同 NDK 下可复现；换 clang 版本会改哈希）。
`uar.c` 末尾用 `#include "stageb.inc"` / `#include "lateload.inc"`，必须在 `payload/src/ek143204/` 目录下编，这两个 .inc 不能改名。

### 可重建的那部分怎么建

```
# 1) uar（ek143204 链）：唯一可复现的原生资产，必须站在它自己的目录里编
cd payload/src/ek143204
NDK="D:/dsh tool/android-ndk-r30" ; "$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe" \
  --target=aarch64-linux-android33 -O2 -s -static -Wall -Wextra -Wno-unused-parameter -pthread \
  -ffunction-sections -fdata-sections -Wl,--gc-sections -o uar uar.c profile.c
# 产物拷到 app/src/main/assets/payload/ek143204/uar：350,104 B / sha256 b0b7d24fcd84…
# uar.c 靠 #include "stageb.inc" 与 "lateload.inc"，两个 .inc 不能改名、不能搬到别的目录

# 2) 其余原生源码只做语法检查（它们没有随包字节，或字节不可复现 —— 见第 1 节）
NDK="D:/dsh tool/android-ndk-r30" ; "$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe" \
  --target=aarch64-linux-android34 --sysroot="$NDK/toolchains/llvm/prebuilt/windows-x86_64/sysroot" \
  -fsyntax-only -I payload/src payload/src/ek-calib.c payload/src/ek53361_llpatch.c
```

`payload/src/ksu_stage.h` 是 `assets/stage/ksu_stage.sh` 的生成物（唯一源），改脚本后先跑
`python tools/gen-ksu-stage.py --write`；`--check` 发现漂移就拒绝编译。

9.688 起 `tools/build-payload.sh` 已重指向 uar（原来编的是随 98260 一起删掉的 `ek-core-uid0.c`）；
`tools/check-env-plumbing.py` 与 `tools/check-parity.py` 只服务已下架的 98260，同批删除。


## 2. 脚本类资产：都有源，且在同一棵树里

| 脚本 | 位置 | 上游对照 | 关系 |
|---|---|---|---|
| `ek53361_chain.sh` / `ek53361_post.sh` | `assets/payload/ek53361/` | `upstream/aoki-53361/harness/`（同名文件） | 同代：**改动前** sha256 前 16 位与上游相同（`aaecdeaab74119ce` / `dc8704c675e9abb7`）；现在 Kit 版已加 KON 白名单、字节钉与 `trap` 回滚（前 16 位 `56c7d333…` / `01fcfee6…`，506 / 5,626 行 vs 上游 171 / 493 行） |
| `ksu_stage.sh` | `assets/stage/` | 自研 | 唯一源；`payload/src/ksu_stage.h` 由它生成 |
| `ek99235_chain.sh` | `assets/payload/ek99235/` | `upstream/aoki-99235/`（**只有 Rust 源，没有 harness**） | 自研壳；变量名口径与 App 不一致（App 导 `EK99235_RELEASE`，脚本读 `CVE99235_RELEASE`——**现存缺陷**） |
| `symlib/kallsyms/*.ksg` | `assets/symlib/` | boot 镜像 kallsyms（`tools/find-kallsyms.py` 可重建） | 各链共用的全符号表；`linux_kernel_index.tsv` 同目录 |
| `ek143204_run.sh` / `ek143204_post.sh` | `assets/payload/ek143204/` | 自研（无上游对应物；上游只有 C 里的一体化链路） | 驱动壳 + uid0 侧钩子：uar 起链、四道 sha 钉、尾部转日志、`kill -9` 收掉永挂的 uar；post.sh 只做「开 enforce → 调 ksu_stage.sh → 判活 → 收尾」 |
| `profiles/ek143204-*.json`（29 份） | `assets/payload/ek143204/profiles/` | 上游 AwesomeHyper 发布 2 份（vivo 6.12.58 `pd2618` / 一加 6.18.21 `pyb110`）+ 本仓库按 `D:/boot` 镜像现场推导 27 份 | 上游原样 42 键 JSON（`verified=1`）；本机生成 27 份同契约、`verified=0`、`tested=0`（5.15 两条、6.1 十二条、6.6 八条、6.12 四条，另有 6.12.58 一份与上游同 release ⇒ 删掉，避免同一内核两份不同 `phle_kobj_delta`）。9.688（m11708）曾只留 2 条，9.690（m12731）恢复全内核覆盖（先适配，跑不跑通另说）；表外内核仍靠标定页生成 `files/ek143204/p-<hash>.json` |

## 3. 改资产之前必须知道的三件事

1. **sha256 有消费者。** `PayloadCatalog.kt` 的常量 + 两份 `assets/SHA256SUMS.txt`（各 148 行）三处必须同步，
   否则 `PayloadCatalogTest` 先红，装机后推包时的字节校验也会对不上。改完按这个顺序跑：
   `check-artifacts.py --write` → `gen-sums.py --write` → `:app:testDebugUnitTest`。
2. ~~**`ek98260` 不要用当前源码重编直接替换。**~~ 9.688（m11708）整链下架，源码与字节都已删除；
   这条只剩史料价值（当年 9.213 源码代的 `pipe_plant` 会把 `hit` 置 1，使 `if(!hit)` 防 panic 闸门失效）。
   替换前必须先补闸门 + 真机跑 `[check] READY` 与 leak-only。
3. ~~6.12 支出货是 ET_DYN（依赖 `/system/bin/linker64`），重编不能加 `-static`；6.6 支才是静态链。~~
   9.681 起族内字节全部下架，9.688 连通用字节一起删；随包只剩静态链的 ek53361 / ek99235 / ek99491tracefs / uar。只剩史料价值。

## 4. 已删除的资产

### 4.0 整条 98260 链与它的全部资源（2026-12-19，9.688）

用户 m11708：「98260 下架」。协议层没有变化，是产品决定：本机 6.6.118 上 98260 只在同 boot 第一次命中，之后 `park_forever` 僵尸 + `CHAIN_STOP:panic_on_warn_set`（9.688 前最后一次取证见 `extract-20261219-223408.log`，15/15 写原语 miss）。

| 资产 / 代码 | 体积 | 处置 |
|---|---|---|
| `assets/payload/ek98260`（通用载荷） | 496,336 | 删除；`Payloads.UID0`、`Payloads.FAM`、`uidChain`、`adaptive612` 同步移除 |
| `payload/src/ek-core-uid0.c` | — | 删除（含 `ksu_stage.h` 内嵌脚本与 `--target` 六开关） |
| `payload/src/ek98260-6.12/` | — | 删除（9.681 族内字节下架后已无调用方） |
| `docs/98260-flow.md` | — | 删除；`ChainKind.UID0`、`GlassSheets` 里的 98260 行、`KitTabs` 致谢链接、`ExtractEngine.deploy()` 一并移除 |
| `payload/fam/*`（44 份） | 707,088 | 已死于 9.681（见 4.1） |

`upstream/woshigenm-98260/` 保留：只作血统与历史对照，仓内没有对应链。

### 4.1 98260 族内字节（2026-12-19，9.681）

| 资产 | 体积 | 为什么删 |
|---|---|---|
| `payload/fam/ek98260-6.6` | 476,048 | 9.679 真机（6.6.89-android15）4/4 plant miss（`burst hit=0` / `stream miss`）；同机 9.29 的通用字节 3/3 命中。用户 m09180 决定全内核一套 payload |
| `payload/fam/ek98260-6.12` | 103,632 | 同上统一；其 3 条白名单 release 在 `ConfigGen.PROFILES` 里都有内置 cfg，删除不减少可跑内核 |
| `payload/fam/ek98260-6.12-adaptive` | 127,408 | 同上；候选本身「未真机验证」（verified=0） |

合计 707,088 B。`tools/check-artifacts.py` 的指纹表同步移除这三条；路由表（`Payloads.FAM` / `uidChain` / `adaptive612`）与 `Ek98260FamilyRouteTest` / `Ek98260AdaptiveRouteTest` 一并删除，新增 `SinglePayloadTest` 钉住「只有一份」。

### 4.2 两组不可达资产（2026-12-18）

| 组 | 体积 | 当时为什么不可达 | 现在 |
|---|---|---|---|
| `payload/ek98937/`（21 文件） | 12.55 MB | `Ek98937.run` 只在 `RunModel.kt` 调用，且**不传 `opsHex`** → `abiGate` 恒 `GATE_UNVERIFIED` 直接返回失败 | 整组删除；`ChainKind.EK98937`、`Ek98937*.kt`、9 个测试一并移除 |
| `payload/ek99491tracefsraw/`（16 文件） | 7.33 MB | `Ek99491TracefsRaw.ENTRIES = emptyList()`，UI 开关恒 false | 整组删除；`Ek99491TracefsRaw.kt` / `Ek99491Symbols.kt` / `TrawLifecycle.kt` 移除 |

两组共 19.9 MB（assets 的 ~58%）。`check-artifacts.py` 的指纹表本来就不含它们，删除未改任何在册字节。
若要回滚，只回源码不够：`Ek98937` 那条链缺 `opsHex` 生产者，UI 恢复了也跑不通。

## 5. 上游源码在哪里（读上游必经）

**仓库内就有**：`upstream/` 是五棵上游树的原样快照（2026-12-18 取用，169 个文件，约 2.5 MB），
由 `upstream/VENDOR.sha256` 逐文件钉住，校验命令 `python tools/gen-upstream-sums.py`。
索引、逐文件映射表与「哪些文件没有上游」的清单见 `upstream/README.md`；每棵树的来源、日期、许可、整树指纹见 `upstream/<tree>/VENDOR.md`。

| 链 | 仓内快照 | 上游 |
|---|---|---|
| 53361（harness 壳） | `upstream/aoki-53361/` | Aoki-Shinshi · CVE-2026-53361（GPL-2.0-only） |
| 53361（Rust 引擎） | `upstream/woshigenm-53361/` | woshigenm · CVE-2026-53361（MPL-2.0） |
| 99235 | `upstream/aoki-99235/` | Aoki-Shinshi · CVE-2026-99235（MPL-2.0） |
| 99491 | `upstream/fanxiaochao-99491/` | FANXIAOCHAO · CVE-2026-99491（GPL-2.0） |
| 98260（**已下架，仅血统**） | `upstream/woshigenm-98260/` | woshigenm · CVE-2026-98260（MIT，HEAD `8c0a63f`） |

**只在盘上、没有入仓的副本**（体积大或与随包二进制不同代，只作排查参考）：

| 目录 | 为什么不入仓 |
|---|---|
| `D:/deepseek work/CVE-2026-53361-g142-root-kit/`（及 `-ksu332` 变体） | 108 MB 级，含随包引擎副本与 `hb-manager.ko`；源码部分是 `upstream/woshigenm-53361` 的子集 |
| `D:/deepseek work/_dl53361/CVE-2026-53361-main/` | 与 `upstream/aoki-53361/` 同源的另一份克隆 |
| `D:/deepseek work/CVE-2026-99491-5.15.194-adapt/` | **另一代**（字面量重合仅 40%），不能当审计源码 |
| `D:/deepseek work/_dl99491/src/` | 片段副本，已被 `upstream/fanxiaochao-99491/` 覆盖 |

App 内的「参照源码」入口是 `KitTabs.kt` 的五个 `SourceLink`。
## 99491 引擎源码副本

- `payload/src/ek99491/`：取自 fanxiaochao/CVE-2026-99491（GPL-2.0）的 exp.c/ksu_boot.c/ko_patch.c 等，新增 `EK_FINALIZE_SH` 交接分支（只做 uid0 + permissive 后 exec 统一收尾脚本）；二进制 `assets/payload/ek99491tracefs/ek99491tracefs-6.6` 由该源编译。
- 98260 / 99490：仅完成 M6Forge 资产逆向解析与五链差异分析（见 `D:/deepseek work/analysis/m6forge-20261220/re/`），随包资产本轮未纳入。
