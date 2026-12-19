# PROVENANCE —— 每个出厂字节从哪来、能不能重建

这份清单回答一个问题：**随包的 .so / 可执行文件 / 脚本，哪一个能在本仓库从源码重建，哪一个不能。**
不能重建的要写清出处，并且由 `tools/check-artifacts.py` 盯住字节。

核对命令：

```
python tools/check-artifacts.py          # 6 个原生资产 vs 指纹基线，任何不符 exit 1
python tools/check-artifacts.py --write  # 改完资产后重写 size/sha256，随后必须跑 gen-sums.py --write
python tools/gen-sums.py                 # assets/ 全部 148 个文件的两份 SHA256SUMS
python tools/gen-upstream-sums.py        # upstream/ 169 个上游快照文件 vs upstream/VENDOR.sha256
```

## 1. 原生资产（payload/artifacts/fingerprint.json 是机器可读版）

| 资产 | size | sha256 | 出处 | 可重建 |
|---|---|---|---|---|
| `payload/ek53361/EK-53361` | 675,208 | 813c65c9df22… | LingRoot 2.4.0 / woshigenm `CVE-2026-53361` 分支，Rust 静态链，Windows 构建 | **否** |
| `payload/ek53361/EK-53361-SIG` | 621,832 | 8caa18ff3a65… | 同一分支的 exp53361，多 `sig_enforce` 目标与 `copy_file_range`，Termux 构建 | **否** |
| ~~`payload/ek53361/EK-53361-LLPATCH`~~ | 257,928 | 5cbe5da02d7b… | 同分支；与 `ek53361_post.sh` 内嵌 base64 逐字节相同 | **否**（但可从脚本还原）。2026-12-18：已移出 `assets/`（从不下发，258 KB 只是打包死重）→ `app/src/test/resources/EK-53361-LLPATCH`，只作 `Ek53361AdaptiveTest` 的比对基准 |
| `payload/ek98260` | 496,336 | 2e2f67efb508… | `payload/src/ek-core-uid0.c` 的 **9.211 代**字节 | 部分：能编、字节不等 |
| `payload/ek99235/ek99235` | 395,096 | 9e23e02842b9… | `_dl99235` 更晚修订（9.54x/9.64x 世代） | **否** |
| `payload/ek99491tracefs/ek99491tracefs-6.6` | 131,776 | 862425225847… | `_upstream-live` 99491 **revision C**（第三方 KSU 段无源码） | 部分 |
| `payload/ek143204/uar` | 356,504 | 34212ecab9e0… | AwesomeHyper `CVE-2026-143204`（GPL-2.0）+ 本仓库 `payload/src/ek143204/` 十处保护性补丁（9.683 早停与门禁取证、9.684 建连自检、9.685 自适应过滤器长度、9.686 按 `optmem_max` 选长、9.687 上限严格小于修正与成对挂载探测），clang 21.0.0（NDK r30）静态编 | **是**（逐字节复现，见 §1.1） |

### 为什么大部分「不可重建」

1. **上游源码不在盘上。** 53361 两个引擎都需 `bindko.rs` / `mgrreg.rs` / `extractko.rs`，三份本地快照全缺；
   99235 随包二进制来自一个比手上源码树更晚、未公开的修订（源码树编出来连 `cmd` 模式都不存在）。
2. **不同代。** `payload/src/ek-core-uid0.c` 是 9.213 代，随包 `ek98260` 是 9.211 代；`ek-calib.c` 与（9.670 起已随标定链一起删掉的）`ek-calib`
   的日志前缀都不一样。重编得到的是**另一代行为**，不能直接替换。
3. **工具链不同。** 98260 6.12 是 clang 21.0.0（r563880c）编的 ET_DYN；本机 NDK r30 是 r574158c。
   本机无 rustc（`stable-x86_64-pc-windows-msvc` 缺 `rustc.exe`），53361/99235 的 Rust 引擎无法重编
   （98937 整组已于 2026-12-18 删除，见 §4）。

### 1.1 ek143204 uar 的重建（逐字节）

```
cd payload/src/ek143204
D:/dsh tool/android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe \
  --target=aarch64-linux-android33 -O2 -s -static -Wall -Wextra -Wno-unused-parameter \
  -pthread -ffunction-sections -fdata-sections -Wl,--gc-sections -o uar uar.c profile.c
```

产物 350,168 B，sha256 `5f7956a13f9b85b8…` 与随包字节相同（2026-12-19 实测，同机同 NDK 下可复现；换 clang 版本会改哈希）。
本地改动共四处（vivo `phle_kobj_delta` 门、sys_exit 探针守卫、门禁取证、横扫钳制与摘要），逐条写在 `payload/src/ek143204/NOTES.md`。

### 可重建的那部分怎么建

```
# payload/src 全树的语法检查（不需要真链接）
NDK="D:/dsh tool/android-ndk-r30" ; "$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe" \
  --target=aarch64-linux-android34 --sysroot="$NDK/toolchains/llvm/prebuilt/windows-x86_64/sysroot" \
  -fsyntax-only -I payload/src payload/src/ek-core-uid0.c

# 真编（产物默认落到 app/src/main/assets/payload/ek98260，会改身份 → 先看第 3 节）
NDK="D:/dsh tool/android-ndk-r30" bash tools/build-payload.sh
```

两个脚本都先跑 `tools/gen-ksu-stage.py --check`：`payload/src/ksu_stage.h` 是 `assets/stage/ksu_stage.sh` 的
生成物（唯一源），漂移就拒绝编译。

## 2. 脚本类资产：都有源，且在同一棵树里

| 脚本 | 位置 | 上游对照 | 关系 |
|---|---|---|---|
| `ek53361_chain.sh` / `ek53361_post.sh` | `assets/payload/ek53361/` | `upstream/aoki-53361/harness/`（同名文件） | 同代：**改动前** sha256 前 16 位与上游相同（`aaecdeaab74119ce` / `dc8704c675e9abb7`）；现在 Kit 版已加 KON 白名单、字节钉与 `trap` 回滚（前 16 位 `56c7d333…` / `01fcfee6…`，506 / 5,626 行 vs 上游 171 / 493 行） |
| `ksu_stage.sh` | `assets/stage/` | 自研 | 唯一源；`payload/src/ksu_stage.h` 由它生成 |
| `ek99235_chain.sh` | `assets/payload/ek99235/` | `upstream/aoki-99235/`（**只有 Rust 源，没有 harness**） | 自研壳；变量名口径与 App 不一致（App 导 `EK99235_RELEASE`，脚本读 `CVE99235_RELEASE`——**现存缺陷**） |
| `symlib/kallsyms/*.ksg` | `assets/symlib/` | boot 镜像 kallsyms（`tools/find-kallsyms.py` 可重建） | 各链共用的全符号表；`linux_kernel_index.tsv` 同目录 |
| `ek143204_run.sh` / `ek143204_post.sh` | `assets/payload/ek143204/` | 自研（无上游对应物；上游只有 C 里的一体化链路） | 驱动壳 + uid0 侧钩子：uar 起链、四道 sha 钉、尾部转日志、`kill -9` 收掉永挂的 uar；post.sh 只做「开 enforce → 调 ksu_stage.sh → 判活 → 收尾」 |
| `profiles/ek143204-*.json`（28 份） | `assets/payload/ek143204/profiles/` | `D:/boot` 36 份镜像离线生成：解包 + BTF + `tools/find-kallsyms.py` | 自研生成器产出，全部 `verified=0`（未经真机）；上游 profile 契约见其 `src/profile.h`，一个键都不能少 |

## 3. 改资产之前必须知道的三件事

1. **sha256 有消费者。** `PayloadCatalog.kt` 的常量 + 两份 `assets/SHA256SUMS.txt`（各 117 行）三处必须同步，
   否则症状是「payload 推不上去」（deploy 阶段 sha 校验失败），不是「提权失败」。改完按这个顺序跑：
   `check-artifacts.py --write` → `gen-sums.py --write` → `:app:testDebugUnitTest`。
2. **`ek98260` 不要用当前源码重编直接替换。** 当前源是 9.213 代，出厂字节是 9.211 代；9.213 的 `pipe_plant`
   成功会把 `hit` 置 1，使 `if(!hit)` 那道防 panic 闸门对 `MODE_FAKE` 形同虚设（9.218 修的就是这个）。
   替换前必须先补闸门 + 真机跑 `[check] READY` 与 leak-only。
3. ~~6.12 支出货是 ET_DYN（依赖 `/system/bin/linker64`），重编不能加 `-static`；6.6 支才是静态链。~~
   9.681 起 6.12 / 6.6 族字节都已下架，随包只剩静态链的 `payload/ek98260`；这条只剩史料价值。

## 4. 已删除的资产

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
| 98260 | `upstream/woshigenm-98260/` | woshigenm · CVE-2026-98260（MIT，HEAD `8c0a63f`） |

**只在盘上、没有入仓的副本**（体积大或与随包二进制不同代，只作排查参考）：

| 目录 | 为什么不入仓 |
|---|---|
| `D:/deepseek work/CVE-2026-53361-g142-root-kit/`（及 `-ksu332` 变体） | 108 MB 级，含随包引擎副本与 `hb-manager.ko`；源码部分是 `upstream/woshigenm-53361` 的子集 |
| `D:/deepseek work/_dl53361/CVE-2026-53361-main/` | 与 `upstream/aoki-53361/` 同源的另一份克隆 |
| `D:/deepseek work/CVE-2026-99491-5.15.194-adapt/` | **另一代**（字面量重合仅 40%），不能当审计源码 |
| `D:/deepseek work/_dl99491/src/` | 片段副本，已被 `upstream/fanxiaochao-99491/` 覆盖 |

App 内的「参照源码」入口是 `KitTabs.kt` 的五个 `SourceLink`。