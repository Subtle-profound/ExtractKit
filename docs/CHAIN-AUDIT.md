# 链路源码与交付审计（9.741 / versionCode 930）

适用包 `com.extractkit.app`。本版目标是：五条启用链各自在 `uid=0` 且 SELinux Permissive 的窗口内清零 `sig_enforce`，之后才交唯一 `ek_finalize.sh` 装载/注册并恢复 enforcing；非 53361 链不下发、不调用 `EK-53361`。真机未连接，本轮结论只含源码、离线重复构建和单测，真机命中率未验。

## 1. 边界与源码归属

| 链 | 提权源码（仓内可改） | 本链自身清 `sig_enforce` | 非 53361 链是否带 53361 |
|---|---|---|---|
| 53361 | `payload/src/ek53361` 完整 Rust crate（自写 UHID OOB、evdev/uhid、目标写） | 薄 `ek53361_post.sh` 在窗口内调用本链 `EK-53361 sigclear --syms`，chain2 以 skb dataref 32 位减一清 bool 并回读 | 自身 |
| 99235 | `payload/src/ek99235` 完整 Rust 源；自有 `kaslr_leak.rs`/evdev/uhid 读取 KASLR | `main.rs self_clear_sig_enforce`：仅从全表或 `/proc` 得址，先 sysfs，失败时 `kr64` 读原 8 字节保留高 7 字节，经 H2 一次性写清低字节并回读 | 否 |
| 99491 | `payload/src/ek99491/exp.c` C | `run_tracefs` ksu 分支在 Permissive 实测后、`oracle_shutdown` 前调用 `self_clear_sig_enforce`：全表/proc 得址，`read_static` 取 32 位原值，`uchain_re EV_ABS` 写回高 3 字节并清低字节，回读 | 否 |
| 143204 | `payload/src/ek143204/uar.c` C（GPL 上游+补丁） | 窗口验证日志后、fork finalizer 前 `self_clear_sig_enforce`：全表/proc 得址，`do_stage_b_write` 对 32 位 bool 减一，不清高位；回读 | 否 |
| 98260 | 官方 MIT timer `payload/src/ek98260/timer.c` + `profile.h` | fake child 被唤醒前 `stage_write(A-7, mode 0)`：rb_erase 一次八字节零写清 A 低字节，保留 A+1；回读 | 否（自有 KASLR/profile） |

## 2. 地址与写入边界

- `payload/src/common/ksyms_lookup.h`：`ek_runtime_target` 依次读 `EXTRACTKIT_SYMS`、`CVE99491_SYMS`、`/proc/kallsyms`。表命中是链接地址，仅加一次 slide；`/proc` 已是运行地址，直接使用，绝不再加 slide。只匹配精确 `sig_enforce`，不把 `__param_sig_enforce` 等别名当作目标。
- 无符号 → `skipped_no_symbol`；参数文件不存在 → `skipped_absent`；参数值 0 → `already_zero`。有符号且非零时可先写 `/sys/module/module/parameters/sig_enforce` 并回读；模块签名强制内核通常只读，失败才调用本链写原语。未读回参数为 0 不得继续 finalizer。
- `ek-loader sigclear --syms` 只查全表/ proc 确认符号、检查参数并尝试 sysfs 回读，不 fork、不 exec 任何引擎。失败回 `SIGCLEAR=failed_not_cleared`，finalizer 拒绝继续。`patch/load` 仍是最终阶段唯一装载处。
- 幂等减一依赖 `sig_enforce` 为 bool 值 1：32 位减一不借位，保留相邻字节。99491 改低字节并保留原高 3 字节；99235 改低字节并保留其高 7 字节。地址来源只符号表或 `/proc/kallsyms`，不读取任何链路 profile。
- 99235 的 KASLR：`main.rs kaslrleak` 用自有 UHID 泄漏，按 release 选 `wq/base/worker` 结构偏移，不加载 53361 或 kaslr profile；脚本只调本链引擎。`/proc/kallsyms` 在权限允许时仍可优先直接求差值。
- kopatch 的管理器 KO 提取来自独立 `ek-extractko`（`payload/src/extractko`，与 53361 仅在编译期共享纯提取函数源），无提权、装载、注册或设备写。非 53361 链的 Kotlin/脚本/fingerprint 不再请求或检查 `EK-53361`。

## 3. 逐引擎关键交接点（9.740）

| 链 | 交接顺序与失败行为 |
|---|---|
| 53361 | 提权到 uid0+enforce0 → `ek53361_post.sh` 读参数、非零则 `$D/EK-53361 sigclear --syms`，参数仍非零输出 `EK53361_HANDOFF=FAIL why=sigclear_failed` 退出 11 → 才启动 finalizer。`sigclear.rs` 只接受完整表（`--syms`，可 `--target` 链接地址），链接地址由 `chain2` 仅加一次泄漏 slide；dataref 写保留邻字节。 |
| 99235 | `ek99235_chain.sh` 无手动 slide 时最多三次 `"$H" kaslrleak`，从自身 stdout 取 slide → `harness <slide>` 临时改 cred 使 uid0、enforce0 → `self_clear_sig_enforce`；任一写入/回读失败 `SIGCLEAR=failed` 退出，不执行命令 → 成功后以 `/system/bin/sh -c CVE99235_CMD` 交 finalizer，返回后撤旧凭据。 |
| 99491 | `ExtractEngine` 推本链载荷、Wacom profile/表、loader、独立 extractor 与完整 syms，不再推 53361。`exp.c` 在 ksu 分支实测 uid0/caps/shell domain 后清 SELinux，回读 enforce0 → 自有 sigclear（不成功直接 `oracle_shutdown` 返回 1，不交 finalizer）→ `oracle_shutdown` → fork `/system/bin/sh <EK_FINALIZE_SH>`。命令保留 `pipefail`，成功仍只认精确 finalizer OK。 |
| 143204 | `Ek143204.kt` 与 `ek143204_run.sh` 去除 53361 依赖，推自身 UAR/profile/run/stage/finalize/loader/extractor/syms。`uar.c` 到 uid0+enforce0 后 `window verified`，随后自有 sigclear；失败 `CHAIN_FAIL sigclear_failed` 并停驻 → 成功 fork finalizer。脚本要求精确 finalizer OK 与 handoff 四行证据。 |
| 98260 | `Ek98260Runner` 不再推 53361，改推独立 extractor；自 load 18 键 profile，链脚本导出完整 syms。timer fake 路径完成 fake cred、SELinux 写入后、唤醒 child 前自行清 sig_enforce 并回读；失败 `park_forever`，不开 finalizer。child 写 enforce0 并输出窗口行后 exec finalizer；脚本只认精确 OK。 |

## 4. 统一收尾与注册

`app/src/main/assets/stage/ek_finalize.sh` 先要求 `id -u = 0` 且 enforce=0，记录恢复义务；用 `ek-loader sigclear --syms` 验收（不通过 fail 11）。kopatch 调 `$D/ek-extractko` 抽 `mgr.ko`，取本次 slide，由 loader 打补丁/重定位后 `finit_module`；lateload 不装载 KO。两条路径都只在 `ksu_stage.sh` 的 `EXTRACTKIT_RESOLVE_ONLY` 解析所选管理器私有目录的 `ksud`，注册仅 `REGISTER_ONLY=1`，必须得到唯一 `EK_STAGE_REGISTERED` 且 appid 与所选管理器/MUID 一致，否则失败。成功只在最后写回 `/sys/fs/selinux/enforce` 并回读 1，打印唯一 `EK_FINALIZE=OK mode=... mgr=... enforce=1 registered=verified`。`ksu_stage.sh` 不装载、不清 enforce、不写系统 sysctl。

## 5. 原生资产（双次离线构建逐字节一致）

| 资产（`app/src/main/assets/`） | 大小 B | SHA-256 | 源与限制 |
|---|---:|---|---|
| `payload/ek-loader/ek-loader` | 291,472 | `c2766b058342b53e419fcf8f952993c16ad0683a62e66d89432c34aa466c5938` | `payload/src/ek-loader/ek-loader.c` + common；只 patch/load/sigclear |
| `payload/ek53361/EK-53361` | 611,120 | `8b2cd065ebfe1eaabdf57e2b234636022422e73dc0b826618b8f8fc55f52fafd` | `payload/src/ek53361`；20 模块完整可改源 |
| `payload/ek99235/ek99235` | 389,136 | `5c7f9cb540f7804e8e5d51b94fbcdfc5a6c6e2b2e3db6fb3cf942f704c98c2b0` | `payload/src/ek99235`（main + profile + 自有泄漏模块） |
| `payload/ek99491tracefs/ek99491tracefs-6.6` | 377,200 | `10c862691c6bbae8a045480aa90a4f261175436ca00ee665bbd20b9fb0d32178` | `payload/src/ek99491` exp.c + handoff.c；NDK r27b 静态 strip |
| `payload/ek143204/uar` | 337,488 | `27366ce44719e010ff9350fee3a2423a4af4d6dae1d3e502f12107522c43b17c` | `payload/src/ek143204` uar.c + profile.c；NDK r27b 静态 strip |
| `payload/ek98260/bin/ek98260` | 312,320 | `4d07f7ea6c430d0a24d57f45336d7eb6b7d0c0deac9b23315ef2ac6d5c1e230c` | `tools/rebuild-98260.sh`，`timer.c` 运行时 profile，不内置编译期地址表 |
| `payload/ek-extractko/ek-extractko` | 312,568 | `d09b135a18694b33d723878800fd0b3ad5bd11a0ac8a8c12d875ce668d13a75a` | 独立 Rust crate `payload/src/extractko`，release/LTO strip |
| `payload/ek98260/bin/ek98260prep` | 605,512 | `85a487e4f0fad91dbcc8654e2f9602463fc9fa1061490bc3d61e22b9f92a3128` | M6+Forge 1.2.19 随包研究二进制；仅从已安装管理器 APK 抽 mgr.ko/ksud/meta，不参与提权/装载 |

Rust 构建：NDK r27b `aarch64-linux-android35-clang.cmd`，`cargo build --release --target aarch64-linux-android --offline`。C 构建用 NDK r27b clang 静态 `-O2 -s -Wall -Wextra -Wno-unused-parameter -ffunction-sections -fdata-sections -Wl,--gc-sections`；99491 target 35，143204 target 33。指纹 `payload/artifacts/fingerprint.json` 现为 6 条（含 loader 与 extractor），required/forbidden 是人工核对的实际字节不变量。

## 6. 审查遗留风险与未验项

- **真机未验**：没有连接设备；以上为静态审计、重复编译一致和离线单测，不声称任何一颗设备已经命中窗口或注册成功。53361 的 `sigclear` 走 chain2 新一次 UHID 泄漏，在已得 uid0 窗口内能否再次稳定命中仍需真机日志。
- **98260 前邻字节**：一次性 rb_erase 原语只能写 8 个零。为同时避免覆盖 A+1 的 6.12 `init_param_lock.__key`（以及 A+8 后的对象），窗口选 `[A-7, A]`。该范围在符号布局上位于前一符号尾部 padding，或 A-8 空闲 `idem_lock` 的高 7 字节；若前邻锁正被争用，此窗口可能破坏它。当前只用 sysfs 优先、只读且须回读；这是剩余风险，应优先真机核验并观察 lockdep。
- **无符号或参数缺失**：11 个全表不含精确 `sig_enforce`，按跳过处理；若参数无效/回读仍非零，清 sig 失败是硬失败，不进入装载。

## 7. 交付记录

- 离线全量 Gradle：`testDebugUnitTest assembleRelease` 成功（1m 31s）。测试统计 102 套 / 452 tests / 0 failures / 0 errors / 15 skipped；五闸门通过（194 行资产两份一致、六指纹一致、stage 生成一致、注释与 Kotlin 平衡）。
- 交付 `D:/deepseek work/extract-kit/ExtractKit-9.740.apk`：40,500,667 B；SHA-256 `d92be47ca3eb4f3e260e5b88fc21e8225806356c8dbabba4593b0852e5f99a80`；`com.extractkit.app` versionCode 929 / versionName 9.740 targetSdk 35。`apksigner` 确认 v2 签名（Debug 证书 SHA-256 `aeb5e7cff1c8e2bc6812b2324ab13ff87379222a9b00c96c3022789ccde55c92`），`aapt2` 核对版本。
- APK 802 条目；源 `app/src/main/assets` 196 个文件全部与包内逐字节一致，另外只有构建期生成的 dexopt baseline 条目。六项原生资产指纹与随包相符；31 份完整 `.ksyms`（原始 158,842,591 B，ZIP 压缩 33,335,082 B），无 `.ksg`。
- 历史真机线索：9.732 曾依据用户日志定位并修复 99491 的 `--ksu` 预检退出；9.736 之后新增的 UHID 自清、6.18 分支及本轮全部大改没有真机验证记录，需连接设备后再按各链日志判据核对。

## 8. 9.741 标定页展示修订

- 仅改标定页展示与判定：导入 boot 后五条链统一为 `√该链路可跑` / `×该链路不可跑`，移除旧的“可提权 / 可以直接跑”总结；从本次导入 boot 解析出的完整 kallsyms 是否含精确符号 `sig_enforce` 显示 `是` / `否`，未解析为 `未标定`，不加 √ / ×。提权、sigclear、finalizer、装载器和随包资产未改。
- 离线全量 `testDebugUnitTest assembleRelease` 成功（1m 33s）：102 套 / 454 tests / 0 failures / 0 errors / 15 skipped；五道静态闸门通过（194 行资产、stage 检查、注释、Kotlin 平衡、六项指纹）。交付 `ExtractKit-9.741.apk`：40,484,239 B，SHA-256 `4b7142ca4d3ff4a4fe911c651bdeb71efa0801ee5e3775a955c847650bff903d`，versionCode 930 / versionName 9.741，v2 签名验证通过。APK 802 条目，含 31 份 `.ksyms`、0 份 `.ksg`；编译后的 dex 含新的五链统一文案、签名状态文案及 `是否内核强制签名`，不含旧 `可提权` / `可以直接跑` / `c_verdict`。无设备，未做真机界面截图或运行验证。
