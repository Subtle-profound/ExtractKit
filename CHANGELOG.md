# 更新记录

## 9.770

- **修复 143204 标定提示 `profile built but could not be saved`**：`EkProfileForge.forge143204` 对负 64 位字段（真实 arm64 高半区内核符号地址）输出带引号十六进制，不再写负十进制；`Ek143204Store.usableProfile` 允许 `sym_*` / `heap_va_min` / `heap_va_max` 的带引号高地址，仍拒绝负值、非法长度与非允许键。新增真实五个高地址符号的生成与可保存性测试。
- **修复 97935 标定“推导完成但档案未通过校验或无法写入”**：`Ek97935Profiles.parse/validText` 改为校验真实存在的 `profile.kernel_release`，显式区分 27 个文本键与数值键，不再要求不存在的 `release`；全 30 份随包档案通过回读/加载，真实镜像派生结果能保存。`maybe-dirty` 无 `-g` 的 token 由统一函数生成。
- **修复首页/预检误报「无内核匹配」**：`RunModel.preflight` 只在 `Shell.exec("uname -r")` 返回 `rc==0` 时采用输出（trim），失败回退本机 `Os.uname()`；新增 `KernelRelease.current()` 供首页、预检回退、标定与诊断共用。六链内置档案仍优先直接放行；未适配的门禁标题改为「未适配·去标定」，提示导入镜像标定。
- **验收与发布**：离线 `./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL；109 套 / 490 tests / 0 failures / 0 errors / 15 skipped。五闸门通过：`gen-sums` 254 行双份一致、`gen-ksu-stage --check` matches、comment-nesting OK、Kotlin BALANCE OK、artifacts 8/8。`ExtractKit-9.770.apk` 41,648,654 B / SHA-256 `7eef18c5c8b50b6343b64a61dd15ae47ccfd50085a0a7f21511fe90031639434`，versionCode 959 / versionName 9.770 / targetSdk35；apksigner v2 Verifies（Android Debug 证书 `aeb5e7cf…5c92`）；zipalign `-P 4 4` 通过；ZIP 862 条 CRC 全好，256 个源 assets 与包内逐字节一致（另 2 个 dexopt baseline）。**仅离线/静态验证，未真机复测；99490 仍停用。**

## 9.769

- **清场后不再自动重建工作目录**：`ExtractUserService.startOnce()` 删除自动 `mkdirs()`，改用 `resolveCwd()` 优先已存在的可读目录，`/data/local/tmp/extract-kit` 被清掉后回退 `/data/local/tmp`；`StreamLifecycle` 的 tracked/terminate 包装在删掉自己的 pid/tmp 文件后 `rmdir` 空的工作目录，不碰他人文件或并发流。
- **模块签名开关可选清零（六链）**：`sig_enforce` 参数不存在/不可读或已为 0（含 `N`/`n`）跳过；优先正常 sysfs 写 0 并回读，不可用才走本链自己的写原语；目标地址只从全符号表/`/proc/kallsyms` 解析，不硬编码、不写进漏洞 profile。
- **Honor 143204 g160**：`payload/src/ek143204-honor/hybrid_143466.c` 新增 `h_self_clear_sig_enforce()`，在 seccomp 清理后、`h_report_root_window()`/`h_launch_finalizer()` 前运行；必要时用自身已验证的 `h_write32_verified()` 清零，回读内核低 32 位和 sysfs，失败 `h_park("sigclear_readback_fail")` 等，不交 finalizer。**97935**：`payload/src/ek97935/cve97935.c` 新增 `self_clear_sig_enforce(H)`，在 `EK97935_ROOT_WINDOW` 验证后、`run_extractkit_finalizer()` 前运行；UHID 64 位加原语按当前字只清低 32 位并保留高 32 位，核读+sysfs 双回读，失败 `hold_after_uaf` 驻留。
- **其余四链**：98260、99491、143204 legacy、99235 已有动态查符号+参数缺失/零值跳过+sysfs 优先+自身原语回读；53361 `ek53361_post.sh` 补认 `N`/`n` 为已零，避免误报。未改这些链原语，未改最终器/装载器/管理器边界。
- **重建**：97935 2,086,984 B SHA-256 `642d184d5b37a03a4accd87edfb492d70483d7a6d158a89b2a4d7be3506e73da`；`uar-honor` 429,552 B SHA-256 `96c5b28a3e31a520d12ffdadeea4e49241f8dd583b4380a432603849822519a5`；NDK r27b android35 静态 aarch64 两遍逐字节一致。其余原生字节未变。
- **离线验收与发布**：全量离线 `./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL；108 套 / 486 tests / 0 failures / 0 errors / 15 skipped。五闸门通过：`gen-sums` 254 行双份一致、`gen-ksu-stage --check` matches、comment-nesting OK、Kotlin BALANCE OK、artifacts 8/8。`ExtractKit-9.769.apk` 41,648,654 B / SHA-256 `0a46813387955afc72ac17717a9c97c4fc42e5399996466d4e9591dac2a5905e`，versionCode 958 / versionName 9.769 / minSdk31 / targetSdk35；apksigner v2 Verifies（Android Debug 证书 `aeb5e7cf…5c92`）；zipalign `-P 4 4` 通过；ZIP 862 条 CRC 全好，256 个源 assets 逐字节一致（另 2 个 dexopt baseline）。**仅离线/静态验证，未真机复测；99490 仍停用。**

## 9.768

- **引擎参数去硬编码完整交付**：Honor 143204 引擎的符号地址与内核结构偏移从二进制宏改为 `honor_profile_runtime()` 读取 profile 字段；`hybrid_143466.c`、`uar_61821.c` 的 `H_SYM_*`、`H_*_OFF`、`FAKE_*` 不再写死 g160 常数。仅保留算法/调度参数（等待位、线程数、喷洒规模等），它们不是内核布局。官方 g160 profile 由 75 键扩到 111 键（新增 36 个运行键），`profile.c` 对 `umh-61821` 要求齐全并校验范围，`EkHonorProfile.kt` 同步 111 键解析与几何门。
- **97935 本机标定**：新增 `Ek97935Calibrator` 与 `Ek97935Profiles`，标定页从导入的内核镜像、BTF、kallsyms 现场生成本链 profile 并保存；Runner 与 `ChainGate` 优先读本机档案，未命中才查随包 30 档。支持 5.15 numeric 与 6.1+ pointer 两套 `hist_field` 模板，校验必要符号、分配器首 BL 返回地址、cred/uhid/hid/hist 结构布局与请求大小。修复截尾 BTF 调试字符串的零填充读取。真实 raw2 的 6.12 gdf8 与 5.15 g6cd 重放，派生键值与随包档案完全一致。98260 Runner 也优先用本机全符号表。
- **53361 析构符号**：`do_ni_syscall_link` 成为必填 profile 键，`chain.rs` 用 `profile + slide` 构造 fake inotify destructor，删除 `LINKED_DO_NI_SYSCALL` 常量；生成器从 `__arm64_sys_ni_syscall` 回填 29 份档案。
- **99235 与 143204 别名**：`ek99235` 严格加载 profile，不再内建 g142 默认参数；143204 标定把 `tracepoint_sys_exit` 正确解析为 `__tracepoint_sys_exit`，且该别名回退不再顶替其他缺符号。
- **新资产与可复现性**：`ek99235` 386,640 B SHA-256 `afd57ec9d587ffa7eab70a0e62eb491ab983c2909ac1c3b2d5240cd58227f064`；`EK-53361` 615,208 B SHA-256 `579691f956aa77847ce0fb58be4c1c19c6f2ac3acc88225470860e7464042334`；`uar-honor` 427,952 B SHA-256 `4f701494007fb62d8944fcca998001f0d1ee74875a5e272cb90d3dabda39b46f`。三者离线重建双遍逐字节一致。
- **离线验收与发布**：`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL；107 套 / 481 tests / 0 failures / 0 errors / 15 skipped。五闸门通过：`gen-sums` 254 行双份一致、`gen-ksu-stage --check` matches、comment-nesting OK、Kotlin BALANCE OK、artifacts 8/8。`ExtractKit-9.768.apk` 41,646,678 B / `a19205ddc40edba5d5ef11126867f834fc7871579d60075dc5d9d69e3fe4cd27`，versionCode 957 / versionName 9.768 / minSdk31 / targetSdk35；apksigner v2 Verifies（Android Debug 证书）；zipalign `-P 4 4` 通过；ZIP 862 条 CRC 全好，256 个源 assets 逐字节一致（另 2 个 dexopt baseline），53361 profiles 29 份。**仅离线/静态验证，未真机复测；99490 仍停用。**

## 9.767

- **其他链路标定参数排查**：逐链核对 53361/99235/143204/98260/97935/99491 的标定器、随包档案与消费字段；在 53361 发现两份真实锚点错误并修正：`g893e848657cc` 的 cred 站点应是 BL 返址 `0xffffffc0800e565c`（旧值指向 BL 指令本身）、skb 站点 `0xffffffc080e09c44`（旧值套固定 +0x78，实际落在无关 finish_wait 调用）；`ga812a1946391` 旧档案两站点为 0 wildcard，修正为 `0xffffffc08023870c` / `0xffffffc080139128`。与真实 raw2 镜像反汇编、运行时 `Ek53361Gen.dynAnchors` 结果一致。53361 的 fsuid/caps 配对偏移（6.1 `0x2c/0x3c`、6.6 `0x34/0x44`）未改；其余档案无需改。98260/97935 全档标定重放与 99235/143204 档案核对未发现同类漏配或零占位。
- 新增 `Ek53361FallbackTest` 动态锚点扫描与资产回归；仅档案/测试/文档变更，未改引擎二进制，未真机复测。`ek53361_chain.sh` 原有 enforcing 强流程未放宽。
- 说明：9.766 的 99491 `cred_site_low21` 修复（23 档旧代际回填、5 档现代保留、解析器识别四个分配器）仍包含在本版及本版 APK 中。
- **离线验收与发布**：`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL；106 套 / 479 tests / 0 failures / 0 errors / 15 skipped。五闸门通过：`gen-sums` 254 行双份一致、`gen-ksu-stage --check` matches、comment-nesting OK、Kotlin BALANCE OK、artifacts 8/8。`ExtractKit-9.767.apk` 41,627,870 B / `a860b27242052f9d0eddeb58cb2470c8a6e56ad36e2392901d9fad36fdcd993c`，versionCode 956 / versionName 9.767 / targetSdk35；apksigner v2 Verifies（Android Debug 证书 `aeb5e7cf…5c92`）；zipalign `-P 4 4` 通过；ZIP 862 条 CRC 全好、256 个源 assets 逐字节一致（另 2 个 dexopt baseline），53361 profiles 29 份。仅离线/静态验证，未真机复测。

## 9.766

- **99491 旧代际 cred 分配站点修复**：`TracefsProfile.credSite` 除 `kmem_cache_alloc_noprof` 外识别 `kmem_cache_alloc`/`kmem_cache_zalloc`/`__kmem_cache_alloc_node`；23 份旧代际档案 `cred_site_low21` 由 0 回填为真实 BL 返址低 21 位，5 份 6.12 保持原值；`WacomBuiltin.kt` 同步新尺寸/摘要；新增 `WacomCredSiteTest` 并在 `WacomBuiltinTest`/`WacomCalibTest` 固化 28 档真实值。未改原生引擎，未真机复测。

## 9.765

- **执行链路只显示纯 CVE 编号**：生产 Compose `GlassSheets.BackendSheet` 六项标题、`RunModel.backendOf` 与 `GlassSheets.chainDisplayName` 改为只显示 `CVE-2026-xxxx`（53361/99491/99235/143204/98260/97935），机制说明只保留为副标题；顺带修正 `chainDisplayName` 的六链索引顺序。实验用 `ui-rust/src/scene.rs` 同步纯编号标题与 “uid=0 后停手、Permissive 由链决定/非必需”提示，并离线重建 `libextractkit_ui.so`（SHA-256 `10c30df94c5077719ed461ed003b055ea56bf8b0e6f68aafc20665ccc5ece67a`）；生产路径仍是 Kotlin Compose。
- **标定解析器更新为六链**：`CalibrationModel.CHAIN_NAMES` 改为六条纯 CVE 名称，新增 97935 逐条结果（只认随包 30 档精确档案，不在表即不可跑），`chainRows`/`chainOk`/`c97935` 与空态全部覆盖六条。143204 g160 在标定页只校验随包 Honor 官方档案：`EkHonorProfile.parse` 严格解析 75 键（5 文本/19 hex/51 整数，身份 + 几何门与 C 侧 `profile.c` 对齐），通过才标可跑且不生成/保存任何 legacy 档案；缺失或损坏直接判不可跑。`EkProfileForge.supports143204` 与 `Ek143204Store` 对 g160 拒绝当旧 legacy 档 forge/保存。
- **链路可用性不再恒为已适配**：`GlassMainActivity.adaptLabel` 改用所选链的真实 `ChainGate.block` 结果，不可跑时显示具体阻塞标题。`ChainGate` 对 g160 改验 `Ek143204.honorProfile`（官方资产存在、schema/identity/布局合法），Runner 仍强制官方档并复查；其余链门禁保持。新增 `EkHonorProfileTest` 与适配/可用性静态测试。
- **离线验收与发布**：`gen-sums` 254 行双份一致、`gen-ksu-stage --check` matches、`check-comments` OK、`check-kotlin` BALANCE OK、`check-artifacts` 8/8；`./gradlew --offline testDebugUnitTest assembleRelease` BUILD SUCCESSFUL，105 套 / 474 tests / 0 failures / 0 errors / 15 skipped；Rust UI 离线重建 rc=0。`ExtractKit-9.765.apk` 41,627,538 B / `6c05775484cbead434d5ce801367dd439cb940a767d7e2c19d27b08deeadce52`，versionCode 954 / versionName 9.765 / targetSdk35，apksigner v2 Verifies（Android Debug 证书），zipalign `-P 4 4` 通过，ZIP 862 条 CRC 全好、258 条 assets 条目。原生漏洞引擎与档案字节未变；**仅离线与静态验证，未真机复测**；99490 仍停用。

## 9.764

- **143204 接入 Honor 完整源码 hybrid 引擎（仅 g160）**：`payload/src/ek143204-honor/` 收齐并保留可改 C 源 `uar_61821.c`、`race_61821.inc`、`hybrid_143466.c/.h`、`profile.c/.h`（上游 `zxcvbnm23333/CVE-2026-143204-honor-6.6.139-unprivileged`，GPL-2.0-only）。`Ek143204.kt` 只对精确 `6.6.139-android15-8-g160d27909d27-abogki586174352-4k` 选 `uar-honor` 与 `--profile --hybrid`，其余 27 档继续旧 `uar`，不将单档硬编码源码冒充全 6.6 通用。
- **拆掉链内 helper 装载**：删除上游 `h_launch_helper` 及私有 helper/日志路径，不随包 `umh_ksu_helper.c`；保留独立 keepers 防内核对象回收。窗口回执要求实测 uid/euid=0、enforce 可读为 0 或 1，随后仅 fork/exec `/system/bin/sh` 并传 `EXTRACTKIT_FINALIZE_SH`、`EXTRACTKIT_SLIDE`，由统一 finalizer 完成装载/注册/恢复；父引擎驻留保活，脚本和 Runner 收到终结行不杀驻留进程。成功只认统一 finalizer 实测收据，模块存活另由 Runner 落定。
- **二进制与验证**：`tools/rebuild-143204-honor.sh` 以 NDK r27b 静态 strip 重建，双遍一致；`uar-honor` 425,360 B / `ff498406f5ae6169eba6d9ed82f13a7d08f9196a83806f93d80b0c3609027c68`（ET_EXEC/AArch64，无动态链接器）。早先 152,768 B 草稿因漏 `-static` 为动态 ELF，已作废替换。官方 g160 profile 覆盖为完整 77 行版；更新指纹、哈希清单、`Ek143204Test` 与文档。
- **C 化口径**：98260/143204/97935/99491 为 C 引擎；53361/99235 保留可改可重建 Rust；编排为 shell、收尾为共享 finalizer，9.763 减文件只有 98260 合并公共脚本。本轮核对范围，不宣称全仓 C 化。仅离线/静态验证，新 Honor 引擎未真机验证；99490 仍停用。

## 9.763

- **98260 脚本合并减文件**：把只负责日志/步骤/失败出口的 `ek98260_common.sh` 直接内嵌进 `ek98260_chain.sh`，删除公共脚本资产；Runner 改为单脚本下发，不再导出 `COMMON_SH`。98260 每次固定推送因此减少 1 个设备侧 shell 文件，且不改变引擎、profile、装载器、finalizer 或成功判定。
- 同步 `Ek98260Runner`、`DynAdaptTest`、`Ek98260RunnerTest` 与架构文档；两处等价逻辑替换为一条防回归断言（设备侧不得再出现公共脚本）。仅静态/离线验证，未真机复测。
- 离线验收与发布：`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL；104 套 / 470 tests / 0 failures / 0 errors / 15 skipped。五闸门通过：SHA256SUMS 253 行双份一致、ksu_stage.h matches、comment-nesting OK、Kotlin BALANCE OK、artifacts 7/7 一致；`sh -n` 通过。`ExtractKit-9.763.apk` 41,418,435 B / `619cf8aa5746759e05b27667befa6f79078b53475558f109b5ecc24e0e6fb363`；aapt2 952/9.763 targetSdk35；apksigner v2 Verifies；zipalign `-P 4 4` 通过。仅离线验证，未真机复测。

## 9.762

- **Permissive 仅在最终窗口/收尾层可选**：统一 finalizer 的规则不变；额外放宽 98260、53361、143204、97935 的最终 root-window 回执，要求仍为 uid=0 且 euid=0，并如实回读记录 enforce 为 0 或 1，读失败/非法值仍拒绝。**98260 fake stage 写 selinux_state、143204 stage B 的 selinux_state 写与回读、97935 首个清 selinux_state 写仍是内部硬步骤**；因此本版没有把任一依赖这些步骤的链宣称为全程 enforcing=1。99235、99491 窗口未改；99490 仍停用。
- 98260 `wait_child_main` fake 分支在 root 后只可选尝试置 permissive，失败继续；删除旧 PATH-only 环境数组，只 `execve("/system/bin/sh", av, environ)` 交统一 finalizer。53361 post/chain 回执改为 `EK53361_ROOT_VERIFY uid=0 euid=0 enforce=[01]`；143204 窗口日志动态记录 enforce 与 capeff，固定 uid0 handoff 回执；97935 最终窗口记录 `enforce=%d slide=...`。
- 四个引擎均按项目脚本重建并替换：`ek98260` 312,256 B / `8e0110ee333a2a3b71f6926ec8dbf28cbd7560b57894a2000e4fa83f31892f74`；`EK-53361` 611,120 B / `27970d7246a5ab6d499792cfc4099fd1611389c7e62d242bb59bb242c6bbbec0`；`uar` 337,488 B / `edf4211bd4d579c7568a3cd7ed412a8381bdfe5c06f39d33572117166f5b5235`；`ek97935` 2,085,120 B / `a48cc9ac58da3facc78538579c8e283dadea4670a7ebcddee0bbab13c8819e3e`。同步 SHA256SUMS（254 行双份一致）、指纹与静态回归断言。
- 四个新参考仓库未替换现役链：ah-80770 只支持 6.18（本机 boot 无）；ylh-143466 目标常量全 0 且为 143204 已有原语子集；fvhfn-97935 仅 g160 且内联装载；zx-143204 只单档且自带 helper 装载。后续完整六链验收（含 99490 恢复）仍开放；本轮未真机验证。
- 离线验收与发布：`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL，104 套 / 470 tests / 0 failures / 0 errors / 15 skipped；五闸门通过（gen-sums 254 行双份一致、ksu_stage.h matches、comment-nesting OK、Kotlin BALANCE OK、artifacts 7/7 一致）。`ExtractKit-9.762.apk` 41,418,949 B / `6e60d5e42917ae3db5600ec9a3e9c0d88a62b72b594dc8d8aa642bdc3467ce36`；aapt2 951/9.762、targetSdk35；apksigner v2 Verifies；zipalign 通过；ZIP 862 条 CRC 全好；256 源 assets 逐字节一致。

## 9.761

- 修复 97935 真机“已成功却显示失败”：日志 215601 显示已到 uid/euid=0、SELinux Permissive、cred 提权完成，`ek-loader` 装载 `kernelsu` 成功（243 处补丁，`LOAD_RC=0`、`LOAD_STATE=finit_ok`、`MODULE_LIVE=1`），但 `ksu_stage.sh` 的 late-load/注册没有 ksud appid 绑定文案，旧 finalizer 因 `stage_failed_rc_4` 判失败，并把模块留在内核；97935 Runner 又等驻留引擎继承的 stdout EOF 才落定。现按架构两项成功判据修复。
- `app/src/main/assets/stage/ek_finalize.sh`：Permissive 改为可选，硬门槛只有 `id -u` 为 0；enforce 可读的 0/1 均放行，读失败仍 fail-closed。kopatch `load` 后要求 `MODULE_LIVE=1` 且独立回读 `/proc/modules` 中 `$KON`。stage 阶段保留唯一合法 `EK_STAGE_REGISTERED mgr/appid/evidence` 绑定收据作诊断；退出码 0 且有合法绑定，**或** 实时 `/proc/modules` 存在管理器模块（`evidence=module_live`），即验收成功。原 enforcing 不写只回读；原 permissive 写回 1 并回读，失败仍报错。
- `app/src/main/kotlin/com/extractkit/app/Ek97935Runner.kt`：读到 `EK97935_RESULT=` 终结行即跳出读循环，`finally` 只关闭会话，不终止驻留引擎；最终成功由 `RunModel.settleOnModule` 的实时模块存活 OR 本轮 `[+] ksu ready` 判定，避免等不到引擎 EOF 而漏掉落定。未改任何漏洞引擎、档案或随包 native 库，原 97935 引擎与 profile 哈希不变。Permissive 可选的适用范围是统一 finalizer（及 97935 Runner 的落定/停读）；现役六条链的引擎仍各自打开/回读 Permissive 窗口，本版不宣称任一现役链已支持全程 enforcing=1。
- 新增 `FinalizerSuccessPolicyTest`（3 条）锁定 Permissive 可选但 uid=0 必选、模块存活独立验收、Runner 终结行即停且不杀驻留引擎；同步 `README.md`、`docs/ARCHITECTURE.md` 与 `docs/CHAIN-AUDIT.md` 第 27 节。此修复仅离线验证，未在真机复测；真机结论依据用户提供的 215601 日志。
- 验证与发布：离线 `./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL，104 套 / 470 tests / 0 failures / 0 errors / 15 skipped。五闸门通过：`gen-sums.py` 254 行双份一致、`ksu_stage.h matches`、comment-nesting OK、Kotlin BALANCE OK、artifacts 7 项一致；`sh -n ek_finalize.sh` 通过。`ExtractKit-9.761.apk` 41,418,789 B / `da036b8a5d07db1a029ffd786093f5f3575ce7f34a0e1f251355cfff454bb276`；aapt2 `com.extractkit.app` 950/9.761、targetSdk35；apksigner v2 `Verifies`（Android Debug 证书）；zipalign `-c -P 4 4` 通过；ZIP 862 条 CRC 全好，256 个源 assets 逐字节一致（另 2 个 dexopt baseline），包内 97935 profile 30 份、ksyms 31 份。99490 仍停用。

## 9.760

- 成功口径校正（文档无改动包）：界面最终成功按现架构认两项正向证据之一——实时 `/proc/modules` 存在 `ksu`/`kernelsu` 模块，或本轮日志命中 `[+] ksu ready`。`RunModel.settleOnModule` 已实现 `moduleLoaded || markerReady`，因此无需重打包；链脚本的精确 `EK_FINALIZE=OK ... registered=verified` 是链内强收据与诊断，不是覆盖上述正向证据的门槛。9.760 APK 哈希不变。
- 修复 EK-97935 真机提权成功却显示失败的假阴性：`ek97935_chain.sh` 不再用 `kill -0` 探活。引擎提权后 euid=0，uid=2000 的父 shell 无权向它发信号 0（`EPERM`），旧逻辑把驻留引擎当成已退出，提前输出 `engine_exit_without_root_window_or_finalizer_verdict` 并结束会话，使已启动的共用 finalizer 无法收尾。
- 父 shell 现在在子 shell 中托管引擎，仅当引擎实际退出时原子写出 `$WORK/ek97935.engine.rc`，轮询只认该完成标记；继续扫描整份日志并只认精确 `EK_FINALIZE=OK mode=(kopatch|lateload) mgr=... enforce=1 registered=verified`。脚本仍不装载、不注册、不恢复 enforce；原生引擎与 30 档档案未改。
- 新增回归断言杜绝 `kill -0` 探活，验证完成标记与退出码诊断；现有真机证据来自 9.759（g554929766a0d）日志；本版修复只经离线脚本语法、单测与 APK 构建验证，未复测真机。
- 验证与发布：`sh -n ek97935_chain.sh` 通过；`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL，103 套 / 467 tests / 0 failures / 0 errors / 15 skipped。五闸门通过：`gen-sums.py` 254 行双份 SHA256SUMS 一致、`ksu_stage.h matches`、comment-nesting OK、Kotlin BALANCE OK、artifacts 7 项指纹一致。`ExtractKit-9.760.apk` 41,418,109 B / `bc9d071a94ca77f57fa6eb03b99049dd5a56493b35cc7f96d0d6c9845d89d8c6`；aapt2 `com.extractkit.app` 949/9.760、targetSdk35；apksigner v2 `Verifies`（Android Debug 证书 `aeb5e7cf…5c92`）；zipalign `-c -P 4 4` 通过；ZIP 862 条 CRC 全好，256 个源 assets 逐字节一致（另 2 个 dexopt baseline），包内 97935 profile 30 份、ksyms 31 份。99490 仍停用。

## 9.759
- EK-97935 接入真实生产 Compose UI：`GlassSheets.BackendSheet` 的「执行链路」新增选项并保存 `useEk97935`，`GlassMainActivity` 回读并路由到 `Ek97935Runner`；后台混合保存逻辑同步。
- EK-97935 覆盖 `D:/boot` 全部 30 个唯一精确内核 release（2×5.15、14×6.1、9×6.6、5×6.12），每档在 `payload/ek97935/profiles/` 有一份本链独立档案，由 `tools/calibrate-97935.py` 从对应 raw Image + BTF/kallsyms 静态生成；加载所需全量符号表共用随包 `payload/ksyms/ek-g<token>.ksyms`，`ChainGate`/`Ek97935Runner.SUPPORTED` 精确放行 30 档，其余 fail-closed。
- 引擎跨代适配：5.15 `hist_field` 函数指针（优先 `hist_field_const.cfi_jt`），6.1+ `fn_num=3`；旧代际 176 B cred 对齐 64 位写并保留 usage；非 vivo 运行期跳过 `hooks_defend` gate；gd1cd 5.15 因 prepare_creds 内联分配无分配器 BL，仅该档采用 `cred_site_low21=0` + 精确请求大小 0xb0 候选。
- `payload/src/ek97935/cve97935.c` 经 NDK r27b 静态重建两遍逐字节一致：`payload/ek97935/bin/ek97935` 2,085,120 B / `5118e18ff64e61077f7c98c7b8971f4f28e8551ac3310d804db527d1d9d7b0f0`；指纹与清单已同步。所有新档/写布局/候选仅离线静态验证，未真机验证。
- 验证与发布：`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL；103 套 / 467 tests / 0 failures / 0 errors / 15 skipped。五闸门通过：`gen-sums.py` 254 行双份 SHA256SUMS 一致、`ksu_stage.h matches`、comment-nesting OK、Kotlin BALANCE OK、artifacts 7 项指纹一致；`sh -n ek97935_chain.sh` 通过。`ExtractKit-9.759.apk` 41,417,805 B / `459b2c0e0bb4212573f3ba3bf1ab2e00abbb93b33a8821faf3fcf79f30f320e8`；aapt2 `com.extractkit.app` 948/9.759、minSdk31 / targetSdk35；apksigner v2 `Verifies`，Android Debug 证书 `aeb5e7cf…5c92`；zipalign `-c -P 4 4` 通过；ZIP 862 条 CRC 全好，256 个源 assets 逐字节一致（另 2 个 dexopt baseline）；包内 97935 profile 30 份、ksyms 31 份。未真机验证，99490 仍停用。

## 9.758
- 新增第七个运行入口 `EK-97935`：按 AwesomeHyper/CVE-2026-97935（固定提交 f648b144…，GPL-2.0-only）移植 tracefs named-trigger UAF 提权段，仅适配 `6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k`（vivo PD2618）。上游 profile 去掉不再使用的 manager/module/ksyms-view/ksud 键；其它内核门禁拒绝，无真机验证。
- `payload/src/ek97935/cve97935.c` 删除 build_live_kallsyms/setup_view_ns/resolve_manager/module_live/ksu_late_load/endgame_child；到 uid=0+euid=0+enforce=0 后只以子进程执行 `EXTRACTKIT_FINALIZE_SH`，父进程驻留维持伪造对象。`ek97935_chain.sh` 只启动转发，全日志扫描 finalizer 强证据，宿主仍要求 Outcome.ok。NDK r27b 双次重建一致：`payload/ek97935/bin/ek97935` 2,083,904 B / `bb75bc64e157fb23c852170ac5ff4377b0f8e7f02959e885f79be8ea4eece927`。
- 为更新实验场景重建 `libextractkit_ui.so` 并补回源码缺失的 `draw_disclaimer`；未做 Android 真机或截图验证，生产界面仍为 Compose。新增 `Ek97935AdaptationTest`，到期资产哈希重生成。
- 验证与发布：离线 `testDebugUnitTest assembleRelease` BUILD SUCCESSFUL，103 套 / 467 tests / 0 failures / 0 errors / 15 skipped；五闸门通过（SHA256SUMS 225 行双份一致、ksu_stage.h matches、comment-nesting OK、Kotlin BALANCE OK、artifacts 7 项一致）。`ExtractKit-9.758.apk` 41,344,514 B / `8dde0b38639f96ab53a3b27e53a71f2897a030cca6495825692746bafa55a345`；aapt2 947/9.758、targetSdk35；apksigner v2 Verifies，Android Debug 证书 `aeb5e7cf…5c92`；zipalign 通过；833 条 CRC 全好、227 个源 assets 逐字节一致（另 2 个 dexopt baseline）。未真机验证，99490 仍停用。

## 9.757
- 99235：`payload/src/ek99235/main.rs` 的 `tef_flags` 校验窗口 (`kv`) 覆盖紧邻的第 9 字节；旧代码恒期待 0，真实布局 `sm_ref=tef_flags+8` 且已写 1，故必报 `slot not verified`。现按 `tef_sm_ref`/`tef_tm_ref` 的真实偏移期待 1 或 0，不改档案、不弱化写入。新 `ek99235` 389,200 B / `3fb27423b5b247158468a7aedf0a491d62c4accaf57afb30002170470f167bb0`；cargo release 离线重建两遍逐字节一致。
- 53361：`ek53361_chain.sh` 的 capwrite 改为单轮后台监控：180 秒上限，每 10 秒输出耗时/日志字节/末行，退出回报 RC 与末 6 行，超时 kill 并输出 `EK53361_CAPWRITE_TIMEOUT=1`、末 12 行、`EK53361_RESULT=R3 ok=0 why=capwrite_timeout`。Rust 引擎与 profile 未改。未在真机验证超时根因。
- 验证与发布：离线 `testDebugUnitTest assembleRelease` BUILD SUCCESSFUL，102 套 / 464 tests / 0 failures / 0 errors / 15 skipped；五闸门通过（SHA256SUMS 222 行双份一致、ksu_stage.h matches、comment-nesting OK、Kotlin BALANCE OK、artifacts 6 项一致）。`ExtractKit-9.757.apk` 40,448,682 B / `3637b5ebf96e6dda054dc84a888404e04bc8248312e9d5edd163f38212f34465`（Android Debug 证书，apksigner v2 Verifies，zipalign 通过，830 条 CRC 全好，224 源 assets 一致）。

## 9.756
- 按 `D:/boot` 实有 34 个镜像 / 30 个唯一 release 重做离线标定：新增 `tools/calibrate-98260.py`，98260 由 23 份扩到 30 份 17 键 profile（新增 g12ec、g142、g42fcf、g6cd、g890、gd1cd、gdf8），既有 23 份值逐项一致；g142 的 timer/cred 分配点与 MagicRoot 只读参考一致。
- `payload/src/ek98260/timer.c` 的 `leak_cred` 重执行改为 `execve("/proc/self/exe", av, environ)`，保留 profile 与 finalizer 环境；`tools/rebuild-98260.sh` 双遍逐字节一致，新 `ek98260` 312,192 B / `c66dcf64bc92a31a203bd0e484d54bc6f5e079f5cbc842e53fafce9ed750cba7`。
- `Ek98260Calibrator.kt` 修 64 位掩码并补 CSEL/ADRP 数据流及 `do_timer_create→alloc_posix_timer` 回退；运行时 30 档可选。53361 新增 g01d7b7f7ad74 档案（`cred_uid_off=0x4` 按真实 BTF 修正），覆盖 28 个 6.x release；两颗 5.15 仍 fail-closed，99490 仍停用。仅离线标定与回归，未在真机验证新增档或 5.15。
- 离线 `testDebugUnitTest assembleRelease` 通过：102 套 / 464 tests / 0 failures / 0 errors / 15 skipped；五闸门通过（SHA256SUMS 222 行双份一致、ksu_stage.h matches、comment-nesting OK、Kotlin BALANCE OK、artifacts 6 项一致）。`ExtractKit-9.756.apk` 40,448,458 B / `521c588012cbf9ccbee867afa805d3e5c494d865686d41cb35c380f68fa57c25`；aapt2 com.extractkit.app 945/9.756、minSdk31/targetSdk35；apksigner v2 Verifies（Android Debug 证书 `aeb5e7cf…5c92`）；zipalign `-c -P 4 4` 返回 0；ZIP 830 条 CRC 全好，224 个源 assets 逐字节一致（另 2 项 dexopt baseline），包内 98260 profiles 30 份、53361 profiles 29 份、ksyms 31 份。

## 9.755
- 更新 99491 标定契约：新增 `TracefsProfile`，生成上游 `adapt/honor-fleet` 105 键（87 数值 + 18 字符串）标准档案；保留 `WacomCalib` 薄封装接口。28 个内置档从各自真实 boot/BTF/kallsyms/机器码重算，不再保留 9 个私有 direct-vals 键；旧缓存被校验拒绝。
- 6.1/6.6 共 23 个 legacy 档按 `input_handle_size=80`、`input_handle_events_off=40`、KCFI=0 输出并记录 ASSUMED；5 个 6.12 档使用实际符号表与 BTF，写真实 KCFI 哈希、`input_handle_size=88` 和 cred alloc 低 21 位。档案未逐机验证；现役 C 引擎仍为 9.754 上游恢复版。
- 离线构建、五闸门与发布自检：`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL（1m 9s）；102 套 / 463 tests / 0 failures / 0 errors / 15 skipped。五闸门通过（SHA256SUMS 214 行双份一致；ksu_stage.h matches；comment-nesting OK；Kotlin BALANCE OK；artifacts 6 项一致）。`ExtractKit-9.755.apk` 40,443,730 B / `4fbd0e90af03646ffe823935b4ea5f4006b702d1c6f3c2488f18ce079a84e6e3`；aapt2 com.extractkit.app 944/9.755、minSdk31/targetSdk35；apksigner v2 Verifies，Android Debug证书 `aeb5e7cf…5c92`；zipalign `-c -P 4 4` 返回 0；ZIP 822 条 CRC 全好、216 个源 assets 逐字节一致（另 2 个 dexopt 生成项），31 `.ksyms` / 0 `.ksg`；包内模板 3,214 B / `21fc4ad351fcb0b87cc16ec5dd25d6600b341ad5111814bfec4835d195c81cee`，28 份 `profiles/*.json` 与 28 份符号表，滑窗档案 g142 KCFI=3573752639/1895857215、handle=88。99491 C 载荷 131,704 B / `e9d6d715f0a4a8edf00e0e8941e9d68ac543b26500b9953fe3bcea7f771e3170` 未改；其余五链未重验真机；**99490 仍停用**。

## 9.754
- 修正 9.753 恢复上游后的 finalizer 接口断点：ExtractEngine 的 finEnv 现在同时导出 \`EK_FINALIZE_SH=/data/local/tmp/extract-kit/ek_finalize.sh\` 与旧名 \`EXTRACTKIT_FINALIZE_SH\`；上游 \`run_tracefs\`/wait 子进程读取前者。回归断言锁定宿主设置该变量；保持 \`--mode tracefs --ksu --syms <完整表> --profile <档案>\` 与外部唯一脚本握手，99491 二进制不改（131,704 B / \`e9d6d715f0a4a8edf00e0e8941e9d68ac543b26500b9953fe3bcea7f771e3170\`）。
- 清理 \`payload/src/ek99491/ek99491tracefs\` 旧 129,176 B ELF（c4d74f5 遗留编译产物，未参与三对象构建），源码目录只保留可构建 C/头文件与上游 PoC 源。离线验证：\`./gradlew --offline --console=plain testDebugUnitTest assembleRelease\` 通过（102套463 tests / 0 failures / 0 errors / 15 skipped）；五闸门通过（gen-sums 214行双份一致；ksu_stage.h 与源一致；注释/括号平衡OK；artifacts 6项一致）。APK 40,446,146 B，SHA-256 \`002cf352b709dcb0e47b0689f3465d7a1e0272499133cfb8234f0d97f1102c00\`；aapt2 com.extractkit.app code943/9.754 targetSdk35；apksigner v2 Verifies，Debug证书 aeb5e7cf…5c92；zipalign通过；822条CRC通过、216源assets逐字节一致，classes.dex存在新的变量名绑定；无真机复测，99490仍停用。

## 9.753
- 99491 后半段恢复完整上游 tracefs：恢复 `payload/src/ek99491/exp.c` 的 pchain/uchain/uinput carrier、oracle 回收验证与 cred/caps 写入；删除本地 direct-vals writer、ambient exec writer、`g_pair_cred` 等私有实现和 `handoff.c`。源码由上游三对象 `exp.c + ko_patch.c + ksu_boot.c` 编译链接。
- 宿主恢复上游 CLI：`--mode tracefs --ksu --syms <共用完整符号表> --profile <档案>`；修正失败标记为上游真实输出（cred leak failed、parked (reboot required)、finalizer did not complete 等），StageMap 识别上游 parked 行。新 ELF 131,704 B / `e9d6d715f0a4a8edf00e0e8941e9d68ac543b26500b9953fe3bcea7f771e3170`；模板与 28 份内置档案逐项覆盖上游 87 个数值键与 18 个字符串键。保留统一外部 finalizer、stage 目录回退与其余五链边界；99490 仍停用。
- 离线验证：`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL（1m17s），102 套 / 463 tests / 0 failures / 0 errors / 15 skipped；五闸门通过（214 行双份一致、ksu_stage.h 匹配、comment-nesting OK、Kotlin BALANCE OK、artifacts 6 项一致）。发布 `ExtractKit-9.753.apk` 40,446,150 B / `103c832e5fba709ad917041079b567794607264077bf45bd935b2baf459f8271`；aapt2 确认 com.extractkit.app 942/9.753，targetSdk 35；apksigner v2 通过；zipalign 通过；ZIP 822 条 CRC 好，216 个源 assets 逐字节一致（含 31 个 .ksyms、0 个 .ksg；99491 载荷 131,704 B / `e9d6d715f0a4a8edf00e0e8941e9d68ac543b26500b9953fe3bcea7f771e3170`）。无真机复测，不声称 9.753 已真机提权成功；99490 仍停用。

## 9.752
- 9.751 真机日志 `extract-20261224-143117.log`：99491 仍恢复 KASLR，payload 打印 uid/euid=0 与 permissive 窗口；统一 finalizer 创建私有工作目录仍失败，随后 `why=no_ksud rc=6` 回滚 enforcing。
- `payload/src/ek99491/exp.c` 新增 `arm_ambient_for_exec`：exec 前同时保证 permitted/effective/inheritable/ambient 四集合（`capget` 核对边界、`capset` 回读、`PR_CAP_AMBIENT_RAISE` 逐位），父进程七处 `cred` 写入同步位图并清 ambient；子进程 exec 前复验并打印实际失败集合。通用推导拒绝 `cred_cap_effective_off < 10` 与越界写窗口。
- `WacomCalib.validate` 对齐 C 的 effective 下界 10；`WacomBuiltinTest` 加强为 `cred_req >= effective+24` 并逐份核对 28 个内置档案的全部写入范围，`WacomCalibTest` 覆盖下标 3/9 的拒绝。`stage/ksu_stage.sh` 保留随机私有目录回退，增加 mkdir 错误、目录属性与 `Cap*` 状态诊断。
- NDK r29 / API24 动态 PIE strip 双遍一致：44,768 B / `3856d6048bdd83c97a4a84596b519b9351c9a1bd470b547cbd8763ddb11d8b8d`；版本 941 / 9.752。离线 102 套 / 462 tests / 0 failures / 0 errors / 15 skipped，五闸门通过；发布 APK 40,404,158 B / `4efd5c55770263e9193778c4ea64fc3a5c685b1739f4320f23dae544c9d5854c`，v2 签名与 zipalign 通过。无真机连接，本次 exec 能力修复的实际收尾成功仍待真机日志确认。

## 9.751
- 9.750 真机日志 `extract-20261224-142328.log`：g554 KASLR 已恢复（anchor event8、idx=2288、`w=0xffffffd435eaf028`、slide `0x13b5000000`）；载荷实测 real/effective uid=0，窗口 permissive，装载前边界成立。统一 finalizer 在 `resolve|` 报 `[ksu] cannot create private work dir`，回滚 enforcing 后以 `why=no_ksud rc=6` 失败。
- 修复 `app/src/main/assets/stage/ksu_stage.sh`：`mktemp -d` 仍为首选；不可用或失败时改用 `/dev/urandom` 读取 8 B→hex nonce 与 `(umask 077; mkdir "$WORK")` 创建原子排他私有目录，再 `chmod 700` 且确认成功。随机源、mkdir、chmod 失败分别输出明确原因；不退回固定名/共享目录、不跳过目录权限。重建内嵌 `payload/src/ksu_stage.h`；新增 KsuStageSourceTest 对回退路径和错误分支的断言。未改任何提权、装载器、注册或恢复逻辑。
- 离线构建、五闸门与发布自检通过：102 套 / 461 tests / 0 failures / 0 errors / 15 skipped；交付 `ExtractKit-9.751.apk` 40,403,414 B / `60d006d3b5eef80ebedb686bbd4233789940b5b621cfd55f0231901c08408e11`，v2 签名通过。真机复测目录仍创建失败（见 9.752）；99490 仍停用。

## 9.750
- 撤回 9.749 的 31 位 Report Size 实验：真机日志显示连此前可读的 `idx=2284` 与自指诊断都消失。恢复上游实测的 32 位报告与 INT32_MIN..INT32_MAX 范围，逐字泄漏低/高字。
- 根因修复：移植上游 `leak_word` 的 4 次新锚点重试、每锚点最多 3 次发送/读取，以及 `anchor_create` 3 次创建重试；用 `EVIOCGPHYS` 按唯一 phys（索引/pid/重试序号）匹配新 evdev，避免把过期节点或一次瞬时无事件误判为零值。移除以 2 MiB 对齐拒绝 slide 的错误门禁：上游明确说明 arm64 低位来自镜像物理放置；改为 32 位原字组装、canonical 高 16 位、slide 非负且小于 256 GiB。
- NDK r29 / API24 动态 PIE strip 双遍逐字节一致：43,432 B / `3776d79d0e0a162c8998e278232227eb4311bc4a762c37379c4cd2c1b0fb60b6`；PayloadCatalog、ExtractEngine、指纹、清单及测试同步；版本 939 / 9.750。离线 102 套 / 461 tests / 0 failures / 0 errors / 15 skipped，五闸门通过；发布包 40,403,202 B / `febdf6eae23da607b9c29bbe3ed3e0355cf91edbc60b56fc194edf8a92f398d4`。真机未连接，修复是否恢复实际 KASLR 读数仍待日志确认。

## 9.749
- 修复 9.748 真机日志的 KASLR 漏读：g554.118 的 `wacom_wac_pen_event` 对 Report Size 31 做第 30 位符号扩展并清符号位，使原负低字以非负 `MSC_SERIAL` 发射；`gen_rdesc` 将 ToolSerial 位宽从 32 改为 31，保留原始位 0..30。`exp.c` 用高字、2 MiB 对齐及低 31 位交叉校验恢复第 31 位并得到 worker 指针和 slide；保留 signed 32 位逻辑范围。
- NDK r29 / API24 动态 PIE strip 双遍逐字节一致：42,816 B / `5ec9071c8d061f8b52120760106875aa0aebf5f26d250efcef2a9389d8c963d9`；PayloadCatalog、ExtractEngine 大小常量、指纹、两份清单与回归测试同步。版本 938 / 9.749。真机未连接，实际提权未验；99490 仍停用。

## 9.748
- 修复 g554.118 真机 99491 在 KASLR 阶段全部漏读：9.747 日志 worker.func 候选 2288/2286/2290/2284/2292 各两次均 read=no，而低地址自指诊断可读。g554.118 镜像反汇编证明 `wacom_wac_event` 以 signed __s32 检查 `field->logical_minimum/maximum`；原 ToolSerial 描述符声明 `[0, INT32_MAX]`，而镜像链接基址 0xffffffc080000000 使函数指针低字（worker.func 0x80eaf028）为负，在送 MSC_SERIAL 前被过滤。
- `payload/src/ek99491/exp.c` 的 `gen_rdesc` 改为四字节 Logical Minimum INT32_MIN（0x17 00 00 00 80）+ 四字节 Logical Maximum INT32_MAX（0x27 ff ff ff 7f），完整接受 signed 32 位；不改布局、提权路径或唯一 finalizer 边界。新增 `tracefsLeakDescriptorAcceptsSignedNegativeWords` 回归。
- `tools/rebuild-99491.sh` NDK r29 API24 动态 PIE strip 两遍逐字节一致：42,544 B / `c606beac2e6cfe0f03adfe11c15c60352def6917d2e56d7b4ac73b2add8be8e9`；PayloadCatalog、指纹、两份清单与测试同步。版本 937 / 9.748。离线 `./gradlew --offline --console=plain testDebugUnitTest assembleRelease` 成功 1m 4s：102 套 / 461 tests / 0 failures / 0 errors / 15 skipped；五闸门通过。APK 40,402,782 B，SHA-256 `98c5029be0d8e0d76d5eaf1b68528a92fa5a0de0807e6941f7df8f2f0d25c089`，v2 Verifies；822 ZIP 条目 CRC 全通过、216 源 assets 逐字节一致、31 .ksyms / 0 .ksg、28 profiles + 28 符号表，新描述符字节在包内载荷出现 1 次/旧版 0 次。真机未复测；99490 仍停用。

## 9.747
- 修复 9.746 真机日志的 `invalid ExtractKit JSON profile`：g554 设备保存的 3188 B 旧标定档案来自旧模板，虽 `release` 仍相同却缺少 9.745 载荷强制字段。`WacomCalibStore` 现在只在 UTF-8 合法、≤32,766 B、release 匹配且 `WacomCalib.validate` 全通过时读取或写入 profile；坏/旧缓存不参与路由、不列为条目、不回退为“已有标定”，g554 自动落到随包校验过大小与哈希的 3439 B 档。
- 对齐 C 端契约：`WacomCalib.validate` 检查键 ≤95 B、字符串值 ≤127 B、重复键、转义、裸值整词及无符号数值范围，包括 `sym_selinux_avc > 0xffff000000000000`、有效能力位图末尾不越过 `cred_req`、`input_dev_*` 必需偏移；符号表读取与落盘检查格式、精确 release、声明计数、重复名、零/非十六进制地址；运行时拒绝非法 UTF-8 与超长管理器 so 名。
- 143204 本机标定：`EkProfileForge.forge143204` 曾把负数堆地址渲染为未加引号的十进制，C `pj_apply_num` 直接拒绝。现只在高位地址输出带引号 `0x` token；`Ek143204Store.usableProfile` 校验完整 42 键、词法、release 与格式，旧负值/缺键缓存不落盘、不读取，改回内置档案。真实 g17aaa32 BTF 回归证明生成结果通过 C 词法约束。
- 重新运行 `tools/rebuild-99491.sh` 双遍 NDK r29/API24 产物与随包资产逐字节一致（42,544 B / `bd51…57fa`）；版本 936 / 9.747。最终离线 `./gradlew --offline testDebugUnitTest assembleRelease` 成功 1m 15s：102 套 / 460 tests / 0 failures / 0 errors / 15 skipped。`ExtractKit-9.747.apk` 40,402,778 B / SHA-256 `f1c7194b6f4f0fde568ff43184d31d1c1573559409de4e966f1ece4d782837b2`，v2 通过；ZIP 822 条目，216 份源 assets 逐字节一致。99490 仍停用，无真机。

## 9.746
- 修复真机日志中的 `WACOM_ASSET` 误报：`ExtractEngine.kt` 的 `WACOM_SIZE` 仍停留在旧版 41,728 B，而 9.745 的 99491 资产实际为 42,544 B、SHA-256 `bd51cfc264f95f18bcfdbf2d995cf9a7da307913fa37767b30ecbb7340d357fa`；哈希本来一致，是尺寸断言过期。改为 42,544 并新增回归测试从资产实测字节数反查 `ExtractEngine.kt` 的常量，防止目录、资产和引擎三处再次漂移。
- 版本 935 / 9.746。本次未改二进制载荷；此前真机日志停在提权前，修复后的 99491 执行仍需真机复测，99490 保持停用。

## 9.745
- 99491 标定升级：从 28 个真实 boot 6.x 镜像重新提取 BTF、符号与机器码分配点，产出 28 份 `ek99491tracefs-<release>.json` 和 28 份逐 release 符号表；删除无官方 boot 的旧 g19a 符号表及 profile。
- `WacomCalib.build` 新增/验证 `input_dev_sw_off`、`input_dev_kaslr_idx`、`uhid_input_buf_data_off`、`lsm_blob_req_min/max`、`avc_req`、`trace_layout`、`blob_site_low21`、`avc_site_low21` 等真实字段；修复 AVC 分配点解码（ADRP 页基址、LDR X 的 imm12×8 与 Rn 基址寄存器判定）。`exp.c` 删除按 release 猜 `kaslr_idx/dev_sw/blob/trace` 以及 `selinux_state` 硬减旧偏移的路径，缺字段或站点非法即拒绝装载。
- `tools/rebuild-99491.sh` 双遍重建一致，资产 42,544 B，SHA-256 `bd51cfc264f95f18bcfdbf2d995cf9a7da307913fa37767b30ecbb7340d357fa`；PayloadCatalog、指纹、SHA256SUMS、回归测试同步。版本 934 / 9.745；五道静态闸门与离线测试通过（102 套 / 455 tests / 0 failures / 0 errors / 15 skipped），Release APK 40,402,778 B、SHA-256 `b156489216b3a497ad419905bd1d99743175152cb6798215e4955605a2fa66b6`，v2 签名验证通过。无真机验证，99490 停用。

## 9.744
- 99491 改走 `Aoki-Shinshi/CVE-2026-99491` 路线：描述符 OOB 取 KASLR、兄弟 `input_dev` 直接 `vals` UAF 写、AVC 新节点 permissive；删除 inline KSU、`module_grant`、`selinux_state-7` 盲写、旧证明文件与 fanxiaochao 引擎文件依赖。保留统一外部 finalizer、真实 uid/euid 与 2MiB 对齐校验、全表/proc 地址安全 `sig_enforce` 清零回读；补全 `cap_bset`/清 `cap_ambient`，确保 exec 后具备装载与恢复 enforcing 所需能力。
- `exp.c` 为可改单文件完整源，NDK r29 API24 动态 PIE strip 双次重建一致：41,728 B，SHA-256 `936e2c17a10fd0c13fbe39b8c9d31a9d71d7ab0778df0491e19dac7cf5b20dba`。资产、指纹、kotlin 命令/失败标记与测试同步；版本 933 / 9.744。无真机验证。

## 9.743
- 99491 以 fanxiaochao 通用引擎为基线回到上游：只留本链原生 `sig_enforce` 清零、`uid=0 + Permissive` 后交唯一外部 `ek_finalize.sh`，以及移除启动即失败的旧 `ko_syms_check` 预检。删除 9.742 从 9.693 带回的 outq disarm、`worker.func` 额外校验、`self_cell_diag`、predictable alternate 字段；`profile.h` 与上游逐字节一致。
- NDK r29/API24 动态 PIE strip 双次重建：102,392 B，SHA-256 `882b6d4cfc02140b18404b5bf3c5efc794d0d262cb8399b6baebd706c79fb2ad`。同步资产哈希/指纹、新增上游纯度回归测试；版本 932 / 9.743。
- woshigenm/CVE-2026-99491 是 5.15.178 单目标、硬编码地址和 inline KernelSU 的另一管线；当前不是它的分支加补丁，对照见 README。

## 9.742
- 修复 6.6.89-g082e5a98dac1 上 99491 在 `[stats]` 后锚点泄漏阶段崩溃：恢复 9.693 实证运行版的真实运行强化与工具链。当前源保留统一 finalizer、原生 sigclear、移除 ko_syms_check；从旧强化源移植 outq 释放 disarm、worker.func 校验（32 位页内偏移、可选 alternate、slide 64 KiB 对齐）、`self_cell_diag` 及可选 `sym_uhid_worker_alt`。
- 99491 以 NDK r29 API24 `-fPIE -fstack-protector-strong` 动态 PIE 重建并 strip（104,472 B，双次 SHA-256 一致）；g082 profile 经 BTF 逐成员核对，与 9.693 同档数据逐键一致。
- 同步资产目录常量、指纹与构建手册；新增 `tools/rebuild-99491.sh`。

## 9.741
- 标定页：导入 boot 后五条链统一显示 `√该链路可跑` / `×该链路不可跑`（不再带圆点或展示内部成败前缀）；移除下方旧的“可提权 / 可以直接跑”结论。
- 标定页新增 `是否内核强制签名`：解析导入 boot 的完整符号表后按精确符号 `sig_enforce` 是否存在显示 `是` / `否`（不加 √ / ×），未解析显示 `未标定`；原始成败细节仍完整写入解析日志。

## 9.740
- 非 53361 链彻底移除 `EK-53361` 资产/推送/调用：各引擎在自身 uid=0 + Permissive 窗口用原生写原语清 `sig_enforce` 并回读；99235 加入自有 UHID KASLR 泄漏与原生 sigclear，143204/98260/99491 不再依赖外部引擎。
- `ek-loader sigclear --syms` 仅核符号并尝试 sysfs，不再 fork 任意引擎；唯一 finalizer 的 kopatch 提取改用独立 `ek-extractko`（`payload/src/extractko`，三份 Rust 资产均双次离线重建一致）。
- 指纹扩展到六项（新增 loader、extractor），审计/覆盖/溯源/资产手册同步到 9.740；真机未验，98260 一次写前邻字节仍如实登记。

## 9.738
- 去除 APK 内重复的完整符号表：53361 旧 `full-*.ksg` 下发分支删除，独立 gzip 对账基准迁到 `app/src/test/resources/kallsyms`；随包只保留 31 份 `.ksyms`，功能与覆盖不变。

## 9.737
- 31 个内核 token 的共用 `.ksyms` 与对账 `.ksg` 全部更新为完整 kallsyms；装载器 `sigclear` 与 `EK-53361 sigclear` 不再依赖链路 profile；删除无官方 boot 的 g5489049a8442 表项和资产。

## 9.734
- 98260 官方 timer 接入 6.1.157-android14-11-g01d7b7f7ad74（23 个 release）；按 D:/boot 官方 boot 的 BTF 提取偏移重建。
- 清理产品、测试、文档及标定工具中的历史残留与死代码。

## 9.731
- README 增补「标定」「找包」操作说明：输入镜像格式、五链结论含义、产物位置、索引匹配规则与下载失败处理
- 完整还原原版 Kotlin Compose + glass 玻璃界面、底栏与底部面板动效及首次启动免责声明；移除底部 toast 浮层，Rust 实验场景不参与生产界面
- 五链统一为：推所选链文件 → 漏洞提权到 uid=0 且 SELinux Permissive → 唯一 ek_finalize.sh 按所选装载器注册管理器并恢复 enforcing；移除旧后端的注册流程
- EK-98260 使用官方 timer 载荷 ek98260 + ek98260_chain.sh；找包页下载选中后单按钮居中；内置内核表标题跟随所选链路；标签栏入场阴影不再被离屏层裁切
- 成功判据为 /proc/modules 存在管理器模块或本轮命中 ksu ready；资产、文档、审计与 symtool 同步；补充 MIT 许可说明、第三方许可清单与上游致谢

## 9.61
- `fam/*` payload 统一为同一支（含 5.10 的 `req@+16 / alloc@+20` 嗅探修正、`[slab] task_struct objsize` 诊断、pipe 页级 reclaim 覆盖零写阶段）
- payload 自报的 `target:` 行改为按 `device.cfg` 实际值打印（不再硬编码机型名）
- `[lay]` 日志里的 `events/kmem//format` 双斜杠修正
- 9.59：`run98937` 先下发 `device.cfg`，标定器不再用编译期默认锚点；新增 `boot_id` 守卫（同一次开机只成功一次）
- 9.60：标定器日志前缀 `[calib]` → `[98937]`
- 9.52–9.58：彻底移除第三方 98937 后端（`assets/be/`、`assets/poc98937`、`assets/cve98937/profiles/`、`Cve98937Tables.kt`），APK 从 15.2 MB 降到 5.9 MB
- 9.58：标定器 arm 顺序修正 —— `enable_event:kmem:<name>` 必须写 `rss_stat/trigger`，`rss_stat/enable` 只接受数字（此前 `host=0 (EINVAL)` 导致标定一直空转）

## 9.26
- 修 `PayloadCatalog` 与 `assets` 的 sha 不一致（9.25 里 fam/6.1 残留旧值，装机即 `DEPLOY` 中止）
- `[cred]` 选择不再要求 `bytes_req == bytes_alloc`（SLUB 里这两者天生差一次对齐），改为尺寸区间 + 精确尺寸优先
- `task_struct` 偏移不被 cfg 命中时，按 `/proc/slabinfo` 实测 objsize 再扫一遍
- 新增 `PayloadCatalogTest`：catalog ↔ assets ↔ SHA256SUMS 三方一致的编译期校验

## 9.22–9.25
- `enable_events()` 改为扫描 `/events/kmem/` 目录（不同分支的事件名不同，`*_noprof`/`_node` 变体自动命中）
- `[cred] site-hit` 诊断：打印期望站点的总条数与子进程条数
- 6.1 / 5.10 / 5.15 各一支 payload（分支专用，跑错分支会 `[guard] refusing to run`）

## 9.20
- payload 精简为 4 支：`android` / `uid0`（6.6 字面版）/ `fam` 5.10 / `fam` 5.15
- 去掉包内第三方服务的痕迹

## 9.00
- 回到「字面常量 + 页事件等待」的原始链路，6.6.118 上 2 秒拿到 `uid=0`
