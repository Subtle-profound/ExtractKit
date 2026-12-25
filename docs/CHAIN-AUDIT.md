# 链路源码与交付审计（当前 9.770 / versionCode 959）

## 35. 9.770 / versionCode 959：标定档案保存与内核探测修复

- **143204 保存失败**：`EkProfileForge.forge143204` 把 arm64 高半区内核符号（`parseSyms` 存成负 `Long`）输出为负十进制，`Ek143204Store.usableProfile` 与引擎 C 解析器都拒绝。改为所有负 64 位字段输出带引号十六进制（如 `"0xffffffc080693458"`）；符号值校验允许 `sym_*` 与两个 heap 字段的带引号高地址，仍拒绝负十进制、非十六进制/非法长度以及把低地址误写成字符串。新增真实五个高地址符号的生成→校验回归测试。
- **97935 保存/加载失败**：运行时校验器误把不存在的 `release` 当作必填键和值校验对象，且把 27 个合法文本字段（路径、符号名、trigger 模板、UHID 名称等）当数字。现在必填与 release 匹配看 `profile.kernel_release`，显式列出文本键白名单，其余值必须是数字；全部 30 份随包档案逐份通过校验与回读；派生结果直接校验/落盘。`maybe-dirty` 无 `-g` 的内核名 token 委托统一函数，避免推导完成却在校验之外抛异常。
- **误报无内核匹配**：`RunModel.preflight` 以前把 `Shell.exec("uname -r")` 失败时的错误串当作内核版本。现只接受 `rc == 0` 的输出，否则回退本机 `Os.uname()`；新增 `KernelRelease.current()` 统一 trim/空白校验，首页、预检回退及标定默认本机内核共用。六链门禁仍先查内置表直接放行，未适配时标题改为「未适配·去标定」，提示导入镜像标定，不再说「无内核匹配」。
- **验证与边界**：纯 Kotlin 解析/校验与文档测试改动，原生引擎字节未变。离线全量 `./gradlew --offline --console=plain testDebugUnitTest assembleRelease` 成功：109 套 / 490 tests / 0 failures / 0 errors / 15 skipped；五闸门通过（`gen-sums` 254 行双份一致、`gen-ksu-stage --check` matches、comment-nesting OK、Kotlin BALANCE OK、artifacts 8/8）。`ExtractKit-9.770.apk` 41,648,654 B / SHA-256 `7eef18c5c8b50b6343b64a61dd15ae47ccfd50085a0a7f21511fe90031639434`，versionCode 959 / versionName 9.770；apksigner v2 Verifies、zipalign 通过、ZIP 862 条 CRC 全好；256 个源 assets 与 APK 内逐字节一致（另 2 个 dexopt baseline）。**仅离线验证，未真机复测；99490 仍停用，长期六链完整验收仍 open。**


## 34. 9.769 / versionCode 958：临时目录清场根治，六链 sig_enforce 可选清零

- **临时目录残留**：根因不是 `RunModel.cleanupTmpAfterRoot()` 没删，而是清场后下一次 Shell.exec 又在 `ExtractUserService.startOnce()` 自动 `mkdirs()` 重启 `/data/local/tmp/extract-kit`；同时 `StreamLifecycle` 的跟踪目录只删 pid 文件不 rmdir。修复：删去自动 mkdirs，`resolveCwd` 只在已存在的可读目录中选择，工作目录不存在时回退 `/data/local/tmp`（不新建工作目录）；tracked/terminate wrapper 只删除自己的 pid/tmp 文件后用 `rmdir` 清空空目录，不碰其他并发流或用户文件。
- **模块签名开关策略**：`sig_enforce` 是可选步骤，有且为开则清零；参数不存在/不可读或已为 0（含 `N`/`n`）跳过；优先正常 sysfs 写 0 并回读；sysfs 不可用或写后仍非 0 才用本链自己的写原语。符号只来自全符号表/`/proc/kallsyms`，不硬编码地址，也不新增权限原语。
- **Honor 143204 g160 补缺**：上游源 (`payload/src/ek143204-honor/hybrid_143466.c`) 原先完全没有 `sig_enforce` 清理。新增 `h_self_clear_sig_enforce()`：经共用 `ksyms_lookup.h` 读参数/尝试 sysfs，必要时动态查 `sig_enforce` 并用本链已证实的 `h_write32_verified()` 32 位写原语清零；随后回读内核 32 位与 sysfs，失败驻留不交 finalizer。在 seccomp 清理后、最终窗口报告/交接前调用。
- **97935 补缺**：`payload/src/ek97935/cve97935.c` 原先也没有 `sig_enforce` 清理。新增 `self_clear_sig_enforce(H)`：同一可选策略，符号经动态表解析；该引擎的 UHID 原语是 64 位原子加，故按读到的当前字只清除低 32 位（保留高 32 位），写完同时回读内核低字与 sysfs，失败打印 `EK97935_HOLD` 并驻留。调用在 `EK97935_ROOT_WINDOW` 验证后、交 `run_extractkit_finalizer` 前。
- **其余四链核对**：98260 `timer.c:2009-2051`、99491 `exp.c:2442+`、143204 legacy `uar.c:1581+`、99235 `main.rs:201+` 已动态查符号，参数缺失/为零跳过，sysfs 优先，必要时用各自原语并回读；53361 的 `ek53361_post.sh` 原有这段流程，本版补认 `N`/`n` 为零值，避免把只读参数误判成失败。未修改这些引擎的清除原语；全链最终仍不增加模块装载/注册入口。
- **重建与可复现性**：`tools/rebuild-97935.sh`、`tools/rebuild-143204-honor.sh`（NDK r27b，android35 静态 aarch64）各连续两遍逐字节一致。新资产 `ek97935` 2,086,984 B / SHA-256 `642d184d5b37a03a4accd87edfb492d70483d7a6d158a89b2a4d7be3506e73da`；`uar-honor` 429,552 B / SHA-256 `96c5b28a3e31a520d12ffdadeea4e49241f8dd583b4380a432603849822519a5`。其余原生字节不变。
- **验收与边界**：新增 `TmpAndSigclearPolicyTest` 钉住目录回退/rmdir、Honor 与 97935 的清零位置/跳过分支/双回读/失败驻留，并更新资产哈希断言。全量离线测试与 APK 校验结果见 `CHANGELOG.md` 9.769。只做离线静态与单测，**未真机复测**；Honor 仍仅适用于 g160，99490 停用，长期六链完整验收仍 open。

## 33. 9.768 / versionCode 957：全链参数从 profile 动态消费，补齐 Honor、97935、53361 三处缺口

- **交付结论**：本版修正了 9.768 初批遗留的三项：Honor g160 引擎不再把符号地址/内核偏移写死为宏；97935 标定页可从导入镜像现场派生并保存本机档案；53361 的 fake inotify 析构符号由必填 profile 字段提供。六条链现均按其 profile 参数运行；只离线/静态验证，未真机复测 9.768。
- **Honor 143204 去硬编码**：`payload/src/ek143204-honor/profile.h` 新增 36 个字段；`profile.c` 为 `umh-61821` 将新增运行键设为齐全必填，并校验偏移、容量与对象几何。`hybrid_143466.h` 的 `H_SYM_*`、`H_*_OFF`、`FAKE_*` 与 `uar_61821.c` 的 fake 对象/喷洒选项字段全部改为 `honor_profile_runtime()->field`（只读 profile 字段）；`H_K480`、`H_MAXPAIRS`、`H_SPRAY_TARGET`、`H_SPRAY_THREADS`、`H_SPRAY_WARM_MS` 及 `SPRAY_PER_CPU/PRE_DRAIN/PRE_THREADS` 等是算法/调度常量，不是内核符号或布局，故保留在引擎内。官方 `ek143204-160d27909d27.json` 由 75 键增至 111 键（36 个新运行键），旧值未变；`EkHonorProfile.kt` 同步 111 键解析和几何门。`tools/rebuild-143204-honor.sh` NDK r27b 静态 strip 连编两遍相同：427,952 B，SHA-256 `4f701494007fb62d8944fcca998001f0d1ee74875a5e272cb90d3dabda39b46f`；只有 g160 用 Honor 引擎，其余 27 档仍用 legacy `uar`。该链仍有上游原始 Permissive 写入步骤，不能宣称全程 enforcing。
- **97935 现场标定**：新增 `Ek97935Calibrator.kt` 与 `Ek97935Profiles.kt`，由 `CalibrationModel` 使用已解析的 raw 内核镜像、BTF 与 kallsyms 调用 `derive()`，生成 `ek97935-g<token>.profile` 并保存至本机目录；支持 5.15 numeric 与 6.1+ pointer 两套 `hist_field` 模板，校验 8 个必要符号、HID/prepare_creds 首 BL 的允许目标返回地址、`ftrace_event_field`/`hist_field` 布局；仅在 5.15 无 BL 时允许精确 cred 请求大小 wildcard。`Ek97935Runner` 与 `ChainGate` 有 Context 时先读本机档案再回落随包 30 档；记录读取本机全符号表，没有则回退同目录随包符号表。`BootImage.extractBtf` 对仅缺截尾调试字符串的 BTF 零填充，节点/类型区不完整仍拒绝；标定器的 cred/uhid/hid/hist 结构大小直接取 BTF，不硬编码。新增真实镜像重放测试：raw2 的 6.12 gdf8 与 5.15 g6cd 经 `KallsymsFinder → BootImage → Btf → derive()`，将本机标记归一化后与随包档案逐项相等。98260 Runner 同样先读本机全符号表再回落随包。
- **53361 析构符号去硬编码**：`profile.rs` 新增必填 `do_ni_syscall_link` 并做非零/严格解析，`chain.rs` 用 `profile::get().do_ni_syscall_link.wrapping_add(slide)`，移除 `LINKED_DO_NI_SYSCALL`；`Ek53361Gen` 从 `__arm64_sys_ni_syscall` 生成该键，29 份随包档案全部回填（旧资料表缺失不伪造）。`cargo build --release --target aarch64-linux-android --offline` 两遍皆得 `EK-53361` 615,208 B / `579691f956aa77847ce0fb58be4c1c19c6f2ac3acc88225470860e7464042334`；同步资产、指纹、哈希清单与生成器测试。
- **99235 与 143204 别名**：`ek99235` 删除内建 g142/target 参数表，`profile.rs` 从空结构严格解析 58 个数值键 + 7 个地址键，`from_env` 缺 `CVE99235_PROFILE` 即失败；新资产 386,640 B / `afd57ec9d587ffa7eab70a0e62eb491ab983c2909ac1c3b2d5240cd58227f064`。真实 kallsyms 只导出 `__tracepoint_sys_exit`；`EkProfileForge` 仅对 `tracepoint_sys_exit` 做双下划线别名回退，其他缺符号不顶替，`CalibrationModel` 预检查用同一规则。新 Honor 引擎 `profile.c` 仍保留该键要求（官方 g160 有实值），执行主路径不读它；旧 legacy 引擎只作提权后只读诊断。
- **其余链核对**：98260 已是 18 键严格 profile（timer/cred/task 布局、分配站点由标定生成）；99491 已是 105 键 `TracefsProfile`（安全解析、cred 分配站点按镜像 BL 返回地址）；旧 143204 `uar` 已用自身 profile。本版未改这三类引擎字节；未发现本次三项外新的已证实硬编码缺口，但不把离线回归当作所有档真机验证。
- **验收**：全量离线 `./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL，107 套 / 481 tests / 0 failures / 0 errors / 15 skipped。五闸门过：`gen-sums` 254 行双份一致、`gen-ksu-stage --check` matches、注释嵌套 OK、Kotlin BALANCE OK、artifacts 8/8。`ExtractKit-9.768.apk` 41,646,678 B / SHA-256 `a19205ddc40edba5d5ef11126867f834fc7871579d60075dc5d9d69e3fe4cd27`，versionCode 957 / versionName 9.768 / minSdk31 / targetSdk35；apksigner v2 Verifies（Android Debug 证书 `aeb5e7cf…5c92`），zipalign `-P 4 4` 通过，ZIP 862 条 CRC 全好，256 个源 assets 逐字节一致（另 2 个 dexopt baseline）。未真机复测；99490 仍停用，六链长期完整验收仍 open。




## 32. 9.767 / versionCode 956：其他五链标定参数排查，修正 53361 两档锚点

- 对现役六链的标定器、随包档案和消费字段做交叉核对；99491 的 cred 分配站点问题已在 §31 修复。
- **53361 实测异常（本轮修复）**：以真实 raw2 镜像反汇编逐档核对 `cred_alloc_link`（`prepare_creds` 内到 cred 分配器的 BL 返址）与 `skbdata_link`（`sock_alloc_send_pskb` 内到 skb 分配器的 BL 返址）。`g893e848657cc` 旧档案将 cred 记成 BL 指令本身（`prepare_creds+0x1c`）且 skb 误用固定 `+0x78`（实际该位是 `finish_wait` 调用）；真实分配调用在 `sock_alloc_send_pskb+0x220` 返回 `+0x224`。`ga812a1946391` 旧档案两站点留 `0`（wildcard），真实 `prepare_creds+0x1c`→返址 `+0x20`、`sock_alloc_send_pskb+0x74`→返址 `+0x78`。分别修正为 g893：cred `0xffffffc0800e565c`、skb `0xffffffc080e09c44`；ga812：cred `0xffffffc08023870c`、skb `0xffffffc080139128`。修正值与运行时 `Ek53361Gen.dynAnchors` 在真实镜像上的扫描结果一致，不再让站点精确匹配失败或走 wildcard。
- **53361 未改项**：`cred_fsuid_off=0x34`/`cred_caps_off=0x44` 是 6.6 的 T/F 配对写布局（6.1 为 `0x2c`/`0x3c`），不是 BTF 的 uid 位置；`cred_uid_off` 仅历史元数据，现役 Rust/脚本不消费，故不把其中的异常值当运行参数改写。其余 27 档可读镜像的锚点均为正确 BL 返址。
- **98260**：30 档 profile 的 cred/timer/task 分配尺寸、偏移、layout 与标定器一致，标定器对 do_timer_create/copy_process/cred 的分配站点按真实 BTF、符号解析；未见同类的零占位或固定偏移漏配。**97935**：30 档标定器重放与随包档案逐字节一致，`scan_first_bl` 已按允许分配器集合扫描并保留 wildcard 语义；**99235**：真实镜像 BTF/kallsyms 重建的 layout 与抽查档案一致；**143204**：27 份 legacy 档案可静态读出的 BTF 字段均一致，g160 使用 Honor 官方档案，未改。以上为静态/离线审计，未新增真机证据。
- **测试与边界**：`Ek53361FallbackTest` 新增动态扫描测试（忽略更早的无关 BL、命中真实分配调用并返回 `pc+4`）及两档资产地址回归；三处旧资产注释同步。仅修改 53361 两份 profile 与测试/文档，不改引擎二进制；未真机复测。`ek53361_chain.sh` 仍保留其原有 enforcing/safegate 流程，本版不宣称该链支持全程 enforcing=1。


## 31. 9.766 / versionCode 955：99491 旧代际 cred 分配站点实值

- **根因**：`TracefsProfile.credSite` 只认 `prepare_creds` 的 BL 到 `kmem_cache_alloc_noprof`。23 档 6.1/6.6 真镜像没有 noprof 符号，直接 BL `kmem_cache_alloc`；标定因此回退到占位 0，而内核 `exp.c` 的 `trace_cred_ptr` 只在记录返回地址低 21 位等于 `cred_site_low21` 时接受分配，真机 g554 随即报 oracle capture failed。
- **修复**：解析器改为匹配 `kmem_cache_alloc_noprof`、`kmem_cache_alloc`、`kmem_cache_zalloc`、`__kmem_cache_alloc_node` 中已加载符号，仍取 `prepare_creds` 首个调用的返回地址低 21 位（遇 RET 停）。逐档从真实镜像反汇编核对 28 档：原 5 档 6.12 值一致保留，23 档 legacy 从 0 回填真实值，范围 230488..1683964，全部在 1..2^21-1；模板 JSON 的 0 仅作占位未改。23 份内置档案、`WacomBuiltin.ENTRIES` 的尺寸与 SHA-256、清单与指纹同步更新；原生引擎未改。
- **回归与边界**：`WacomCredSiteTest` 用合成 BL/RET 锁双分配器命名与停止条件；`WacomBuiltinTest` 按真实镜像逐档钉住 28 个站点；`WacomCalibTest` 对 g554 真镜像要求生成 `cred_site_low21=230488`。只离线静态核对与单测，未真机复测新 APK；99490 仍停用，六链长期完整验收仍 open。

## 30. 9.765 / versionCode 954：纯 CVE 展示、六链标定解析与真实可用性门禁

- **展示口径**：`GlassSheets.BackendSheet` 六个选项、`RunModel.backendOf` 与 `GlassSheets.chainDisplayName` 只输出纯 `CVE-2026-53361 / 99491 / 99235 / 143204 / 98260 / 97935`；机制说明留在副标题。`chainDisplayName` 同时修正为按 `CalibrationModel.CHAIN_NAMES` 的六链真实索引映射。实验场景 `ui-rust/src/scene.rs` 同步标题/文案并重新离线编出 `app/src/main/jniLibs/arm64-v8a/libextractkit_ui.so`（SHA-256 `10c30df94c5077719ed461ed003b055ea56bf8b0e6f68aafc20665ccc5ece67a`）；生产路径仍是 Kotlin Compose，未以实验场景冒充真机 UI 验证。
- **标定与可用性**：`CalibrationModel` 扩为六条纯 CVE 名称并新增 97935 判定：仅 `Ek97935Runner.profileFor(ChainKind.EK97935, release) != null` 为 `✓ 随包精确档案（30 档静态标定）`，其余明确不可跑；97935 不做本机 forge。143204 g160 在标定页只读官方随包档案并走 `Ek143204.honorProfile(ctx, release)`/`EkHonorProfile.parse` 严格校验，通过标 `✓ Honor 官方源档案（75 键，静态绑定）`，缺失/损坏标不可跑，绝不 forge/保存旧 42 键 legacy 档。`GlassMainActivity` 的适配标签由 `selectedChainKind` + `ChainGate.block` 实时决定，不可跑显示具体原因；`ChainGate` 的 g160 分支不再接受 legacy store。
- **来源与边界**：143204 g160 的 Honor 引擎、共享 finalizer 和其余链的原生字节保持 9.764，来源、静态 strip 重建与反向验证见第 29 节；本轮只改展示、标定解析、门禁与对应测试，不宣称新增真机证据。99490 仍停用，六链长期完整验收仍 open。
- **验收**：新增 `EkHonorProfileTest`，更新 `CalibrationModelTest`、`RunModelTest`、`Ek97935AdaptationTest`、`Ek98260KernelSheetTest`；五闸门全部通过（清单 254 行双份一致、`ksu_stage.h` matches、注释嵌套 OK、Kotlin 括号 BALANCE OK、指纹 8/8），Rust UI 离线重建 rc=0。`./gradlew --offline testDebugUnitTest assembleRelease` BUILD SUCCESSFUL：105 套 / 474 tests / 0 failures / 0 errors / 15 skipped。`ExtractKit-9.765.apk` 41,627,538 B / `6c05775484cbead434d5ce801367dd439cb940a767d7e2c19d27b08deeadce52`，aapt2 versionCode 954 / versionName 9.765 / targetSdk35，apksigner v2 Verifies（Android Debug 证书），zipalign `-P 4 4` 通过，ZIP 862 条 CRC 全好。仅离线与静态验证，未真机复测。


## 29. 9.764 / versionCode 953：143204 g160 以 Honor 完整 C 源接入统一收尾

- **上游与范围**：`zxcvbnm23333/CVE-2026-143204-honor-6.6.139-unprivileged`，commit `be6cbd9fc045bba0eb0d92e394dc38d92b7239ca`，GPL-2.0-only。六个完整可改源文件复制到 `payload/src/ek143204-honor/`：`uar_61821.c`、`race_61821.inc`、`hybrid_143466.c`、`hybrid_143466.h`、`profile.c`、`profile.h`；未随包上游 `umh_ksu_helper.c`。官方 g160 profile（77 行）保留完整必要字段，资产为 `payload/ek143204/profiles/ek143204-160d27909d27.json`。上游引擎地址和布局针对官方 `6.6.139-android15-8-g160d27909d27-abogki586174352-4k` 硬编码，未宣称覆盖其余 6.6 档；其余 27 档仍走旧 `uar`，`D:/boot` 其余 6.6 依赖旧引擎，不存在用单档代码盲跑全系列。
- **边界改造与人工审查**：`Ek143204.kt` 新增精确发行版判断，g160 选 `uar-honor` 并传 `EK143204_ENGINE=honor`；`ek143204_run.sh` 只对 honor 加 `--profile --hybrid`。逐行改造 `hybrid_143466.c`：删除 `h_launch_helper` 及私有 helper 默认路径、marker 与日志文件（`h_open_log` 变为空操作且不碰旧日志路径）；保留 Stage A UAF 对象及独立 keeper 进程，删除链内模块装载/helper 启动。`h_report_root_window` 实测 uid/euid=0 且 SELinux enforce 可读为 0 或 1 才打印 `[+] window verified: uid=0 euid=0 enforce=%c capeff=%s`；随后 `h_launch_finalizer` 只 `fork` + `execl("/system/bin/sh", "sh", fin)`，fin 来自 `EK_FINALIZE_SH`，设置 `EXTRACTKIT_SLIDE`，父进程 `PARKED` 驻留保已回收对象。装载、注册、恢复由共享 `ek_finalize.sh`/装载器/管理器负责。日志带时间戳的 `PARK reason=`/`FINALIZER_*` 由链脚本识别；`EK143204_RESULT=` 终结行使 Runner 立即停读且不终止 uid0 驻留父引擎，最终成功按 `RunModel.settleOnModule` 的模块存活 OR `[+] ksu ready` 口径。
- **重建与可复现性**：`tools/rebuild-143204-honor.sh` 使用 NDK r27b `aarch64-linux-android35-clang.cmd -O2 -std=gnu11 -static -s -ffunction-sections -fdata-sections -Wl,--gc-sections -pthread -ldl`。中途发现动态草稿 152,768 B 依赖动态链接器，已作废；正确产物为静态 `ET_EXEC`/AArch64、无 PT_INTERP/动态段，`uar-honor` 425,360 B / `ff498406f5ae6169eba6d9ed82f13a7d08f9196a83806f93d80b0c3609027c68`，连续重建逐字节一致且与资产一致，无私有 `helper-marker.txt` 字符串。旧 `uar` 保留用于其他档。
- **核对与门禁**：`Ek143204Test` 更新旧脚本无 `kill -9` 断言，新增对静态 ELF、大小/哈希、HYB_START/CRED_ALL_OK、window 行、共享 finalizer、无 helper/私有日志、六源文件齐全、旧/新表项计数（2 上游+26 生成）、资产总量上限 850 KB 的回归；专项通过。指纹新增 `uar-honor`，`gen-sums` 生成并核对 254 行双份清单，`check-artifacts` 核对 8 项。
- **C 化核对结论**：漏洞引擎 C 为 98260/143204/97935/99491，Rust 为 53361/99235（完整可改、可离线重建，不因语言重写）；编排仍是各链 shell 脚本与共享 finalizer/KSU stage 纯文本，管理器/装载器为预编译资产。9.763 只把 98260 公共脚本并入链脚本，减少一个设备侧文件，未改变任何原语或边界；不宣称全仓已 C 化。
- **未验证与保留风险**：无 HONOR PTP-AN10 真机，hybrid 时序、硬编码布局/符号、Stage B 内仍硬清 SELinux 的步骤、独立 keeper 保活、统一 finalizer 的装载注册均仅离线/静态验证；其最终门接受 enforce=0/1 不等于原语全程 enforcing。当前未把 Honor 引擎扩到其他 6.6 档，99490 仍停用，长期全量真机验收仍开放。

> **当前交付口径见第 28 节（9.762）**：统一收尾和 98260/53361/143204/97935 的最终窗口门接受 uid=euid=0 且 enforce 为可读的 0/1；**不代表这些引擎已完全摆脱 Permissive**。98260 fake stage 写 selinux_state、143204 stage B 写 selinux_state 并回读 enforce=0、97935 首写清 selinux_state 仍为自身原语硬步骤，未做真机全程 enforcing 验证。四仓库审查未引入不支持 boot 的新链；99490 仍停用。

> **当前交付口径见第 27 节（9.761）**：真机日志 215601 显示 97935 已提权、kopatch 已成功装入 kernelsu 模块，却因 ksud 无 appid 绑定文案而误报失败。按架构最终判据（实时 `/proc/modules` 模块存活 OR 本轮 `[+] ksu ready`）修正：统一 finalizer 保留绑定证据作诊断，模块存活即为验收收据；统一 finalizer 不再要求 Permissive，uid=0 仍是唯一提权硬门槛，因此以 enforcing=1 交接的链路不会被 finalizer 拒绝；该放宽仅属统一收尾层，现役六条链的引擎仍各自按原流程打开/回读 Permissive 窗口（本次未改引擎）。97935 Runner 见到终结行即停读，不等驻留引擎继承的管道 EOF。

> **当前交付口径见第 26 节（9.760）**：修复 EK-97935 在引擎提权成功后由父 shell 探活权限导致的假失败；不改提权引擎、档案与统一 finalizer 边界。界面最终成功按现架构认实时 `/proc/modules` 存在管理器模块或本轮日志命中 `[+] ksu ready`，两项之一即可；链脚本的精确收据是链内强校验与诊断，不覆盖这两项正向证据。97935 全 30 档独立档案与生产 UI 见第 25 节。真机复测待做，99490 仍停用。
>
> **9.755 口径见第 21 节**：99491 档案按上游 105 键重标定 28 档并加强缓存契约；C 引擎仍为 9.754 已恢复的完整上游 tracefs。g554 真机 9.754 到 uid/euid=0 + permissive，但管理器绑定验证未完成；其余档未逐机复测。

> 以下第 1–7 节是 9.740/9.741 的六项资产与五链边界审计记录；第 9 节所记 9.742 恢复 9.693 加固已被 9.743 撤回，最新 99491 口径见文末第 10 节。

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
| `payload/ek99235/ek99235` | 389,200 | `3fb27423b5b247158468a7aedf0a491d62c4accaf57afb30002170470f167bb0` | `payload/src/ek99235`（main + profile + 自有泄漏模块） |
| `payload/ek99491tracefs/ek99491tracefs-6.6` | 102,392 | `882b6d4cfc02140b18404b5bf3c5efc794d0d262cb8399b6baebd706c79fb2ad` | `payload/src/ek99491` exp.c + handoff.c；fanxiaochao 上游 + 原生 sigclear/外部 finalizer，9.693 额外加固已删；NDK r29 API24 动态 PIE strip，双次一致 |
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

## 9. 9.742 / versionCode 931：99491 恢复 9.693 的运行时加固

- **对照证据**：9.693 APK 的 99491 资产为用户报告可跑通的版本（131,776 B，SHA-256 `862425225847c065e9d399c50751195c12acf69ef5ae3d25e3d808839ca03d39`），来自 `refdata/ek-final/src` 的强化源，按 NDK r29 / API24 动态 PIE 可逐字节复现。9.741 的资产为 377,200 B NDK r27b/android35 静态链接受统一 finalizer 改造的版本，缺少旧 9.444/9.529 运行时加固。9.693 与 9.741 的 g082 JSON 逐字段一致；BTF 核对 uhid_device、input_dev、input_handle、input_handler 大小与几何字段也一致，未发现内置 profile 偏移回归。
- **本轮源码修复**：`payload/src/ek99491/exp.c`、`profile.h` 恢复 `sym_uhid_worker_alt` 可选字段与严格解析、`self_cell_diag` 自愈诊断、KSU 等待路径对 `outq[0]`/`outq[1]` 的 `uchain_re` disarm（防继承 uhid fd 在 release 时误 kfree 已回收的 2 kB slot）、`worker.func` 页内偏移与 primary/alternate 校验、slide 64 KiB 对齐硬校验和 2 MiB 软警告。保留 9.732 删旧 `ko_syms_check` 预检、9.740 只从全表/ `/proc/kallsyms` 取址的原生 sigclear、uid=0 + Permissive 后 fork/wait 外部 `EK_FINALIZE_SH`。未恢复旧 inline KSU loader，也未放宽统一装载/注册边界。
- **重建**：新增 `tools/rebuild-99491.sh`。NDK r29 `aarch64-linux-android24-clang.cmd`，flags `-O2 -g -Wall -Wextra -Wno-unused-parameter -fPIE -fstack-protector-strong` 分别编译 `exp.c`、`handoff.c`，`-pie` 链接 `libdl.so`/`libc.so`，`llvm-strip -s`。脚本自动双次构建并拒绝不一致产物；实测两次逐字节一致，104,472 B，SHA-256 `6e37870db95aae0ce1399acdec09b7fe3e30d8d27c4c3d62ab2725bc0a7ab8dc`。`llvm-readelf` 为 ET_DYN、entry 0x7cf4、NEEDED libdl.so/libc.so；字符串含统一 finalizer 与恢复的防护/诊断标记，不含 `finit_module` 或旧 `ko_syms_check`。
- **9.742 复验**：`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL（1m 23s）；102 套 / 454 tests / 0 failures / 0 errors / 15 skipped。五道静态闸门通过（194 行、stage 生成一致、注释嵌套、Kotlin 平衡、六项指纹）。`ExtractKit-9.742.apk`：40,352,215 B，SHA-256 `2d703c98735c21bb6159a61f87a157bb02c05eb95cd30c0ea07c7cd052c45c99`，`com.extractkit.app` versionCode 931 / versionName 9.742 / targetSdk 35，apksigner v2 验证 true（Debug 证书 SHA-256 `aeb5e7cff1c8e2bc6812b2324ab13ff87379222a9b00c96c3022789ccde55c92`）。APK 共 802 条目，31 份 `.ksyms`、0 份 `.ksg`；196 个源 assets 与包内逐字节一致，六项原生指纹一致；包内 99491 为上述新 104,472 B / `6e3787…`。
- **实机边界**：未连接设备，本轮为源码对照、双次重建与离线验证；真机复测仍待安装 9.742 日志确认。99235 在 g082 的问题与 g554 的 `ksud register_only` rc16 是独立问题，本轮未改动其代码。


## 10. 9.743 / versionCode 932：99491 按 fanxiaochao 上游还原，仅留自清与外部交接

- **源码**：`payload/src/ek99491/exp.c` 6,130 行 / 224,853 B，SHA-256 `fad2f9f840d9d0eb5bd8bd57cbee6eb0f2ae5649276e853ad3e096a79fbcd5e8`；`profile.h` 与 `upstream/fanxiaochao-99491/src/profile.h` 逐字节一致（SHA-256 `38c4d1691cde62b941af23a8fcf6a56fa238b22734e8b5375f7e356495a7c747`）。保留除 `ko_syms_check` 预检声明/调用外的上游代码；相对上游只加原生 `self_clear_sig_enforce`（全表或 `/proc/kallsyms` 取址、uinput 读改写、参数回读）、普通/ksu 路径在 uid0+Permissive 后的外部唯一 finalizer `fork/exec`，以及移除旧 inline loader。删除 9.742 的 `self_cell_diag`、`sym_uhid_worker_alt`/`SYM_UHID_WORKER_ALT`、worker 页内偏移/64 KiB 校验和额外 disarm 诊断；上游自带普通 `outq_read` 与 `outq disarmed` 保留。
- **重编**：`NDK=D:/deepseek work/toolchain/android-ndk-r29 bash tools/rebuild-99491.sh` 双遍一致，产物 102,392 B / `882b6d4cfc02140b18404b5bf3c5efc794d0d262cb8399b6baebd706c79fb2ad`。新增 `PayloadChainRegressionTest.wacomPayloadKeepsOnlyNativeSigclearAndExternalFinalizerOverUpstream` 固定大小/哈希、profile.h 上游字节一致、三处额外标记缺席、原生 SIGCLEAR=off_primitive 与外部 EK_FINALIZE_SH 存在且无 finit_module。
- **woshigenm 对照**：`https://github.com/woshigenm/CVE-2026-99491` 为 5.15.178 单目标硬编码分支（exp.c 1,737 行 / 35 函数、固定地址与偏移），自带 inline KernelSU（ksu_boot.c / ko_patch.c / finit_module），无 sig_enforce 清零；与当前 fanxiaochao 通用多 profile 引擎不同基线（源码序列匹配率 16.78%、共同行 660；差异文件 `analysis/woshigenm-99491-upstream/woshigenm-vs-current.diff`）。本版“只留两处”以 fanxiaochao 为上游，不能称作 woshigenm+两处。
- **验证**：本轮离线定向 `PayloadChainRegressionTest` BUILD SUCCESSFUL（17s）；五道静态闸门通过（194 行资产清单一致、六指纹一致、stage 单源一致、注释嵌套、Kotlin 平衡）。全量单测/Release/APK 的最终结果在下文交付记录或对应构建回执。真机未连接，9.743 运行结果未验。
## 11. 9.744 / versionCode 933：99491 改用 Aoki-Shinshi direct vals UAF + tracefs AVC 路线

- **源码与归属**：参考 [Aoki-Shinshi/CVE-2026-99491](https://github.com/Aoki-Shinshi/CVE-2026-99491)（GPL，本地审计副本 HEAD `77c54bf364dbcb4020122e728462d13d3273db07`），当前可改完整源为仓库 `payload/src/ek99491/exp.c`，不再依赖已删的 fanxiaochao `profile.h`、`ko_patch.c`、`ksu_boot.c`、`handoff.c` 或 `parked.h`。保留 GPL 归属与修改说明。
- **提权窗口**：先经 Wacom 描述符 OOB 读 `uhid.worker.func`，要求 slide 非零、2 MiB 对齐、地址 canonical；在 tracefs 挂载的隔离窗口捕获子进程 exec 的 cred 与 SELinux 新 AVC 节点；销毁兄弟 touch `input_dev` 并 reclaim 成假对象，使 `input_event` 写到目标；脚本先完成真实 uid/euid 置零、有效能力与 bounding set 恢复，再用 tracefs 仅对本次隔离窗口唯一新 AVC 节点授予 permissive。
- **删除越界装载与破坏性旁路**：删除 Aoki 原版 inline KernelSU、`module_grant` 在 Enforcing 下放行模块、`selinux_state-7` 盲写、`module_blacklist` 清零、旧 `go.flag`/`ksu.cfg`/proof 证明文件与日志轮询；这些不再参与成功判定。
- **推进与交接条件**：子进程需实测 `uid==0 && euid==0`、`CapEff==CapBnd==0x0005000e0005000e`、`CapAmb==0`、SELinux `enforce==0` 才 `execl` 外部 `$EXTRACTKIT_FINALIZE_SH`。父进程只有自己验证 euid/ruid=0、AVC 后 `enforce_now()==0`、`sig_enforce` 清零回读成功、子进程退出 `WIFEXITED && status==0`，才释放 spray 并输出 `[+] ksu ready` 和返回 0。
- **统一 finalizer**：继续使用唯一 `ek_finalize.sh`：前置 uid0+Permissive，只允许统一 ek-loader/extractko 装载，注册管理器并核对唯一 `EK_STAGE_REGISTERED` 证据，再恢复 enforcing；没有 99491 inline finit_module，也未推送或调用 EK-53361。
- **99491 自有 sigclear**：先试 sysfs；否则只从 `EXTRACTKIT_SYMS` 全表给地址加一次 slide，或从已重定位 `/proc/kallsyms` 直接取址，不读任何链路 profile。只认精确 `sig_enforce`，要求 8 字节对齐、下一符号在安全跨度（允许零大小 `__key` marker）；缺符号跳过，表冲突或邻接不安全拒绝写。使用 Aoki 固定 8 字节 SYN 零写并回读 sysfs；不宣称保留高位读改写，写入限已校验边界。
- **profile 适配**：`payload/src/ek99491/exp.c` 可直接解析随包 Wacom JSON，映射绝对 cred 字段到固定 `vals` UAF 写位置；KMI 推导 input_dev sw 与 kaslr 索引（6.18 用 2286、6.12 用 448+2288、其他用 464+2288）。随包 18 份 JSON 按 Aoki 档案补齐可选 `avc_site_low21`、`blob_site_low21`、`trace_layout`，未知/零 site 不筛 trace；JSON 中的 `sig_enforce` 字段被忽略，不清零地址由 profile 决定。
- **重建**：`NDK='D:/deepseek work/toolchain/android-ndk-r29' bash tools/rebuild-99491.sh`，API24 动态 PIE、strip、双遍逐字节一致：`exp.c` 单文件，41,728 B，SHA-256 `936e2c17a10fd0c13fbe39b8c9d31a9d71d7ab0778df0491e19dac7cf5b20dba`。资产、目录常量、指纹、失败标记及回归测试同步。
- **验证边界**：Aoki 原仓 32 份档案只有 g142 标 verified-local；g812 标 verified-device 但 site=0，其余是静态字段；本轮完成源码逐行审查、双次重建、定向回归和离线全量构建核验，但无设备连接，不能宣称任何目标真机通过。每次 direct UAF 写本质上有概率 panic；不保证命中，不隐藏失败。
- **未变项**：其他五条启用链仍按各自原生 sigclear 与统一外部 finalizer；已退役的 99490 保持停用。

## 12. 9.745 / versionCode 934：99491 真实镜像标定与无猜测解析

- **目标**：把 99491 从「随包少量静态档案 + 按 KMI 猜其他 release 的偏移」改为「每个 release 使用自身 boot 镜像提取并校验的值」。本版不改变提权原语、窗口停止条件、全表/proc sigclear 回读门禁和唯一外部 finalizer；99490 仍停用。
- **提取证据**：`analysis/boot-adapt-20261221/extract_aoki_offsets.py` 对 28 个 boot 6.x 的 raw2 Image 逐个解析 BTF、符号与 capstone 反汇编，结果在 `analysis/boot-adapt-20261221/aoki_out/{_manifest.json,_pin.json,<release>.json}`；`_pin.json` 固定随包资产大小与 SHA-256。已知 Aoki 地址点（g142 cred 0x1935e4/blob 0x9449c/avc 0xf0958、g082 cred 0x64f08/blob 0xb392c/avc 0xc8ba4 等）与反汇编相符。
- **标定器改动**：`app/src/main/kotlin/com/extractkit/app/WacomCalib.kt` 新增 `allocSiteIn` / `avcAllocSite`，并按 BTF `uhid_device.input_buf`、`uhid_event.u`、`uhid_input2_req.data` 计算输入缓冲与 KASLR 索引；`avcAllocSite` 要求 ADRP 页基址与 cachep 页一致、后续 LDR X 的字节位移等于 `imm12 << 3` 且基址寄存器 `Rn==rd`，再记录随后的 BL 返回地址低 21 位。validate 检查 `avc_req` 1..256、`lsm_blob_req_min` 1..4096、max≥min、两个 site 1..0x1FFFFF、`trace_layout` 仅 0/618、索引一致。`WacomBuiltin` 为 28 条带 release、资产名、size、sha256 的固定表。
- **载荷改动**：`payload/src/ek99491/exp.c` 的 `kp_json_numeric` 接收 `input_dev_sw_off`、`input_dev_kaslr_idx`、`lsm_blob_req_min/max`、`avc_req`，`sym_selinux_avc` 直接采用真实符号地址；`load_profile_json` 删除按 release 前缀估计偏移/索引/尺寸/布局和 `selinux_state-0x1820` 的旧分支，要求所有真实字段存在且合法，否则停止该链。未加入任何装载、注册、改写 SELinux 状态值或绕过唯一 finalizer 的路径。
- **资产与重建**：`tools/rebuild-99491.sh` 仅链接 `exp.c`，NDK r29 API24 动态 PIE strip 构建两遍比较后安装；结果 42,544 B，SHA-256 `bd51cfc264f95f18bcfdbf2d995cf9a7da307913fa37767b30ecbb7340d357fa`。`PayloadCatalog`、`PayloadChainRegressionTest`、`fingerprint.json`、`SHA256SUMS.txt` 已同步；删除 99491 旧 g19a 孤儿符号表，保留 g19a 在共用 53361/99235 档案与 `.ksyms` 中的合法用途。
- **验证边界**：离线单测覆盖标定推导、28 档符号/哈希一致、载荷标记与命令；真实 boot 镜像派生是静态/离线证据，不是设备运行证据。无真机连接，未验证实机提升或注册。
- **9.745 交付校验**：五道静态闸门通过（214 行清单、六指纹含 99491 的 42,544 B/new SHA、stage 单源、注释嵌套、Kotlin 平衡）；离线全量测试 102 套 / 455 tests / 0 failures / 0 errors / 15 skipped；Release `ExtractKit-9.745.apk` 40,402,778 B、SHA-256 `b156489216b3a497ad419905bd1d99743175152cb6798215e4955605a2fa66b6`，versionCode 934 / versionName 9.745，v2 签名 true；包内 28 份 profile、28 份符号表、216 个源 assets 逐字节一致。
## 13. 9.747 / versionCode 936：旧标定缓存失效与 143204 正词法

- **9.746 真机故障复现路径**：日志 extract-20261224-122315.log 中 g554.118 的载荷已过大小/哈希门禁（42,544 B / bd51cfc2…57fa），但持久化 wacom.profile 为 3,188 B / 03af2a66…c71。它来自旧模板，同 release 却缺 9.745 起必填的 Aoki 字段，C 端 load_profile_json 第一阶段拒绝：invalid ExtractKit JSON profile。原 Store 只比较 release 就优先于内置档案，是错误选源，不是载荷哈希错误。

- **99491 缓存与落盘门禁**：WacomCalibStore.usableProfile 要求 key 集与 C 必填字段、release 精确同 build（RelMatch.same）、UTF-8 往返一致、UTF-8 总长 ≤32,766 B、WacomCalib.validate 为空；save 仅在可用时落盘，bytesFor 不返回旧/坏缓存，entries 同样过滤。WacomCalib.validate 同步 C 缓冲区契约：键 ≤95 B、已解码字符串 ≤127 B、无重复、无转义、无控制字符、裸数值只能为十进制或 0x 十六进制整词；检查 input_dev 必需偏移、cred 能力位图末尾不越过 cred_req、sym_selinux_avc 严格大于 0xffff000000000000、两个 sym 要求高 16 位为 0xffff。内置 g554 档案现为 3,439 B / 4adad37e…aa9，Store 过滤旧缓存后自动回退该档。

- **符号表**：WacomSyms.validate 与 C ko_patch 的 validate_syms_header 对齐，强制 format=1、精确 kernel_release、正 symbol_count 且等于数据行、唯一符号名、非零十六进制地址、行长 ≤510 B；Store 只在验证通过时保存或返回缓存，ExtractEngine.deployProfile 对最终下发 JSON 再做一次完整验证，so 名须通过路径字符规则且 ≤127 B。

- **143204 实际问题与修复**：EkProfileForge.hexOrDec 返回 signed Long，forge143204 原先原样输出 heap_va_min/max 的负数，而 C pj_apply_num 对任何负号开头 token 返回 bad number。现在只在渲染层把负数写成带引号 0x 十六进制（如 `0xffffff8000000000`、`0xffffffc000000000`），结构推导仍保留有符号几何值供校验。新增回归由真实 g17aaa32 BTF 推导布局并断言 JSON 使用带引号正 token，无未加引号的负数。

- **143204 缓存门禁**：Ek143204Store.usableProfile 只接受当前生成器的 44 行扁平 JSON（42 键：38 数值 +4 字符串），验证无重复、完整键集、format=1、release 全串匹配、CVE/架构/标签、32 位无符号与 64 位数值词法；旧的 `: -549755813888` 堆地址、缺键、错 release 均不返回；save/bytesFor/entries 一致过滤。当前生成器输出先通过门禁；C 端最终仍执行完整几何与 profile 解析，不把缓存门禁当作放宽 C 校验。

- **最终离线验证（9.747 最终构建）**：五闸门通过（gen-sums 214 行两份一致；ksu_stage.h 与单源脚本一致；注释嵌套 OK；Kotlin 括号/引号平衡 OK；artifacts 六项指纹一致）。`./gradlew --offline testDebugUnitTest assembleRelease` BUILD SUCCESSFUL（1m 15s）；102 测试套件 / 460 tests / 0 failures / 0 errors / 15 skipped（比 9.746 的 455 增加 5 条门禁/正词法回归）。根目录 ExtractKit-9.747.apk：40,402,778 B，SHA-256 `f1c7194b6f4f0fde568ff43184d31d1c1573559409de4e966f1ece4d782837b2`；aapt2 package com.extractkit.app versionCode 936 versionName 9.747 compile/targetSdk 35；apksigner v2 Verifies；ZIP 822 条目 CRC 全通过，216 个源 assets 全部逐字节与 APK 一致，31 份 .ksyms / 0 份 .ksg；包内 99491 二进制 42,544 B / bd51…57fa，28 份 profile 与 28 份符号表，g554 内置档案 3,439 B / 4adad37e…aa9。

- **边界**：无真机连接，以上是源码、契约回归、离线构建和 APK 自检；真机加载仍需设备复测。99490 仍因随包 credload 在装载模块前未达到 uid=0 + Permissive 而停用；其他链既有人工审查记录与历史真机日志不因本版自动变为全链实测通过。

## 14. 9.748 / versionCode 937：99491 Wacom 泄漏描述符接受完整 signed 32 位

- **真机故障（9.747 日志 extract-20261224-125905.log，g554.118）**：档案解析成功，泄漏锚点创建成功；worker.func 的候选索引 2288/2286/2290/2284/2292 各试两次，全部 read=no lo=0 hi=0，随后 `[-] KASLR leak failed`，链在提权前停于 extract_wacom。相同机制的 report_wait 自指诊断读到 0x1ce412c8 成功，说明不是 UHID 创建或 evdev 整体失效。

- **根因证据**：`analysis/boot-adapt-20261221/raw2/6.6.118-android15-8-g554929766a0d-abogki544555896-4k.Image` 反汇编：wacom_wac_event 入口读取 field->logical_minimum（+0x48）与 logical_maximum（+0x4c，均 s32），以 signed 比较拒绝区间外值；ToolSerial 写入 serial 在 wacom_wac_pen_event，随后 wacom_wac_report 仅在 serial 非零时发 EV_MSC/MSC_SERIAL。原 gen_rdesc 的 ToolSerial Logical Minimum=0、Maximum=0x7fffffff，而该内核链接基址 0xffffffc080000000 使 worker.func 低字 0x80eaf028（bit31=1）与高字 0xffffffc0 均为负，进了范围检查就被丢弃；诊断只读低地址堆指针 0x1ce412c8（正数），所以成功。

- **修改**：`payload/src/ek99491/exp.c:749` 的 `gen_rdesc` 将 ToolSerial 前的 0x15 00 改为四字节 Logical Minimum 0x17 00 00 00 80（INT32_MIN），保留 0x27 ff ff ff 7f（INT32_MAX）、Report Size 32、Usage/ReportID/索引公式及 leak_read/anchor 流程。未修改任何装载、注册、提权写原语或收尾边界；未动其它链及 upstream。新增 `PayloadChainRegressionTest.tracefsLeakDescriptorAcceptsSignedNegativeWords` 锁定新范围并拒绝旧模板。

- **重建与资产**：NDK r29 / API24 动态 PIE strip `tools/rebuild-99491.sh` 两遍逐字节一致；资产 42,544 B，SHA-256 `c606beac2e6cfe0f03adfe11c15c60352def6917d2e56d7b4ac73b2add8be8e9`（原 bd51cfc2…57fa）。二进制内新描述符片段 0x17 00 00 00 80 27 ff ff ff 7f 75 20 出现 1 次、旧片段 0 次；PayloadCatalog、ExtractEngine 常量（大小仍 42544）、回归测试、fingerprint.json、PROVENANCE、两份 SHA256SUMS 与文档同步。

- **最终离线验证（9.748）**：五闸门全部通过（gen-sums 214 行两份一致；ksu_stage.h 与单源脚本一致；comment-nesting OK；Kotlin BALANCE OK；artifacts 六项指纹一致）。`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL（1m 4s）；102 套 / 461 tests / 0 failures / 0 errors / 15 skipped。根目录 `ExtractKit-9.748.apk` 40,402,782 B，SHA-256 `98c5029be0d8e0d76d5eaf1b68528a92fa5a0de0807e6941f7df8f2f0d25c089`；aapt2 package com.extractkit.app versionCode 937 versionName 9.748 compile/targetSdk 35；apksigner v2 Verifies（Android Debug 证书 aeb5e7cf…5c92）；ZIP 822 条目 CRC 全通过，216 个源 assets 逐字节与包内一致，31 .ksyms / 0 .ksg，28 份 profile + 28 份符号表，g554 内置档案仍 3,439 B / 4adad37e…aa9。

- **边界**：无真机连接。根因由已提供日志与 g554 真实镜像反汇编确认；修复后的实机 KASLR 读数、后续 UAF 提权、窗口与唯一 finalizer 的成功率尚未实测。99490 继续停用；其它链的既有审计边界不因本版变化。

## 15. 9.749 · 99491 的 31 位符号剥离 KASLR 泄漏

- 证据：9.748 真机 `extract-20261224-132723.log` 中 g554.118 的低地址自指返回可读，`worker.func` 低字仍 `read=no`。反汇编 g554 的 `wacom_wac_pen_event`：Report Size 32 直接保留负低字；16/8 位硬掩码低半；其它位宽走第 size-1 位的符号扩展并清目标符号位。Report Size 31 令原本为负的低字以非负 `MSC_SERIAL` 发射，同时保留原始位 0..30。
- 修复：`payload/src/ek99491/exp.c` 的 `gen_rdesc` 使用 `0x75, 0x1f`；KASLR 读取保留高字，枚举缺失的 2 GiB 倍数，要求运行地址低 31 位等于低位读数、高 32 位等于高位读数、2 MiB 对齐且规范高 16 位全 1。只改泄漏路径，未改提权、外部唯一 finalizer 或装载注册边界。
- 重建：NDK r29 / API24 动态 PIE strip 两遍逐字节一致；42,816 B / `5ec9071c8d061f8b52120760106875aa0aebf5f26d250efcef2a9389d8c963d9`。已同步 PayloadCatalog、ExtractEngine 的 WACOM_SIZE、指纹、两份 SHA256SUMS、重建脚本和回归断言。
- 离线验证：102 套 / 461 tests / 0 failures / 0 errors / 15 skipped；五闸门通过（214 行双份一致、ksu_stage、comment-nesting、Kotlin BALANCE、artifacts 6 项一致）。发布 APK 40,402,882 B / `15e0aac310b4b04c18be138a7c4f75055ab94311dd5ddf35dfd5b30016e115c8`；真机未连接，实机提权未验，99490 仍停用。

## 16. 9.750 · 恢复32位泄漏并移植上游重试

- 9.749 真机 `extract-20261224-141157.log`：推送 42,816 B/`5ec907…` 正确，但 idx2288/2286/2290/2284/2292 全 `read=no`，self 也 unavailable。31 位 Report Size 是唯一改动，判定为回归并撤回。
- 对照上游 `upstream/fanxiaochao-99491/src/exp.c`：`anchor_create` 最多3次，`leak_word` 最多4个新锚点且每锚点最多3次 `leak_read`；按 `EVIOCGPHYS` 的 phys 精确匹配节点。此前移植版只读一次、按节点名差集识别且无读重试，瞬时失败被误报为内存零字。
- 约束修正：上游泄漏 README 明确 arm64 KASLR slide 低位取自镜像物理放置，不保证2 MiB对齐；删除该验收。保留 signed32 范围兼容高/低字为负，直接组装两个原始32位字；拒绝低地址堆指针、非canonical或 slide 不在 [0,256 GiB) 的读数。
- 重建43,432 B / `3776d79d0e0a162c8998e278232227eb4311bc4a762c37379c4cd2c1b0fb60b6`，双遍NDK r29一致。102套461tests全部无失败、0 errors、15 skipped；五闸门通过；发布APK 40,403,202 B / `febdf6eae23da607b9c29bbe3ed3e0355cf91edbc60b56fc194edf8a92f398d4`。仅离线与静态验证，缺失真机本轮读数；第15节31位修复声明作废。

## 17. 9.751 / versionCode 940：stage 私有目录回退与真实诊断

- 真机 `extract-20261224-142328.log`（g554）显示 KASLR 已恢复，payload 报告 uid/euid=0、窗口 permissive；唯一 finalizer 在 resolve 报 `[ksu] cannot create private work dir`，回滚后 `why=no_ksud rc=6`。9.751 将 `ksu_stage.sh` 改为 `mktemp -d` 优先，失败时 `/dev/urandom` 8 B hex nonce + `(umask 077; mkdir)` 原子排他目录 + `chmod 700`，由 EXIT trap 回收；`payload/src/ksu_stage.h` 由单源重新生成。未改提权、装载、注册或恢复边界。
- 9.751 离线 102 套 / 461 tests 无失败、0 errors、15 skipped；交付 `ExtractKit-9.751.apk` 40,403,414 B / `60d006d3b5eef80ebedb686bbd4233789940b5b621cfd55f0231901c08408e11`。真机 `extract-20261224-143117.log` 中该回退仍失败于 mkdir（`rc=6`），不能把 9.751 当作真机已修。

## 18. 9.752 / versionCode 941：exec 能力四集合与六系档案边界

- **真机证据**：`extract-20261224-143117.log` 的 g554 仍读出 `worker.func=0xffffffe3b0eaf028`、slide `0x2330000000`，payload 报告 uid/euid=0、窗口 permissive，但 stage mkdir 仍失败并 `why=no_ksud rc=6` 回滚；旧载荷没有打印 exec 后四个能力集合，不能从该日志断言具体缺了哪一位。exec 保持能力是待真机复测的修复假设，不是已证实成功。
- **原生改动**：`payload/src/ek99491/exp.c` 新增 `arm_ambient_for_exec`（`capget` 核验预期 `permitted/effective`，把预期位并入 `inheritable`，`capset` 后回读，再逐位 `PR_CAP_AMBIENT_RAISE`）；父进程七处通用 cred 存储同步设置 permitted/effective/bset，最后存储覆盖并清 ambient；子进程 exec 前检查四个集合，不一致打印 `[-] exec capability boundary incomplete eff=… prm=… inh=… bnd=…` 并不交 finalizer。未引入装载、注册或模块路径。
- **通用边界**：C 的 JSON profile 解析与能力写路径由字段驱动，不按 g554/release 分支；`cred_cap_effective_off` 必须在 10..120，`cred_req` 必须容纳 ambient 与 bset+14 的完整写入。Kotlin `WacomCalib.validate` 下界从 3 改为 10，与 C 同步；仍拒绝缺字段、错指针、位图越界和旧缓存。
- **六系内置表矩阵**：随包 28 份 99491 档案全部 `WacomCalib.validate` 为空问题；逐条读取 `cred_cap_effective_off` 为 56 或 64、`cred_cap_bset_off=effective+8`、`cred_req` 为 176 或 184，核对 `effective-10/-6/-2/+2/+6`、`bset+2/+6` 七个八字节写入起点均非负且不越 `cred_req`，ambient=effective+16 被最后写入覆盖。`WacomBuiltinTest.everyEntryFitsTheGenericCapabilityLift` 统一为 `effective>=10 && cred_req>=effective+24`；`WacomCalibTest` 验证下标 3、9 被 Kotlin 拒绝。其他 release 仍须内置命中或标定通过同一门禁；没有证据宣称任意 6.x 内核无需标定均可运行。31 张完整符号表中仅 20 张有精确 `sig_enforce`，缺精确符号的 99491 档案依赖全表别名/`/proc`/sysfs 的运行时解析，无法确认为零或清除时中止，不伪造成功。
- **重建与发布**：NDK r29 / API24 动态 PIE strip 双遍逐字节一致，44,768 B / `3856d6048bdd83c97a4a84596b519b9351c9a1bd470b547cbd8763ddb11d8b8d`；PayloadCatalog、ExtractEngine、回归、重建脚本、指纹和两份 SHA256SUMS 同步。当前 `stage/ksu_stage.sh` 12,322 B / `b25d1a63f447aabcaf16b88b3dfe280b2876aee0428ced3ef9220dff703aaeda`，`ek_finalize.sh` 仍 9,631 B / `60cfd9fbe0dfec509773f807b22a3060eab9a63be93778df92c07cb3619b47b1`。离线全量 `testDebugUnitTest assembleRelease` BUILD SUCCESSFUL：102 套 / 462 tests / 0 failures / 0 errors / 15 skipped；五闸门通过（gen-sums 214 行两份一致、stage 单源一致、注释 OK、Kotlin BALANCE OK、artifacts 六项一致）。最终 `D:/deepseek work/extract-kit/ExtractKit-9.752.apk` 40,404,158 B / `4efd5c55770263e9193778c4ea64fc3a5c685b1739f4320f23dae544c9d5854c`；aapt2 `com.extractkit.app` 941 / 9.752 / targetSdk 35，arm64-v8a；apksigner v2 Verifies（Android Debug 证书 `aeb5e7cff1c8e2bc6812b2324ab13ff87379222a9b00c96c3022789ccde55c92`），zipalign rc=0，ZIP 822 条目 CRC 全通过。216 个源 assets 逐字节一致，另 2 个 dexopt 为构建生成；31 `.ksyms`、0 `.ksg`、28 profiles + 28 syms。无真机连接，99491 新载荷/143204/53361 等其他链实际运行和本轮最终 mkdir 成功未验；99490 仍停用。


## 19. 9.753 / versionCode 942：恢复完整上游 tracefs 引擎

- **用户新证据与选择**：用户否定 9.752 的私有 cred/caps 写入路径（反馈会 panic），明确要求完全按 Aoki-Shinshi 上游 tracefs 改造、删除本地相关源码；此前 9.750 真机 KASLR 与 9.751/9.752 uid/euid0 证据不等于 cred/caps 私有 writer 安全，历史路线由本节替换。
- **上游源码**：`payload/src/ek99491/exp.c` 已恢复 HEAD 版本 6,131 行（SHA-256 `2404be3b8f48965e2a3131f424e99996167825185618d8c522f4e11e4313e16d`），包含 `pchain_first`、`uchain_re`、`nt_write`、`oracle_free_alloc`、`run_tracefs`；链接上游 `ko_patch.c`、`ksu_boot.c`，删除本地 `handoff.c`。私有 `direct_uaf_write_ex`、`build_direct_uaf`、`arm_ambient_for_exec`、`g_pair_cred` 在源码和最终 ELF 均不存在；仅保留统一外部 finalizer 接口与共用完整符号表清理 sig_enforce 的边界。
- **宿主适配**：ExtractEngine 命令改 `--mode tracefs --ksu --syms <KSYMS> --profile <profile>` 并保留 pipefail/退出码；上游不读 EXTRACTKIT_SYMS，由 CLI 显式选表，再 setenv CVE99491_SYMS；共用 ksyms_lookup.h 按表命中加 slide一次、/proc 命中不再加。失败标记改成真实上游串；StageMap 增加 `parked (reboot required)` 识别，避免失败驻留等到超时。
- **档案验证**：恢复的上游 `profile_validate` 要求 87 个数值键、18 个字符串键；Python 对模板与全部 28 份内置 profile 核对均 114 键、必需键零缺失，9 个私有扩展键忽略。上游的 format/arch/cap/cred/input_dev/input_handle/spray/uhid 范围检查与 Kotlin validate 对齐，并定向跑过 PayloadChainRegressionTest/StageMapTest/WacomCalibTest/WacomBuiltinTest。
- **9.753 离线发布实测**：102 套 / 463 tests / 0 failures / 0 errors / 15 skipped；五闸门通过（214 行双份一致、ksu_stage.h matches、comment-nesting OK、Kotlin BALANCE OK、artifacts 6 项一致）。APK `ExtractKit-9.753.apk` 40,446,150 B / `103c832e5fba709ad917041079b567794607264077bf45bd935b2baf459f8271`，versionCode 942 / versionName 9.753，targetSdk 35，apksigner v2 通过，zipalign 通过，ZIP 822 条 CRC 无坏项，216 源 assets 全部逐字节一致。
- **构建**：NDK r29 / API24 动态 PIE `-O2 -g -Wall -Wextra -Wno-unused-parameter -fPIE -fstack-protector-strong` 分别编译三对象并 `-pie` 链接，strip 两遍逐字节一致；资产 131,704 B / `e9d6d715f0a4a8edf00e0e8941e9d68ac543b26500b9953fe3bcea7f771e3170`，WACOM_SIZE、PayloadCatalog、指纹、两份 SHA256SUMS 同步。无真机复测，不宣称已修实机结果；99490 仍停用，完整六链验收未完成。


## 20. 9.754 / versionCode 943：补齐 finalizer 环境变量接口

- **复核发现**：恢复后的 \`exp.c:4253\` wait 子进程读取 \`getenv("EK_FINALIZE_SH")\`，而 9.753 宿主 \`finEnv\` 只写 \`EXTRACTKIT_FINALIZE_SH\`。这不是可用的接口：即使上游已到 uid0+permissive，子进程也取不到脚本路径，最终只报 \`[-] ksu: finalizer missing\`。9.753 的离线测试只锁了源码 getenv 和二进制含名，没有验证宿主变量名，该发布作废。
- **9.754 修复**：ExtractEngine 的 finEnv 同时传 \`EK_FINALIZE_SH=/data/local/tmp/extract-kit/ek_finalize.sh\` 与旧名 \`EXTRACTKIT_FINALIZE_SH\`；上游 fork 的 \`sh fsh\` 与 K 报告格式（fixture 实测路径）不变。PayloadChainRegressionTest 新增断言要求宿主含有 \`" EK_FINALIZE_SH=/data/local/tmp/extract-kit/ek_finalize.sh" +\`。已核对 \`exp.c\` 用 unbuffered stdout，\`slide = 0x…\` 会经 tee 即时落盘供 finalizer 提取；\`EXTRACTKIT_SYMS\` 与 CLI \`--syms\` 均为完整共用表，脚本输出的精确 \`EK_FINALIZE=OK mode=… mgr=… enforce=1 registered=verified\` 与宿主 finLine 一致。
- **清理**：删除 \`payload/src/ek99491/ek99491tracefs\` 旧 ELF（129,176 B，c4d74f5 遗留，非三对象构建输入、无引用）；\`handoff.c\` 与私有 direct-vals/ambient writer 在工作树已不存在，\`exp.c\` 6131 行仍与上游恢复版本逐字节哈希一致。保留上游 \`poc.c\` 辅助源（不参与 ELF 链接，非私有代码）。
- **原生与发布**：99491 载荷未变，131,704 B / \`e9d6d715f0a4a8edf00e0e8941e9d68ac543b26500b9953fe3bcea7f771e3170\`；发布 APK：ExtractKit-9.754.apk，40,446,146 B，SHA-256 002cf352b709dcb0e47b0689f3465d7a1e0272499133cfb8234f0d97f1102c00；全量463 tests通过（15 skipped），五闸门通过，aapt2 943/9.754、apksigner v2与zipalign及822条CRC通过，216源assets逐字节一致，classes.dex中找到新的finEnv变量字符串；旧ELF与handoff.c经文件存在检查确认已删除。仍无真机复测，不宣称已在实机完整成功。


## 21. 9.755 / versionCode 944：上游 tracefs 105 键全内置档重标定
- 更新 `TracefsProfile.kt`：`WacomCalib.build` 委托生成上游 `adapt/honor-fleet` 标准 105 键词法（87 数值 + 18 字符串），保留 28 档真实 BTF/kallsyms/机器码输入；移除旧 9 个 direct-vals 私有键。23 个 6.1/6.6 legacy 档 `input_handle_size=80`、`input_handle_events_off=40`、KCFI=0；5 个 6.12 档真实 KCFI、handle=88 与 cred alloc 低 21 位。模板/图库落盘后严格校验缺键、未知键、重复、宽度、字符串缓冲与几何布局；旧 114 键缓存被 `WacomCalibStore` 拒绝并需重标定。
- 模板 3,214 B / `21fc4ad351fcb0b87cc16ec5dd25d6600b341ad5111814bfec4835d195c81cee`；g554 载荷实测 uid/euid=0、permissive、`su` 可用，但 finalizer 报告模块授权未确认、verified=false，不能宣称六链验收完成；其余档和新 KCFI 字段尚未逐机验证。`exp.c` 仍为 9.754 的完整上游恢复版 6,131 行 / 131,704 B / `e9d6d715f0a4a8edf00e0e8941e9d68ac543b26500b9953fe3bcea7f771e3170`，未换写载体；99490 仍停用。
- 最终离线构建：BUILD SUCCESSFUL（1m 9s）；102 套 / 463 tests / 0 failures / 0 errors / 15 skipped；五闸门全部通过（SHA256SUMS 214 行两份一致、ksu_stage.h matches、comment-nesting OK、Kotlin BALANCE OK、artifacts 6 项一致）。`ExtractKit-9.755.apk` 40,443,730 B / `4fbd0e90af03646ffe823935b4ea5f4006b702d1c6f3c2488f18ce079a84e6e3`；aapt2 com.extractkit.app 944/9.755 minSdk31/targetSdk35；apksigner v2 Verifies，Debug cert `aeb5e7cf…5c92`；zipalign `-c -P 4 4` 返回 0；ZIP 822 条 CRC 全好；216 源 assets 逐字节一致，31 `.ksyms`、0 `.ksg`，28 份内置 profile 与 28 份对应符号表；g142 包内 KCFI=3573752639/1895857215、handle=88。临时重生成测试及分析目录已清理；未 git commit/push。

## 23. 9.757 / versionCode 946：99235 tef_flags 窗口与 53361 capwrite 超时
- **99235 根因**：`main.rs` 的 `kv(t,v0,v1)` 读 `t-8..t` 九字节；`tef_flags` 为 0x48 的 8 字节 union，0x50 紧邻 `sm_ref` 写 1、0x54 `tm_ref` 写 1。旧 `kvp(..., 0x41, 0)` 把第 9 字节恒期待 0，任何将参考计数置 1 的正常布局都必然失败。修复仅按真实偏移算期待值：第 9 字节为 1 iff `tef_sm_ref==tef_flags+8 || tef_tm_ref==tef_flags+8`，其余不变。新资产 389,200 B / `3fb27423b5b247158468a7aedf0a491d62c4accaf57afb30002170470f167bb0`，离线 cargo release 两遍一致。
- **53361 卡点**：g01d 真机日志止于 `EK53361_STAGE=capwrite run=1`，无 `capwrite.log`、dmesg 或内核状态，不能归因具体内核点。脚本原同步调用引擎、标准输出全进 `capwrite.log` 且无超时无实时回报；`chain.rs` 的 `Bar::wait` 自旋虽无上限，但两个线程都在等同一屏障，无失败路径证据。现代码改为 180 秒单轮 watchdog、每 10 秒末行回报、正常退出 RC 与末 6 行、超时 kill 并返回明确 R3。没有改 profile/写原语，不宣称已定位或修复内核卡死本身。
- **验证与发布**：`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL；102 套 / 464 tests / 0 failures / 0 errors / 15 skipped。五闸门通过：SHA256SUMS 222 行双份一致、ksu_stage.h matches、comment-nesting OK、Kotlin BALANCE OK、artifacts 6 项一致；`bash -n ek53361_chain.sh` 通过。`ExtractKit-9.757.apk` 40,448,682 B / `3637b5ebf96e6dda054dc84a888404e04bc8248312e9d5edd163f38212f34465`；aapt2 946/9.757、targetSdk35；apksigner v2 Verifies（Android Debug 证书 `aeb5e7cf…5c92`）；zipalign `-c -P 4 4` 返回 0；ZIP 830 条 CRC 全好，224 个源 assets 逐字节一致（另 2 项 dexopt baseline）。
- **未完成/未验证**：无真机连接，两处修复仅经离线回归与打包验证；53361 的 capwrite 若真机超时，新日志会给出引擎末行与明确 timeout，但根因仍需该日志或设备内核状态确认。99490 仍停用，六链全量验收未完成。

## 22. 9.756 / versionCode 945：boot 范围重标定与 98260 重执行修复
- **范围口径**：以 `D:/boot` 实有 34 个 `.img`、30 个唯一 release 为准，旧 MANIFEST 已过时。`D:/boot` 不含 g3a7ac 或 g19a；不将参考仓库的其它机型常量套入本机。
- **98260 标定**：`tools/calibrate-98260.py` 复用离线 BTF/kallsyms/机器码分析，解析 17 个运行期键；处理 BTF 尾部字符串截断（类型段完整时补零）、`do_timer_create` 经 `alloc_posix_timer` 的间接分配和 CSEL/ADRP 数据流。30/30 唯一 release 成功，新增 7 份档案，既有 23 份逐项一致；g142 与 MagicRoot 参考头文件常量一致。`Ek98260Calibrator.kt` 同步修 64 位掩码、CSEL/ADRP 及 helper 回退；`Ek98260Runner.kt` 可选集扩为 30 档。仅离线静态标定，不宣称运行期成功率。
- **98260 引擎**：`payload/src/ek98260/timer.c` 的 `leak_cred` 子进程原用仅含 PATH 的环境重执行，会丢失宿主 profile/finalizer 变量；现改为 `execve("/proc/self/exe", av, environ)`。`tools/rebuild-98260.sh` 连续两遍相同：312,192 B / `c66dcf64bc92a31a203bd0e484d54bc6f5e079f5cbc842e53fafce9ed750cba7`；`ek98260prep` 未改。MagicRoot 只作只读参考，未引入其 rootd 或链内 `finit_module`，唯一 finalizer 边界保持不变。
- **53361 标定**：新增 `ek53361-g01d7b7f7ad74.profile` 与表项；真实 BTF 显示该内核 `cred.uid=0x4`，与同系旧档模板值不同。28 个 6.x release 有档案（加历史 g19a 共 29 份），两颗 5.15 保持 fail-closed。53361 的 C/Rust 提权及末尾 finalizer 边界未改。
- **验证与发布**：`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL；102 套 / 464 tests / 0 failures / 0 errors / 15 skipped。五闸门通过：SHA256SUMS 222 行双份一致、ksu_stage.h matches、comment-nesting OK、Kotlin BALANCE OK、artifacts 6 项一致。`ExtractKit-9.756.apk` 40,448,458 B / `521c588012cbf9ccbee867afa805d3e5c494d865686d41cb35c380f68fa57c25`；aapt2 945/9.756、minSdk31 / targetSdk35；apksigner v2 Verifies，Debug 证书 `aeb5e7cf…5c92`；zipalign `-c -P 4 4` 返回 0；ZIP 830 条 CRC 全好；224 个源 assets 逐字节一致，另 2 项 dexopt baseline。包内 98260 profile 30、53361 profile 29、ksyms 31、`ek98260` 新哈希一致；临时标定目录 `assets_tmp_cal` 已删。

## 28. 9.762 / versionCode 951：最终窗口接受 enforcing=1，引擎重建
- **范围与取舍**：审查四个新参考仓库后不以它们替换现役链：ah-80770 仅有 6.18 profile（本机 boot 最高 6.12）；ylh-143466 的 32 个目标宏全为 0、无档案且原语与 143204 重复；fvhfn-97935 仅 g160 且内联装载；zx-143204 仅单一 Honor 档案且自带 helper 装载。现有链保持已通过审查的统一 finalizer 边界，不为凑数引入不覆盖 `D:/boot` 的代码。
- **引擎最终门**：`payload/src/ek98260/timer.c` 的 fake root 分支在 uid/euid=0 后只尝试写 enforce=0（失败记录后继续），回读并记录实际值 `[+] EK98260_ROOT_WINDOW uid=0 euid=0 enforce=%d`，缺 finalizer 环境仍失败；`payload/src/ek53361/src/traceleak.rs` 与 `ek53361_post.sh`/chain 收据接受 `enforce=0|1`；`payload/src/ek143204/uar.c` 窗口记录实际 `enforce=%c capeff=%#`，仅 uid/euid 非 0 或 enforce 不是 0/1 才失败，交接回执为固定 `[+] uid=0 handoff verified`；`payload/src/ek97935/cve97935.c` 最终窗口记录实际 enforce 0/1，不再要求 0。
- **不能声称全程 enforcing**：98260 line~1995 的 fake stage 仍必须写 SELinux 状态；143204 line~1866 的 stage B 仍写 selinux_state 并要求回读 enforce=0 继续；97935 line~1648 的第一写仍清 selinux_state 并回读；99235/99491 本次未改。53361 最终门本身只回读。这些内部写步骤是否可在 enforcing=1 下成功不取决于最终门，故本版只声称收尾层/最终门 Permissive 可选，未声称各链均能全程 enforcing。
- **重编断言**：98260 脚本/静态格式、97935 Adaptation 哈希、DynAdapt 正则随新证据更新，未改 finalizer/Runner/UI/profile 架构。99490 继续不进入 `ChainKind` 与生产路由。

## 27. 9.761：97935 假失败与 Permissive 可选（日志 215601）

- **证据**：用户日志 `extract-20261224-215601.log` 显示 97935 已完成 uid/euid=0 与 cred 提权；`ek-loader patch` 243 处成功，`load` 返回 `LOAD_RC=0`、`LOAD_STATE=finit_ok`、`MODULE=kernelsu`、`MODULE_LIVE=1`；`ksu_stage.sh` 没有输出 ksud appid 绑定，旧 finalizer 以 `stage_failed_rc_4` 失败。调用后模块仍在内核，按架构验收标准已达标，但 97935 脚本因此输出 `RESULT=FAIL`，且驻留引擎继承输出管道使 Runner 等不到 EOF 后续落定行。
- **统一 finalizer**：`ek_finalize.sh` 只硬校验 `id -u` 为 0；读取 enforce 只接受 0 或 1，两种值均放行（Permissive 非必须），读取失败 fail-closed。`restore_enforce` 仅在非 1 时写 1，最终验证回读为 1。kopatch 在 `load` 后要求装载器 `MODULE_LIVE=1` 且独立 `module_live_now`（`/proc/modules` 精确匹配 `$KON` 行首）。stage 成功判据为：合法且唯一的 `EK_STAGE_REGISTERED mgr/appid/evidence` 绑定收据（作诊断与绑定确认），或实时 `module_live_now`（置 `PROOF_EV=module_live`）。两者皆无才按 stage 退出码报 `stage_failed_rc_*`/`register_unverified`。成功终行仍是 `EK_FINALIZE=OK mode=... mgr=... enforce=1 registered=verified`，其中 `registered=verified` 是架构收据，实际证据以 `[EK-FINAL] stage ... evidence=` 为准。
- **适用范围**：上述 Permissive 可选只改在统一 `ek_finalize.sh` 与 97935 Runner 的落定/停读路径。现有六个已编译引擎（53361、99235、99491、143204、98260、97935）及链脚本仍各自打开/回读 `enforce=0`；本版未改 native 引擎、未新增真机结果，不能宣称现役某条链已全程 enforcing=1 验证通过。后续 enforcing-only 引擎只要在 `uid=0` 后交给同一 finalizer，无需再开 Permissive。
- **复核顺序未被放松**：引擎仍不装载、不调用管理器；唯一装载器仍是 `ek-loader`（kopatch）或所选管理器 ksud（lateload），唯一收尾编排仍是 `ek_finalize.sh`。uid=0 仍先于所有装载/注册动作；未达 uid=0 或 enforce 不可读时不会触碰装载器，也不写回 enforce。
- **97935 Runner**：`Ek97935Runner` 扫描到 `EK97935_RESULT=` 起始行即置 `finished` 并跳出读循环，`finally` 只关闭会话，不杀驻留引擎。`RunModel.settleOnModule` 用实时 `/proc/modules` 存在管理器模块 OR 本轮日志 `[+] ksu ready` 落定；任一命中不再被链内严格收据的失败文案改判失败。
- **回归测试与构建**：新增 `FinalizerSuccessPolicyTest` 3 条；离线测试 104 套 470 tests / 0 failures / 0 errors / 15 skipped；五闸门通过（254 行 SHA256SUMS 双份一致、ksu_stage.h 匹配、comment-nesting OK、Kotlin BALANCE OK、7 项指纹一致）。Release APK 41,418,789 B，sha256 `da036b8a5d07db1a029ffd786093f5f3575ce7f34a0e1f251355cfff454bb276`，versionCode 950 / versionName 9.761；apksigner v2 Verifies；zipalign 通过；ZIP 862 条 CRC 无误，256 源 assets 逐字节一致。未改 native 引擎或 profile；未真机复测。
- **未完成/未验证**：无真机连接，新增 53361/98260 档案、5.15 档及 timer 重执行后的完整端到端未逐机验证；53361 的两颗 5.15 仍无可用实现，98260 的管理器注册与绑定仅走原有统一 finalizer 契约，未有新的真机证据。99490 仍停用，六链全量验收未完成。

## 25. 9.759 / versionCode 948：EK-97935 全 30 内核独立档案、跨代写布局与真实 Compose 入口
- **生产 UI 根因与修复**：唯一 LAUNCHER 是 `GlassMainActivity` → Compose `GlassHome`；`ui-rust/src/scene.rs` 和 `RustUiHost` 的上架列表不在生产绘制/点击路径。修复落在 `GlassSheets.BackendSheet`（`useEk97935` 状态、`pick` 持久化 `backend/useEk97935`、`plain` 排除、可见 `RowItem`）、`GlassMainActivity`（状态/回读/`adapt`/`runChoice`/`backendOf`/`KernelSheet`/`adaptLabel`）；`Ek97935Runner.SUPPORTED` 驱动标定页 30 档列表，`RunModel.runEk97935` 实际执行所选链。未做 Android 真机截图，仅通过源码接线断言与离线构建。
- **独立内置表与共用符号**：`tools/calibrate-97935.py` 读取 `D:/boot` 对应的 raw2 Image、BTF 与 kallsyms，生成 30 份 `payload/ek97935/profiles/ek97935-g<token>.profile`（2×5.15、14×6.1 含 maybe-dirty、9×6.6、5×6.12），不借用 98260/99491 的档案。`Ek97935Runner.profileFor` 整串精确匹配并拒绝非本链/未列 release；`symsName` 映射到 `payload/ksyms/ek-g<token>.ksyms`（随包 30 档全量表已有，未为 97935 再复制一套 150 MB 表；本链的布局与调用位点表独立）。maybe-dirty 的 release/token 单列 `3cb4124251e1`。加载器所需 UND 符号来自该全量表，管理器配置键不属于档案。
- **跨代源码边界**：5.15 的 `hist_field` 是函数指针（BTF `fn_num` 不存在，`fn_ptr=0x10`），`value.hf.fn_is_pointer=1` 时写 `g_slide + symbol.hist_field_const` 的 `put_u64`，档案优先 `hist_field_const.cfi_jt` 以适应 CFI 间接调用；6.1+ 保留枚举 `fn_num=3` 的 `put_u32`。旧代际 cred（uid 在 0x4）按 `cred+0/+8/+16/+24/+32` 与三个能力字对齐 64 位写，保留第一个字低 32 位 usage；新代际（uid 在 0x8）保留原 8 目标逻辑。非 vivo 运行期通过 `access(path.hooks_defend_data, R_OK)` 判定跳过 vivo 专属 phle/NHLE 清理，不盲清其他厂商的 `module_notify_list+0x40`。`leak_parse_page` 的零站点只在 `cred_req_min==cred_req_max` 时按精确请求大小匹配；仅 gd1cd 5.15 启用 0xb0 候选，其余 29 档使用 prepare_creds 中分配器 BL 返回位点算出的 `low21`。
- **边界与待验**：提权成功回读 window 前不调用 finalizer；脚本仍只启动/转发并识别精确 `EK_FINALIZE=OK mode=(kopatch|lateload) mgr=... enforce=1 registered=verified`，不装载不注册。新引擎由 `tools/rebuild-97935.sh` 双遍静态重建逐字节一致，2,085,120 B / `5118e18ff64e61077f7c98c7b8971f4f28e8551ac3310d804db527d1d9d7b0f0`。**以上全部新档和跨代路径（尤其 5.15 函数指针/CFI、legacy cred 写、gd1cd wildcard、非 vivo 跳过 gate）只经静态 BTF/kallsyms 标定、离线编译与测试，未真机实测**；99490 仍停用，其余链无新增真机结论。
- **离线校验与发布**：`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL；103 套 / 467 tests / 0 failures / 0 errors / 15 skipped（`Ek97935AdaptationTest` 断言 30 档、独立 profile/共用全量符号表映射、指纹/源码边界与真实 Compose 清单/持久化/路由接线）。五闸门通过：`gen-sums.py` 254 行双份 SHA256SUMS 一致、`ksu_stage.h matches`、comment-nesting OK、Kotlin BALANCE OK、`check-artifacts.py` 7 项指纹一致；`sh -n ek97935_chain.sh` 通过。`ExtractKit-9.759.apk` 41,417,805 B / `459b2c0e0bb4212573f3ba3bf1ab2e00abbb93b33a8821faf3fcf79f30f320e8`；aapt2 `com.extractkit.app` 948/9.759，minSdk31 / targetSdk35；apksigner v2 `Verifies`，Android Debug 证书 `aeb5e7cf…5c92`；zipalign `-c -P 4 4` 通过，ZIP 862 条 CRC 全好，256 个源 assets 逐字节一致（另 2 个 dexopt baseline），包内 97935 profile 30 份、ksyms 31 份。未做 Android 真机或模拟器截图验证。

## 26. 9.760 / versionCode 949：EK-97935 提权后探活权限导致假失败
- **真机证据**：`extract-20261224-212200.log`，内核 `6.6.118-android15-8-g554929766a0d-abogki544555896-4k`，管理器 `me.weishu.kernelsu` + lateload。引擎已输出 `CRED_ALL_OK uid=0 euid=0 gid=0 egid=0 CapEff=0x1ffffffffff CapBnd=0x1ffffffffff` 与 `EK97935_ROOT_WINDOW uid=0 euid=0 enforce=0 slide=0x13a3c00000`，共用 finalizer 已启动并打印 `[EK-FINAL] precheck mode=lateload mgr=me.weishu.kernelsu`；随后壳脚本即输出 `EK97935_RESULT=FAIL why=engine_exit_without_root_window_or_finalizer_verdict`。提权已成功，失败是宿主脚本误判。
- **根因**：`ek97935_chain.sh` 曾以 `kill -0 "$ENG"` 探活。引擎提权后 effective uid=0，而父 shell 仍是 uid=2000；Linux 对非特权进程向 uid=0 目标发送信号 0 返回 `EPERM`，`! kill -0` 把权限错误当成进程已退出。脚本随即打印通用 FAIL 并结束，日志转发/会话生命周期被提前关闭，共用 finalizer 未能返回 `EK_FINALIZE=...`。这不是 97935 写原语、cred 布局或 finalizer precheck 失败。
- **修复**：`app/src/main/assets/payload/ek97935/scripts/ek97935_chain.sh` 在后台子 shell 中运行引擎，引擎真正退出后以 `$?` 写 `$WORK/ek97935.engine.rc.tmp` 再 `mv` 为 `$WORK/ek97935.engine.rc`；父脚本只认非空完成标记才判定引擎退出并读取 `ENGINE_RC`，不再对 uid=0 引擎调用 `kill -0`。成功/失败收口仍扫描整个日志并只认精确 `EK_FINALIZE=OK mode=(kopatch|lateload) mgr=... enforce=1 registered=verified`；失败回显 `engine_rc` 便于区分崩溃与无结论。引擎驻留语义不变，不 kill、不重跑。
- **界面最终成功口径（与现架构一致）**：`RunModel.kt` 的 `settleOnModule(managerPkg, chain)` 已在 9.760 包内实现 `val success = moduleLoaded || markerReady`，其中 `moduleLoaded` 来自实时 `moduleObservation(0L)` 对 `/proc/modules` 的 `ksu`/`kernelsu` 等模块识别，`markerReady = sawKsuReady` 由本轮 `log()` 命中 `[+] ksu ready` 置位；任一为真即成功并把 `rooted=true`，即使链返回的 `Outcome.ok=false` 也不抹掉正向证据。因此本次只校正上面过严的文案，不修改 Kotlin、脚本、引擎、档案或 APK；9.760 APK 即满足两项命中之一。
- **边界与回归**：仅改壳脚本；`payload/src/ek97935/cve97935.c`、引擎资产 `2,085,120 B / 5118e18f…d7b0f0`、30 份档案与 Compose/宿主判据未改。`Ek97935AdaptationTest` 新增断言禁止 `kill -0` 探活并检查子 shell 退出码标记、强判据与失败原因。修复仅离线 `sh -n`、单测、全量离线构建与 APK 静态校验；缺真机，finalizer 是否能继续完成 lateload 注册在真机复测前不宣称成功。99490 仍停用，六链长期完整验收仍未完成。
- **离线验证与发布**：`sh -n ek97935_chain.sh` 通过；`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL，103 套 / 467 tests / 0 failures / 0 errors / 15 skipped。五闸门通过：`gen-sums.py` 254 行双份 SHA256SUMS 一致、`ksu_stage.h matches`、comment-nesting OK、Kotlin BALANCE OK、artifacts 7 项指纹一致。`ExtractKit-9.760.apk` 41,418,109 B / `bc9d071a94ca77f57fa6eb03b99049dd5a56493b35cc7f96d0d6c9845d89d8c6`；aapt2 `com.extractkit.app` 949/9.760、targetSdk35；apksigner v2 `Verifies`（Android Debug 证书 `aeb5e7cf…5c92`）；zipalign `-c -P 4 4` 通过；ZIP 862 条 CRC 全好，256 个源 assets 逐字节一致（另 2 个 dexopt baseline），包内 97935 profile 30 份、ksyms 31 份。

## 24. 9.758 / versionCode 947：EK-97935 tracefs hist named-trigger UAF 适配
- **来源与边界**：上游 [AwesomeHyper/CVE-2026-97935](https://github.com/AwesomeHyper/CVE-2026-97935) 固定提交 `f648b144aeff2c335e3cbf90e075899f5bb90fad`，引擎 GPL-2.0-only，版权头保留在 `payload/src/ek97935/cve97935.c`。只移植上游提权段：kmem/tracefs 读取、UHID `input_buf` 伪造 hist、IPv6 `MCAST_MSFILTER` 回收、named trigger UAF、kprobe 读取、`fire_write` 写凭据与清 vivo gate。没有引入 rootd、第二种提权引擎或管理器抽取。
- **逐行审阅后的删改**：删除 `build_live_kallsyms`（写未知路径/临时文件）、`setup_view_ns`（mount ns 与 kptr_restrict）、`resolve_manager`/`module_live`/`ksu_late_load`/`endgame_child` 全部旧装载注册与管理器探测；`preflight_profile` 不再接受 `manager.*`、`module.*`、ksyms-view、endgame/module 路径及 tuning ksud 键。失败分支从无限 pause 改为 `hold_after_uaf` 输出 `EK97935_HOLD`（发生在 UAF 安装后，仍不伪装修复或继续），以免 App 静默；父进程在成功后仍必须驻留，打印 `EK97935_ENGINE_PARKED`，不能 kill 或同 boot 重跑。
- **提权与唯一收尾**：主流程按 profile 写 selinux enforcing=0 并回读，写 cred uid/euid/fsuid 与能力位，清两处 vivo module gate，打印 `EK97935_ROOT_WINDOW uid=0 euid=0 enforce=0`。仅在该窗口后，`run_extractkit_finalizer` 读取绝对路径 `EXTRACTKIT_FINALIZE_SH`，fork/exec `/system/bin/sh` 调用共用 `ek_finalize.sh`；内核模块装载、管理器注册与回 enforce=1 仍只由该脚本及所选 kopatch/lateload 实现。`ek97935_chain.sh` 和 `Ek97935Runner` 不含装载/注册命令，不把 `init_module` 符号或引擎字符串当作成功。
- **档案与门禁**：仅 `6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k`（vivo PD2618）。`profiles/ek97935-gdf8d34cadbf7.profile` 5807 B；原上游 `pd2618_gdf8d34.profile` 去掉 manager/module/ksyms-view/ksud 调优键后保留本链所需数值、符号、路径和调优键。`ChainGate`、`Ek97935Runner.profileFor` 与 `symsName` 对整串 release 严格相等；其余 27 个 boot release 不做前缀/KMI 猜测。未对 vivo 真机做在线标定或实测，本链没有通用 boot 标定入口。
- **源码与构建**：`tools/rebuild-97935.sh` 用 NDK r27b `clang --target=aarch64-linux-android35 -O2 -std=gnu11 -static -fno-pic -Wall -Wextra` 编译 `cve97935.c + profile.c`，`-Wl,--gc-sections,--build-id=none,-z,norelro -pthread`。连续两次逐字节一致，`app/src/main/assets/payload/ek97935/bin/ek97935` 2,083,904 B / `bb75bc64e157fb23c852170ac5ff4377b0f8e7f02959e885f79be8ea4eece927`。源码在 `payload/src/ek97935/`，脚本唯一文本源在 `app/src/main/assets/payload/ek97935/scripts/ek97935_chain.sh`，无上游 Python 端游工具进入 APK。
- **入口与强判据**：`ChainKind.EK97935` 接入 `ChainGate`、`RunModel`（默认关闭，选择后优先）、`Ek97935Runner`、Compose 显示名和 `ui-rust/src/scene.rs` 实验场景。脚本扫描整个日志，不只看末行；命中 `EK_FINALIZE=OK|FAIL`、`EK97935_HOLD`、`FINALIZER_FAIL` 或引擎退出就收口。只有精确 `^EK_FINALIZE=OK mode=(kopatch|lateload) mgr=[^ ]+ enforce=1 registered=verified$` 才回 `EK97935_RESULT=OK`，`Ek97935Runner` 自身要求 `verdictOk && !timedOut && failWhy.isEmpty()` 作为链内强结果。该 `Outcome.ok` 只是过程诊断；界面最终成功仍由 `RunModel.settleOnModule` 的两项命中之一决定（实时 `/proc/modules` 模块或本轮 `[+] ksu ready`），9.760 已如此。
- **UI 与未实测声明**：为生成含新场景的 `libextractkit_ui.so`，在 `ui-rust/src/scene.rs` 补回了 641,880 B 旧二进制中源码已缺失的首次启动 `draw_disclaimer`，新 `.so` 649,512 B / `9097299aa112b56aaea07ce524d2886d1a2418c5d36e490f4b4c5e9caa15c1ea`。生产界面仍由原 Compose 绘制；本次未做 Android 真机截图或渲染验证，不能据此宣称 UI 通过视觉验收。
- **离线校验与发布**：`./gradlew --offline --console=plain testDebugUnitTest assembleRelease` BUILD SUCCESSFUL；103 套 / 467 tests / 0 failures / 0 errors / 15 skipped（含新增 `Ek97935AdaptationTest` 三条：精确档案/门禁、二进制哈希与 source/strings 边界、wrapper 不装载注册与全日志强判据）。五闸门通过：`gen-sums.py` 225 行双份 SHA256SUMS 一致、`ksu_stage.h matches`、comment-nesting OK、Kotlin BALANCE OK、`check-artifacts.py` 7 项指纹一致；`sh -n ek97935_chain.sh` 通过。`ExtractKit-9.758.apk` 41,344,514 B / `8dde0b38639f96ab53a3b27e53a71f2897a030cca6495825692746bafa55a345`；aapt2 `com.extractkit.app` 947/9.758，targetSdk35；apksigner v2 Verifies，Android Debug 证书 `aeb5e7cf…5c92`；zipalign `-c -P 4 4` 通过，ZIP 833 条 CRC 全好，227 个源 assets 逐字节一致（另 2 个 dexopt baseline）。
- **未完成/未验证**：无 vivo PD2618 真机，97935 的 UAF 时序、offsets、各 gate、是否提权成功及统一 finalizer 装载注册均仅通过上游来源校对、静态构建与离线回归，未真机验证；只覆盖这一个 build，Gate 对其它内核拒绝。既有 99235/53361 真机修复和其余链无新的真机结论，**99490 仍停用**，六链长期完整验收仍未完成。
