# ExtractKit 漏洞适配与软件架构说明书

适用版本：9.770（versionCode 959）。这份文档给后续接入新内核漏洞、改造已有链路或审查装载边界的开发者使用。资产目录与命名的细则见 [ASSETS.md](ASSETS.md)，各链逐机证据与未决项见 [CHAIN-AUDIT.md](CHAIN-AUDIT.md)，出厂字节归属见 [PROVENANCE.md](../payload/PROVENANCE.md)。

## 1. 目标与现役范围

ExtractKit 把「选择哪条漏洞链」和「提权后怎样装载/注册管理器」拆开。每条漏洞链只负责把当前内核带到可收尾的窗口；统一收尾负责把管理器装上并恢复安全状态。这样新增漏洞时只增加一个引擎和一套参数/入口，不需要再复制一套装载器，也不会出现引擎偷偷内建装载或注册。

当前生产 `ChainKind` 有六个成员：`EK53361`、`EK99235`、`EK99491`、`EK143204`、`EK98260`、`EK97935`。CVE-2026-99490 已不在 `ChainKind`、生产界面和 Runner 路由中，不属于第七个可选链路；其旧随包组件也不能作为适配模板。后续若恢复，必须按本文边界重构并证明装载前已有 `uid=0` + Permissive 窗口，不能只改旧停用入口。

## 2. 不可破坏的架构约束

| 约束 | 必须成立的语义 | 主要落点 |
| --- | --- | --- |
| 单链选择 | 一次运行只推、只启动所选链的引擎和脚本；不因失败切到另一条链 | `ChainKind`、`ChainGate`、`RunModel`、各 Runner |
| 先下后跑 | 所选链资产与共用组件落盘后才启动 | Runner 的 `ensureFiles` 与平台脚本启动 |
| 提权到即停 | 引擎回读 `uid=0`、有效 uid 为 0 后停止写原语/提权；统一收尾、链脚本和 98260/53361/143204/97935 的最终门都不要求 `enforce=0`，`enforce=0/1` 都可交接；**但 98260/143204/97935 的提权内部仍有强制写 Permissive 的原始步骤**，并非已支持全程 enforcing；此后只交接或驻留保活 | 各引擎 handoff 分支、链脚本与 `ek_finalize.sh` |
| 唯一收尾 | 模块解析/修补/装载、管理器注册、恢复 enforcing 只由 `ek_finalize.sh` 编排 | [stage/ek_finalize.sh](../app/src/main/assets/stage/ek_finalize.sh) |
| 胜任的装载组件有限 | `kopatch` 的 `finit_module` 由共用 `ek-loader` 执行；`late-load` 由所选管理器自己的 `ksud` 执行；`ek-extractko` 只抽取；`ksu_stage.sh` 只解析/调用所选管理器并校验注册 | `ek-loader`、`ek-extractko`、`stage/ksu_stage.sh` |
| 只操作所选管理器 | 按所选包名解析其已安装 APK 的 `ksud`/模块，拒绝其它管理器、调用者自报路径或符号链接 | `ksu_stage.sh`、`ek_finalize.sh`、`Ek...Runner` |
| 绑定证据与模块存活 | 绑定收据仍须唯一 `EK_STAGE_REGISTERED ...` 并与所选管理器匹配，退出码 0 或日志字样不能冒充；锁存模块的验收看实时 `/proc/modules`，绑定证据缺失不否决存活模块 | `ksu_stage.sh` → `ek_finalize.sh` |
| 恢复并回读 | 已进入 uid=0 收尾后，成功或失败路径都确保 enforcing=1 并回读；原为 permissive 时写回，原已 enforcing 时只回读；恢复失败算收尾失败 | `ek_finalize.sh` 的恢复出口 |
| 界面成功双证据 | 实时 `/proc/modules` 有管理器内核模块 **OR** 本轮日志有 `[+] ksu ready`；链内严格收据不反向覆盖这两项 | `RunModel.settleOnModule`、`RunModel` 标记解析 |
| 失败关闭 | 缺完整源码/资产、release 不精确、缺档案或必要符号/布局时不动手；不用猜测地址或模板冒充适配 | `ChainGate.block`、Runner 前置检查、各引擎 |
| 源码与资产一致 | 现役出厂二进制均有完整可改源和重建方法；改了源/二进制要把指纹、资产表、清单、测试、文档一起更新 | `payload/src`、`tools/rebuild-*.sh`、`fingerprint.json`、`SHA256SUMS.txt` |

### 2.1 三个阶段与两套判定不要混淆

界面固定三阶段：`PREPARE`（① 推送文件）→ `EXEC`（② 执行提权/JIT 收尾）→ `CHECK`（③ 检查管理器注册）。finalizer 的 `EK_FINALIZE=OK` 说明「uid=0 门槛已过、模块存活证据满足且 enforce 已回读」，其中 `registered=verified` 可仅来自 `module_live`；界面的 `[+] ksu ready` 是另一条正向路径，引擎的驻留不等于完成：

- 绑定收据用于约束装载器/管理器的确认步骤并说明诊断；恢复回读保证最终 enforcing。`/proc/modules` 模块存活是独立的架构验收路径，不以 appid 绑定文案缺失否决。`[+] ksu ready` 由 `RunModel` 单独解析，不由 finalizer 伪造。
- 界面 `settleOnModule(managerPkg, outcome)` 的 `success = moduleLoaded || markerReady`。`moduleLoaded` 来自 `moduleObservation(0L)` 读取真实 `/proc/modules`；`markerReady` 只消费本轮日志是否出现子串 `[+] ksu ready`。`Outcome.ok` 与 `detail` 进入诊断，不能把两项正向命中的任一命改判失败。
- 两个证据都没有时才是失败；这时优先展示链内收尾原因，再给日志尾部。即使运行前 `/proc/modules` 已有模块，本轮也不跳过所选链；旧模块可能在后续被替换卸载，必须以本轮执行和实时观测为准。

## 3. 总体结构与责任分层

```text
GlassMainActivity / GlassSheets（生产 Compose UI，选链/管理器/装载器）
        │  backend 偏好、useEk* 布尔值
        ▼
RunModel（selectedChainKind、ChainGate、阶段日志、settleOnModule）
        │
        ├── Ek53361.kt        ─┐
        ├── Ek99235.kt         │
        ├── ExtractEngine.kt   │  每链 Runner：门禁→推文件→启动→读日志→Outcome
        ├── Ek143204.kt        │
        ├── Ek98260Runner.kt   │
        └── Ek97935Runner.kt  ─┘
                 │ 仅所选链 payload + shared stage/loaders/syms
                 ▼
        /data/local/tmp/ek.../ 链启动脚本 + 引擎
                 │ ① uid=0 + euid=0 回读（Permissive 可选）
                 │ ② 停提权，调用外部 finalizer
                 ▼
        stage/ek_finalize.sh（唯一收尾）
           ├─ kopatch： ek-extractko 抽取 → ek-loader patch/load → ksu_stage 注册
           └─ late-load： 所选 ksud late-load → ksu_stage 注册
                 │ 绑定证据（诊断）或实时 /proc/modules → enforce=1 回读 → EK_FINALIZE=OK/FAIL
                 ▼
        Runner Outcome → RunModel.settleOnModule → 模块 OR ksu ready
```

生产界面与实验场景要区分：AndroidManifest 启动的是 `.GlassMainActivity`；`GlassSheets.BackendSheet` 负责链路列表与持久化，`GlassMainActivity` 回读并路由到 `RunModel`。`ui-rust`/`RustUiHost` 只服务实验场景，不是生产界面验收依据；只改它不会让用户看到新链路。

## 4. 一次运行的生命周期

### 4.1 选链、持久化与门前检查

`RunModel.selectedChainKind` 从 SharedPreferences 读 `useEk99491tracefs`、`useEk53361`、`useEk99235`、`useEk143204`、`useEk98260`、`useEk97935` 中的一个布尔值，映射到 `ChainKind`。`ChainGate.block(ctx, kind, kernel)` 再由当前内核 release 决定是否放行：

| 链路 | 放行条件（满足其一；但有精确 release 的档案仍由 Runner 再校验） |
| --- | --- |
| 53361 | `Ek53361Table.forKernel(kernel)`；或本机 `EkSymsStore.textFor` + `Ek53361Gen.build` 生成成功 |
| 99235 | `Ek99235Table.forKernel(kernel)`；或本机符号 + `EkProfileForge.forge99235` 成功 |
| 99491 | `WacomBuiltin.forKernel(kernel)`；或 `CalibMatch.profileFor`；或 `WacomCalibStore.bytesFor` 的合法本机档案 |
| 143204 | 精确 g160 时只校验随包 Honor 官方档案 `Ek143204.honorProfile(ctx, kernel)`（111 键全量 schema/身份/几何门，含引擎 36 个运行字段），不走 legacy；其余 release 仍为 `Ek143204Table.forRelease(kernel)` 或 `Ek143204Store.bytesFor`（整串匹配） |
| 98260 | `Ek98260Runner.profileFor(kind, kernel, ctx) != null`（随包或合法本机档案） |
| 97935 | `Ek97935Runner.profileFor(kind, kernel, ctx) != null`：先取标定页保存的本机 `ek97935-g<token>.profile`（严格 release 校验），没有则查本链随包 30 份独立档案；二者皆无拒绝 |

门禁不通过时 `ChainGate` 返回 `GateBlock`（标题 + 具体原因），Runner 不推文件、不执行。Runner 自己还会再核对 `kind`、所选管理器、profile、符号表、引擎和脚本的 asset 存在且字节合法，防止绕过 UI 门禁。

生产界面现在用同一门禁回显可用性，不再是固定「已适配」：`GlassHome` 的适配标签取 `ChainGate.block(this, kind, kernel)?.title ?: "已适配"`。链路列表、`RunModel.backendOf`、内核表标题与日志链名只显示纯 `CVE-2026-xxxx`，机制说明只作副标题，不拼进链路名。

标定页解析器与生产展示共用六条纯 CVE 名称（`CalibrationModel.CHAIN_NAMES`：53361、99491、99235、143204、98260、97935）。本机标定时六条都给出可跑/不可跑结论。97935 新增 `Ek97935Calibrator`：从已解析的 raw Image、BTF、kallsyms 现场派生 profile，`Ek97935Profiles.save()` 写本机目录，`Ek97935Runner` 与 `ChainGate` 优先读取；缺输入或结构门失败则明确不可跑。98260 本机档案由同样机制保存并优先使用，Runner 优先取本机全符号表。143204 的 g160 在标定页只校验随包官方 Honor 档案并报告其 111 键静态绑定结果：通过即记可跑、缺失或损坏记不可跑；`EkProfileForge.supports143204` 与 `Ek143204Store` 都拒绝把它当旧 legacy 档案来 forge/保存，避免带着链名不匹配的档案进运行。

### 4.2 准备与推送

每条 Runner 都要用 `ManagerAudit.deploy` 准备共享 `ksu_stage.sh`/`ek_finalize.sh`，并用 `Shell.ensureFiles` 覆盖写入：

- 本链 `bin/` 下引擎（可能另需 prep/资源），以及本链 `scripts/` 下启动脚本；
- 本链独立 profile（`ek<链>/profiles/ek<链>-g<token>.profile`）和本次需要的符号表（通常共用 `payload/ksyms/ek-g<token>.ksyms`）；
- 共用的 `payload/ek-loader/ek-loader` 与 `payload/ek-extractko/ek-extractko`（统一放到如 `/data/local/tmp/ekfin` 的收尾目录）。

文件路径背景：运行目录在 `/data/local/tmp/...`，共用 stage 在 `/data/local/tmp/extract-kit/`，收尾目录 `EXTRACTKIT_FIN_DIR`。Runner 通过 Session 环境变量把路径和所选包名交给链脚本（如 `WORK`、`BUNDLE`、`PKG`、`RELEASE`、`SYMS`、`EXTRACTKIT_MGR`、`EXTRACTKIT_LOADER`、`EXTRACTKIT_STAGE`、`EXTRACTKIT_FIN_DIR`、`EXTRACTKIT_FINALIZE_SH`、`EXTRACTKIT_SYMS`），具体变量名以 Runner 与对应引擎/finalizer 的接口为准。收尾脚本必须收到具体的选择，不能默认成其它管理器或装载器。

**只推所选链文件**的含义不是只推一个二进制：允许并必需共享的 stage、loader/extractko、共用符号表和按版本生成的共用文件，但绝不能把其它链的引擎、其它链专属脚本或旧链名路径混入。

### 4.3 执行、提权窗口与交接

Runner 以 `Shell.stream` 执行链脚本，逐行收集日志、调用 `onStage` 更新阶段，并用超时保护（新链参考 `Ek97935Runner` 的 900 秒与显式完成标记）。链脚本只做托管、日志转发和精确结果映射：

- 启动引擎并保留退出码：用托管子 shell 在引擎真正退出时把退出码原子写入 `*.engine.rc`（临时文件 + `mv`）。**不要用 `kill -0 <engine pid>` 轮询**：引擎 selinux 提权后 euid=0，而父 shell 可能仍是 uid=2000，向 root 进程发信号会得到 `EPERM`，被误判成「已退出」并提前输出失败、截断 finalizer。
- 轮询只认显式结束证据：引擎完成文件、finalizer 的结果行、引擎的保活/失败标记，或 Runner 超时。引擎为了保住已回收的 fake/cred 对象会在后台驻留，看到引擎「还活着」是正常状态。不要 `kill -9` 后重跑或同时启第二个引擎。
- 成功/失败只在确实拿到证据后打印：例如 97935 仅当最后一行 `EK_FINALIZE=OK mode=(kopatch|lateload) mgr=... enforce=1 registered=verified` 精确匹配才输出 `EK97935_RESULT=OK`；这里的 `registered=verified` 可来自模块存活，不等于 appid 绑定已由 ksud 确认。引擎驻留不是完成；`Ek97935Runner` 读到此终结行即跳出读循环，不再等待继承 stdout 的驻留引擎 EOF，最终由 `RunModel.settleOnModule` 判定。
- 引擎的提权结果必须在自身原语下回读（`uid=0`、`euid=0`；若该链打开了 permissive 窗口还须回读 `enforce=0`），不能只看一次 syscall 返回值或上一次运行缓存。统一 finalizer 接受 enforcing=1 直接交接，但现役引擎源码仍各自打开/回读窗口，本轮未改引擎，不能据此声称现役链已全程 enforcing。部分链需要先清零 `sig_enforce` 打开窗口：只允许用完整符号表/本链原语在自身窗口内完成并回读，`ek-loader sigclear` 只检查全表可见性并尝试 sysfs，不会 fork 其它引擎。
- 窗口成立后引擎不得再调用任何模块装载、管理器解析、注册或恢复 enforcing 的代码；它只能调用 Runner 指定的共用 finalizer，失败则输出明确标记或按原有策略退出/驻留。

### 4.4 唯一 finalizer 的契约

`stage/ek_finalize.sh` 是唯一收尾编排者。其不变量按顺序是：

1. **前置复核**：只硬性要求 `id -u` 为 0；读取 `/sys/fs/selinux/enforce` 须为可读的 0 或 1。`enforce=0` 与 `enforce=1` 都放行（finalizer 的 Permissive 非必须），读取失败立即失败且不触碰装载器。9.762 起 98260/53361/143204/97935 的最终 root-window 回执也按同口径接受 0/1；这是交接门槛的放宽，不代表引擎内部不再写入 Permissive。进入收尾后才置恢复需求。
2. **配置解析**：确认所选管理器包名、有效 uid/appid、装载器模式 `EXTRACTKIT_LOADER=kopatch|lateload`、stage/loader/finalizer 路径与可执行性；符号表优先用 `EXTRACTKIT_SYMS`，否则找收尾目录中的 `ek-g*.ksyms`，缺失则失败。符号表须是本次 release 的完整表/覆盖表。
3. **装载前准备**：要求 `ek-loader` 可执行并执行 `sigclear --syms` 可见性检查（允许 `off_sysfs`/`off_primitive`/`already_zero`/`skipped_no_symbol`/`skipped_absent`，其它结果失败）；通过 `EXTRACTKIT_RESOLVE_ONLY=1 sh ksu_stage.sh` 解析所选管理器 `ksud`，仅接受 `[resolve] path=/data/app/...`、普通文件、非符号链接。
4. **按所选模态收尾**（见第 5 节）：`kopatch` 需抽取/修补/装载主模块并置注册专用标志；`lateload` 交所选管理器自己的 late-load 并由 stage 注册。模块装载动作不转移给引擎。
5. **绑定与模块存活验收**：调用 `ksu_stage.sh`（`REGISTER_ONLY=1` 的 kopatch 或 `0` 的 late-load），合法绑定证据仍是退出码 0、唯一 `EK_STAGE_REGISTERED mgr=<pkg> appid=<id> evidence=(ksud_appid|kernel_param)` 且 mgr/appid 匹配。但绑定文案仅作诊断：退出码 0 且有合法绑定证据，或实时 `/proc/modules` 存在 `$KON` 模块（`PROOF_EV=module_live`），均验收成功；两种模态一致。模块不存活且 stage 失败报 `stage_failed_rc_*`，rc=0 但既无绑定证据也无存活模块报 `register_unverified`。`kopatch` 先由装载器报 `MODULE_LIVE=1` 且独立回读 `/proc/modules` 才进入注册阶段。
6. **唯一恢复出口**：确保 enforcing=1 并回读 1（原值非 1 才写，原已为 1 只回读；写/读失败都算恢复失败）。最终只打一行：成功为 `EK_FINALIZE=OK mode=<kopatch|lateload> mgr=<pkg> enforce=1 registered=verified`（`registered=verified` 是架构验收收据，实际证据看诊断行的 `evidence=`）；失败为 `EK_FINALIZE=FAIL mode=<...> why=<...> enforce=<0|1>`，不得同时出现互相矛盾的成功行。

`stage/ksu_stage.sh` 的源码单源在 `payload/src/ksu_stage.h`，与 `app/src/main/assets/stage/ksu_stage.sh` 必须保持同步，改完跑 `python tools/gen-ksu-stage.py --check`。它的环境是 `EXTRACTKIT_MGR`、`KO_NAME`、`MGR_UID`、`REGISTER_ONLY`、`APP_ROOT`、`KMI`、`RESOLVE_ONLY` 等；从不修改 SELinux enforce、sysctl、模块参数或 `/data/adb`，只在 `/data/app/*/<MGR>` 或 `<MGR>-*` 下找 `lib/arm64`/`lib/arm64-v8a` 的 ELF，自行验证像 `ksud` 的二进制（版本/help 且有超时），不信任调用者提供的路径。注册成功输出唯一 `EK_STAGE_REGISTERED` 收据并退出 0。

## 5. 两种装载器的边界

| 模式 | 解析/修补/装载 | 允许的实现位置 | 注册与恢复 |
| --- | --- | --- | --- |
| `kopatch → finit_module` | 从所选管理器 APK 提取 `manager.ko`/`ksud`；用完整符号表与 KASLR slide 给 `manager.ko` 打补丁；把补丁后的 KO 传给 `ek-loader load`，由 `ek-loader` 调用 `finit_module` | 仅 `ek-extractko` 抽取、`ek-loader` 修补/装载 | `ek-loader` 报 `MODULE_LIVE=1` 且 finalizer 独立回读 `/proc/modules`；随后 `ksu_stage.sh` 尝试绑定，失败不否决存活模块，最后恢复并回读 enforce |
| `late-load` | 不修补、不由 ExtractKit 直接装载主 KO；把所选管理器的 `ksud` 交给其 late-load 流程 | 仅所选管理器的 `ksud`（由 `ksu_stage.sh` 调用） | stage 在 `REGISTER_ONLY=0` 走 late-load；finalizer 同样以绑定证据或实时 `/proc/modules` 模块存活验收，并恢复回读 enforce |

红线：

- 漏洞引擎中不得保留 `finit_module`、`init_module`、`delete_module`、`kmod` 装载、管理器 APK 解析/`ksud` 解析/调用、`ksu_stage` 注册调用或写回 enforcing 的路径；上游代码若自带，适配时要删除或隔离为不可达并删掉调用，不只把日志改掉。
- 现役 99491/143204/97935 的 `fingerprint.json` 用 `required`/`forbidden` 标记拦截已知旧装载名和关键函数；改引擎后保留这些负向约束，不要为了让指纹通过而删掉 `forbidden`。全仓静态检查之外的核心依据仍是逐行人工审查引擎，特别是 `#ifdef`、编译目标、宏和失败分支。
- `ek-loader` 是共用装载工具，不内置某条漏洞链的引擎，也不自行下载/选择管理器；`ek-extractko` 只做从已安装 APK 抽取；二者都不能代替 finalizer 做选择或恢复。
- 不要再新增「小 finalizer」/第二套注册脚本。全链路统一入口是 `stage/ek_finalize.sh`；特殊链路需要私有步骤时放进引擎提权窗口内，或作为 finalizer 明确分支，并保持同样的证据与恢复约束。

### 5.1 C 化边界（9.765 核对）

- **漏洞引擎**：98260（`timer.c`）、143204（旧 `uar.c` + 新 Honor 六文件）、97935、99491 为 C；53361 与 99235 是独立 Rust crate，可修改、可离线重建，未改写为 C。原因不是缺少可见性，而是两者已有窗口实测与专项回归；仅换语言收益低、重写原语风险高。
- **编排层**：各链 shell 脚本只做推送后启动、日志转发、收尾；统一 finalizer 与 KSU stage 是共用纯文本脚本；微内核管理器/装载器本身是预编译资产。故当前是“C/Rust 引擎 + shell 编排 + 共享 finalizer”，不是全仓单一语言。
- **9.763 减文件**：98260 公共日志脚本内嵌进 `ek98260_chain.sh`，删除 `ek98260_common.sh`；没有减少漏洞原语、依靠的最终校验或统一装载职责。
- **9.765 核对**：原生引擎与档案字节未变；改动集中在生产展示、可用性门禁与 Honor 档案解析（`EkHonorProfile` 镜像 C 侧词法/几何门，`EkHonorProfileTest` 锁定官方 75 键通过、错 release/未知键/非法值/错几何拒绝）。

## 6. 现役链路的接入点与差异

| 链路 | Runner / 启动物 | 状态与档案选择 | 交接特点 |
| --- | --- | --- | --- |
| 53361 | `Ek53361.kt`；`EK-53361` + `ek53361_chain.sh` + 薄 `ek53361_post.sh` | `Ek53361Table` 或本机生成；随包 29 份（28 个 6.x + 历史 g19a），5.15 无可用适配、门前拒绝 | Rust 引擎；`post.sh` 只做 `sigclear` 可见性/权限清理并交统一 finalizer，不装载不注册 |
| 99235 | `Ek99235.kt`；`ek99235` + `ek99235_chain.sh` | `Ek99235Table` 或本机符号 + `EkProfileForge.forge99235` | Rust 引擎；自身窗口清 `sig_enforce`，成功后交 finalizer；`tef_flags` 核验按匿名 union 中 `sm_ref/tm_ref` 真实相邻字段判断 |
| 99491 | `ExtractEngine.kt`；`ek99491tracefs-6.6` | `WacomBuiltin`、本机标定、`WacomCalibStore` | 上游 tracefs 三对象完整引擎（`exp.c`+`ko_patch.c`+`ksu_boot.c`），`--mode tracefs`；Runner 同时提供 `EK_FINALIZE_SH` 与 `EXTRACTKIT_FINALIZE_SH` 变量，旧 `ko_syms_check` 启动自退检查已从 exp 删除；真正装载仅 finalizer/loader |
| 143204 | `Ek143204.kt`；`uar`（旧）/ `uar-honor`（g160）+ `ek143204_run.sh`（无 post 脚本） | `Ek143204Table` 或自定义标定；完整 release 整串匹配 | C 引擎，stage B 清 `sig_enforce`；到窗口后交 finalizer。仅 `6.6.139-android15-8-g160d27909d27-abogki586174352-4k` 走 Honor hybrid（完整六文件源在 `payload/src/ek143204-honor/`，`--profile --hybrid`）；删除上游 helper 装载/私有日志，保留独立 keeper 保活并经 `EK_FINALIZE_SH` 交统一收尾。其余 27 档继续旧 `uar`，不伪称 Honor 引擎支持它们 |
| 98260 | `Ek98260Runner.kt`；官方 timer `bin/ek98260` + `ek98260prep` + 单文件 `ek98260_chain.sh`（日志助手内嵌） | 随包 30 个精确 profile；本机镜像可标定并保存 17 键运行期 profile | 官方 timer；凭据子进程 re-exec 自身时用 `environ` 保留 `EXTRACTKIT_98260_PROFILE` 与 `EXTRACTKIT_FINALIZE_SH`（不能只传 PATH），否则会丢 profile 或收尾路径；finalizer 负责两种装载 |
| 97935 | `Ek97935Runner.kt`；`bin/ek97935` + `ek97935_chain.sh` | 优先本机标定保存的 `ek97935-g<token>.profile`，回落本链随包 30 份独立档案，精确 release；其它拒绝 | tracefs kmem/UHID/IPv6/named-trigger UAF/kprobe 写原语；9.762 起最终窗口记录实际 `enforce=0/1`，两者均放行后再调用 `EXTRACTKIT_FINALIZE_SH`。引擎前段开窗仍会尝试写 Permissive，不能宣称全程 enforcing；父引擎打印 `EK97935_ENGINE_PARKED` 驻留保对象，Runner 读到 `EK97935_RESULT=` 终结行即停读且不杀驻留引擎 |

各链具体漏洞原理、真机日志证据、哪些档只做过静态标定都在 [CHAIN-AUDIT.md](CHAIN-AUDIT.md) 与 [CHANGELOG.md](../CHANGELOG.md)；不要从上游 README 的宣称推断本仓库支持某内核，以 `ChainGate`、Runner 的 `SUPPORTED`、资产 profile 与回归测试为准。

## 7. 接入新漏洞的步骤与改动清单

### 第 1 步：确定范围、来源与许可

1. 先固定上游 commit 与许可证，整理它实际依赖的原语、内核版本/配置、所需符号/BTF 字段与已知限制。上游代码、构建器、预编译二进制和说明文档要分开评估。
2. 以本机 `D:/boot` 的 raw Image 为适配范围：按 `uname -r` 完整 release 去重，不把旧 MANIFEST 或上游自带版本清单当成本机存在。每个目标生成独立档案并逐个核对；无镜像/无字段的目标拒绝，不用相似 KMI 猜。
3. 在文本中区分「静态标定/离线构建通过」「真机到达 uid=0（enforce=0 或 1 如实记录）」「真机 finalizer 装载/注册成功」，不能把前者写成后者。

### 第 2 步：落下可改完整源码与可重建资产

1. 源码放 `payload/src/ek<编号>/`，保留上游版权/许可头；适配改动用清楚注释说明（删除了哪段内建装载、为什么）。C/Rust 依赖能离线编译，避免依赖构建期外网。
2. 在 `tools/` 提供/更新重建脚本（参考 `rebuild-97935.sh`、`rebuild-98260.sh`、`rebuild-99491.sh`）。需要可重复产物：固定 NDK/API/CFLAGS/链接顺序，strip 后做两遍比对。注意各链工具链不同（99491 使用 NDK r29/API24 动态 PIE；97935/98260 使用 r27b 静态），不要把某链 flags 盲目复制到另一链。脚本只打印产物路径不算双遍验证，必须真的编译两遍或手动重跑比对哈希。
3. 资产放 `app/src/main/assets/payload/ek<链>/`，保持 `docs/ASSETS.md` 的三级结构与命名历史风格；profile 为 `<链>-g<token>.profile`（`<链>` 如 `ek97935`），runner 只能从自己链的 profile 目录取。共用全量 kallsyms 放 `payload/ksyms/ek-g<token>.ksyms`，单链档案绝不能借用另一链的 profile 目录。
4. 在 `payload/PROVENANCE.md` 写清上游、许可证、自己的改动范围、构建命令与是否逐字节可重现；更新 `THIRD_PARTY_NOTICES.md`。

### 第 3 步：从引擎切掉装载与注册（逐行审查）

这是适配的核心，不是在 finalizer 外面套一层日志。对新引擎逐函数检查：

- 删除/移除：所有 `finit_module`/`init_module`/`delete_module`/模块加载封装、内嵌管理器镜像或模块加载数组、APK/管理器解析、`ksud` 查找/调用、`ksu_stage`/注册/授权函数、对 `/data/adb` 的写入、写回 `/sys/fs/selinux/enforce=1`、fork 子进程执行装载脚本或 shell 收尾。仅让调用点不可达不一定会从二进制消除符号，需同时删代码并检查最终 ELF。
- 保留但收紧：漏洞原语、为获得 permissive 窗口所需的 `sig_enforce` 清零（必须仅在自身窗口、用完整符号表或本链读改写原语并回读 0；缺符号则失败/跳过该路径并阻止继续）、到 `uid=0` 的凭据写与回读、内核对象保活。清 `sig_enforce` 不等于可以提权，若引擎选择打开窗口，回读 `enforce=0` 是该引擎的窗口条件，不是统一 finalizer 的前置，也不是成功注册证据；现役引擎仍各自执行该步骤。
- 交接：窗口成立后只从环境读取 Runner 指定的 finalizer 路径（按该 Runner 的接口，如 97935 的 `EXTRACTKIT_FINALIZE_SH`，99491 的 `EK_FINALIZE_SH`/`EXTRACTKIT_FINALIZE_SH`），用 `/system/bin/sh` fork/exec 调用并传必要环境（`slide` 等）。父进程如需驻留，打印明确 parked 标记并 sleep/pause，不再写内核原语；不能退出后让对象失效再让 finalizer 装载。
- 失败策略：提权/窗口/交接失败要给出明确阶段标记，不假装成功、不自行 fallback 到另一引擎或装载器。如果原语依赖异步回收，确保所有失败路径也不会留下仍会继续写 cred/内核内存的子进程。
- 完成后人工逐行审阅新增引擎与 Runner/脚本，并用符号/字符串扫描最终 ELF 对照 `fingerprint.json` 的 `forbidden`。

### 第 4 步：档案、符号表与失败关闭

1. 为每个目标生成该链独立 profile：数值来自真实 Image 的 BTF、kallsyms、反汇编/数据流；release 用完整 `uname -r` 字符串，不能用 KMI 或前三位版本代替（唯一有明确映射逻辑的历史特例按现有 Runner 测试处理）。字段偏移要按本链实际访问结构的方式确认，不能从别链模板继承后只改 release/uid；错误偏移会让写原语写空或破坏无关字段。
2. 每个字段记录来源/含义；运行时 profile 解析未知键可以忽略，但缺少必需键、长度超限、编码错误、负值格式不合法或 release 不符都必须拒绝。给 Runner 加前置校验与门禁分支，未支持时推送零文件。
3. 决定随包档案还是本机标定：若提供本机标定，生成器必须从真实导入镜像取数并保存为同命名规则的档案，运行期仍严格按 release 读回；不能用「存在任意符号表」冒充链路可跑。当前六链均可由标定页生成并保存本机档案（Honor g160 新引擎只校验其官方全键档案，不伪装成 legacy）；运行期仍需严格按 release 读回，未命中本机档案才回落随包集合，皆无则在 `ChainGate` 和 Runner 同步拒绝。
4. 符号表：明确引擎与 finalizer 需要的符号；共用全量表按 token 放 `payload/ksyms/`，不要为每个链复制体积巨大的表，也不要把不完整子表当全量 kallsyms。finalizer 的 `ek-loader patch` 需要覆盖模块的全部 UND。

### 第 5 步：链启动脚本协议

新建 `payload/ek<链>/scripts/ek<链>_chain.sh`，只负责托管与解析结果：

- 读取 Runner 传入的工作目录、引擎/脚本/profile/符号路径、选择的环境；不自行挑选另一个 profile 或装载器。
- 引擎退出码由托管子 shell 捕获并原子写完成文件；父脚本轮询日志增量、finalizer 完成行、引擎 parked/fail 标记或完成文件。禁止用 `kill -0` 判断 root 引擎是否活着，禁止无条件重跑/强杀驻留引擎。
- 收尾需要 stage 时只通过 Runner 指定的 `ek_finalize.sh`，不直接调用 `ek-loader`/`ksud`/`ksu_stage.sh`。日志统一带链前缀，只输出一次最终结果；成功只从精确 finalizer 收据（或本链强验证）得到，不能用「没有报错」或退出码 0 代替。
- 失败输出要带具体原因和尾部日志，让 Runner/界面能诊断；不要打印泛化的 WACOM 等其它链文案，也不要引用不存在的旧脚本名。

### 第 6 步：Kotlin/UI 接线（漏一个都不可用）

| 文件/位置 | 要做的事 |
| --- | --- |
| `ChainGate.kt` | 给 `ChainKind` 加成员；在 `ChainGate.block` 的 `when` 增加本链精确门禁（profile/引擎/脚本存在与 release 规则）。不要默认 `else` 放行。 |
| 新增 `Ek<编号>Runner.kt` 或扩已有 Runner | 定义 asset 前缀、运行目录、`SUPPORTED`/profile 选择、`run(...)`；查 kind/manager/profile/syms/engine/script 后 `ManagerAudit.deploy` + `ensureFiles` 推本链与共用文件；设置环境变量启动；按精确 finalizer/链标记收集失败；返回 `Outcome`。失败前置用 `Outcome(false, stage, reason)`，不抛异常让界面卡住。 |
| `RunModel.kt` | 增加选中状态/`selectedChainKind` 的偏好映射；在 `beginRun` 的 `when(plan.kind)` 路由到新 Runner；在 run 方法末尾调用 `settleOnModule(managerPkg, outcome)`（当前该调用 6 处，新增链变 7 处）。保持“不因已有模块跳过本轮”。 |
| `GlassMainActivity.kt`、`GlassSheets.kt` | 生产 UI 的链路选择列表 `RowItem`/显示名、描述、持久化 `useEk<编号>`；Activity 读取偏好并传给 RunModel/backend 路由。照现有 97935 的接入方式核对所有 `when`/读取/回写。 |
| `RustUiHost.kt`、`ui-rust/src/scene.rs` | 仅实验 UI 的 flags/场景；若测试或实验路径需要同步则改，但不要用它替代生产 Compose 接线，也不要做完这里就宣布 UI 完成。 |
| `PayloadCatalog.kt` 等资产注册处 | 若本链引擎/包大小或 SHA 被 Kotlin 固定列出，同步新值；否则相关测试仍可能校验旧哈希/条目。 |
| `payload/artifacts/fingerprint.json`、`tools/check-artifacts.py` | 新出厂二进制加入指纹条目（`size`、`sha256`、`origin`、`reproducible`、`required`、`forbidden`）；有固定重建约束的补负向标记。`check-artifacts.py --write` 更新基线；不要删除旧约束使检查变松。 |
| 测试 `app/src/test/kotlin/com/extractkit/app/` | 加资产/门禁/映射/脚本/边界测试；更新硬编码计数或名称。当前已有例子：`RunModelTest` 对 `settleOnModule(managerPkg, outcome)` 计数为 6、对 `ChainKind.values().size` 断言为 6；`Ek97935AdaptationTest` 校验 30 档映射/资产字符串；`Ek98260` 测试断言 `SUPPORTED.size==30`。新增链后同步这些期望，不能为了过测而删断言。 |
| `docs/ASSETS.md`、`COVERAGE.md`、本文件、`README.md`、`CHANGELOG.md`、`PROVENANCE.md`、`CHAIN-AUDIT.md` | 同步当前链路、档案数量/覆盖、来源、测试结果和真实未验项。README 保持当前用法；历史只放 CHANGELOG/审计并标日期。 |

### 第 7 步：静态、离线与发行验证

至少一次性跑完下表并在交付说明里记录读数：

| 门禁 | 命令/检查 | 通过标准 |
| --- | --- | --- |
| 权威资产清单 | `python tools/gen-sums.py`（改资产先 `--write`） | 所有文件哈希匹配，且两份 `SHA256SUMS.txt` 一致 |
| 指纹/边界 | `python tools/check-artifacts.py`（新增/改二进制先 `--write`） | 所有固定资产大小、SHA、`required`/`forbidden` 约束通过；不得删约束规避 |
| stage 同步 | `python tools/gen-ksu-stage.py --check` | `ksu_stage.h` 与脚本一致 |
| 注释/脚本语法 | `python tools/check-comments.py`；相关脚本 `sh -n` | 注释嵌套/脚本语法通过 |
| Kotlin 结构 | `python tools/check-kotlin.py` | 大括号/结构检查通过 |
| 重建一致性 | 重跑对应 `tools/rebuild-*.sh`（99491 脚本自带双遍，其余另跑一次 `sha256sum`/`Get-FileHash` 对比） | 两次产物逐字节相同，资产与指纹同步 |
| 单元测试/Release | JDK 21 下 `sh ./gradlew --offline testDebugUnitTest assembleRelease` | BUILD SUCCESSFUL，0 failures/0 errors；skipped 数如实说明 |
| APK 核验 | `aapt2 dump badging`、`apksigner verify --verbose`、`zipalign -c -P 4 4`（工具按本机路径） | 包名/版本正确，v2 签名通过，对齐通过，ZIP 条目 CRC 正常，声明版本与 APK 内资产一致 |
| 真机（若可用） | 每档对应内核实际跑所选链 + finalizer；收集完整日志 | 到达 uid=0（enforce 为 0 或 1 均接受并如实记录）、finalizer 收据、两项界面成功证据与日志一致；无真机则明确写「真机未验」，不得用静态标定代替 |

APK 验收通过后再把 `app/build/outputs/apk/release/app-release.apk` 复制为根目录 `ExtractKit-<versionName>.apk`，以实际 `sha256` 为准并在 README/CHANGELOG 记录；不要先改文档版本号再忘覆盖 APK。

## 8. 易错点与排障顺序

1. **成功显示与链收据不一致**：先看 `RunModel.settleOnModule` 的两项正向证据，再看链收据是过程诊断。不要为了「统一」把 `success` 改成 `outcome.ok`；也不能放宽引擎到窗口即停/门禁。
2. **真机已 root（无论 enforce=0 或 1）但显示失败**：先确认日志中是否实际进入 finalizer、finalizer 是否打出一行 `EK_FINALIZE=...`，再查 Runner 正则与脚本完成判定。若脚本用 `kill -0` 判 root 引擎存活、输出被 `| tee` 掩掉退出码、或把引擎 parked 当退出，优先修这些，不要归咎内核漏洞。
3. **载荷启动即退**：检查引擎是否仍保留上游必检的占位函数（例如 99491 旧 `ko_syms_check` 占位 `return -1`）、缺 profile/符号、Runner 管道退出码；删除/修复调用源或给正确输入，不能把占位改成假成功。
4. **环境变量丢失**：凭据降权/重执行子进程、fork+exec 收尾时只传 PATH 会丢 profile/finalizer 路径。对照 `timer.c` re-exec 和引擎 handoff，显式传 `environ` 或 Runner 约定变量，并有回归测试。
5. **档案覆盖了但运行无效**：检查 BTF 字段偏移、结构大小、对齐、union 成员、call site 低 21 位、所需符号是否来自本次 release 的完整表；不要跨 KMI 猜值。`Ek98260Profiles.parse`、`WacomCalib.validate` 一类校验必须同时用于存盘与读回。
6. **只改 ui-rust 看不到变化**：生产入口是 Compose `GlassMainActivity`/`GlassSheets`，检查 Manifest 和偏好键；同时检查 `ChainKind`/`RunModel`/测试计数。
7. **测试只测了 grep 文本**：静态断言能防旧装载名回流，但不能替代逐行审查和一次完整离线构建；真机结论只能由真机日志给出。两者都在交付前过一遍。

## 9. 当前已知未完成项与诚实标注

- **CVE-2026-99490 停用**：已移出 `ChainKind`/生产路由。旧随包引擎内建 `finit_module`，且旧 `credload` 只做 caps 修改、真正 root 由模块/`ksud` 提供，未证明装载前到 `uid=0`（是否打开 Permissive 由新引擎设计决定，但统一收尾不再强制要求）。恢复前须有完整可改源、经过审查的提权段与统一 finalizer 路径。
- **CVE-2026-53361 5.15**：两颗 5.15 目标没有可靠适配，门前 fail-closed；不要从 6.x 档案复制。
- **静态标定不等于真机成功**：97935 随包 30 档与新增本机标定重放（6.12 gdf8、5.15 g6cd）、Honor 新增运行字段、53361 析构字段与 99235 严格 profile 改动都经过离线回归与构建；真机尚未逐档验证，具体只有哪些有历史真机证据以 `CHAIN-AUDIT.md`/`CHANGELOG.md` 为准。
- **参考项目隔离**：MagicRoot 仅作为 98260 研究参考；其 `rootd`、socket 收尾或在漏洞进程内 `finit_module` 的分支没有引入本仓库。不要为了「效果更好」把链内装载带回来。
- **版本/工作区**：离线构建过、签名过、真机验过是三件不同的事；根 APK 只有在当前版本全部离线闸门通过并复制后才是本版交付物。
