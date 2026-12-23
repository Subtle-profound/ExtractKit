# 99235 相对上游的改动与优化

> 本文逐条说明 ExtractKit 的 99235 引擎相对上游 **Aoki-Shinshi/CVE-2026-99235** 改了什么、为什么改。原理见 [CHAIN-PRINCIPLES.md](CHAIN-PRINCIPLES.md)。上游按 MPL-2.0 授权，SPDX 头与 Copyright (C) 2026 Aoki-Shinshi 在 `engine/src/main.rs` / `profile.rs` 逐字保留。

## 0. 对照基线与核心原则

| 文件 | 上游 | 本地增强 | 用途 |
| --- | --- | --- | --- |
| `src/main.rs` | 48,265 B / sha256 `b8bb6146…e0c4f3` | 58,733 B / sha256 `4197b296…2257` | 引擎主逻辑 |
| `src/profile.rs` | 12,289 B / sha256 `b8a5af9e…570c592e2` | 13,731 B / sha256 `2243112d…df4cac` | 逐内核链接地址表 |
| 逐字 diff | — | main +387 行 / profile +83 行 | 全部为外围改动 |

**核心原则：漏洞利用的写原语一行未改。** 以下逐字来自上游，本地增强完全没有触碰：

- tracefs hist `field_var` UAF 的构造与 `onmatch` 引用持有；
- AF_UNIX skb（kmalloc-2048）重占与三个嵌套伪造结构；
- 进程内 99163 reader 回读闸门；
- `tracepoint_probe_unregister → __static_call_update` 的八字节写 `*(u64 *)tp->static_call_key = tp->iterator`；
- `class->reg` 指向真实 `trace_event_reg` 的 CFI 绕过；
- 五笔写序列（`ok_to_free=0 → selinux permissive → real_cred → cred → enforcing 恢复`）及其顺序。

所有改动只落在四类外围：**内核适配、slide 获取、运行模式、编排与安全闸门**。这样做的理由与 99490 的教训一致：写路径是上游在 6.12.81 上验证过的精确代码，任何"优化"写路径都会把已验证的利用变成未验证的猜测。

## A. 内核适配：6.12.58 → 6.6.139（Android 15 GKI）

上游默认 profile 是 `RELEASE_G142 = 6.12.58-android16-6-g142ddad31e60…`（6.12 / Android 16）。目标是 `6.6.139-android15-8-g160d27909d27…`（6.6 / Android 15），跨一个大版本，结构偏移不同，必须重标定。

**A1. task_struct / cred 结构偏移**（main.rs 4 处常量）：

| 常量 | 上游 (6.12 g142) | 本地 (6.6.139) | 来源 |
| --- | --- | --- | --- |
| `T_CRED` | `0x900` | `0x820` | 6.6.139 BTF |
| `T_REAL_CRED` | `0x8f8` | `0x818` | 6.6.139 BTF |
| `T_TASKS` | `0x638` | `0x550` | 6.6.139 BTF |
| `T_PID` | `0x708` | `0x618` | 6.6.139 BTF |

这四处是"换内核必须改"的硬适配： cred 偏移错一笔，五写的第 3/4 笔就写到错误对象上，轻则无 uid 0，重则破坏相邻 task 字段。

**A2. 默认 profile 从 `Profile::g142()` 改为 `Profile::target()`**，7 个链接地址全部取自目标 boot.img 内嵌 vmlinux：

```
trace_event_reg        0xffffffc0801811a8
global_trace           0xffffffc082236fb0
named_triggers         0xffffffc082239140
trigger_hist_cmd       0xffffffc082239658
init_task              0xffffffc08219e080
ok_to_free_tracepoints 0xffffffc0823c007c
selinux_state          0xffffffc0823db420
```

配套新增 `RELEASE_TARGET` 常量、`Profile::target()` 构造、`target_profile_has_the_extracted_links` 单测，把标定值钉死在代码与测试里。

## B. slide 获取：解耦 + 多级兜底

上游只接受命令行传入的 `<slide_hex>`，KASLR 偏移由调用者负责。Android user build 上 `kptr_restrict=2` 让 `/proc/kallsyms` 全 0，调用者拿不到 slide。本地增强把"拿 slide"做成独立、可兜底的能力。

**B1. `kallsyms_address()` + `derive_slide()`**：从 `/proc/kallsyms` 读 `init_task` 或 `_text`，用 `runtime − link` 算 slide（arm64 上所有符号统一偏移）。userdebug 机器可直接用。

**B2. `leak_slide_from_stacktrace()` + `parse_stack_page()`**（约 180 行，本地新增的最大单块）：user build 下从 `rss_stat` 的 `stacktrace` trigger 经可读的 `trace_pipe_raw` 泄漏一个 text 指针。实现细节：

- 遍历 0..8 号 CPU 的 ring buffer 页，解析 `TRACE_STACK`（type 4）记录的 `caller[]`；
- 对每个 caller 尝试 `RET_ITER = __traceiter_rss_stat+0x54` 与 `RET_MM = mm_trace_rss_stat+0x70` 两个返址，得到候选 slide；
- 三重过滤：slide 必须 `2MB` 对齐（`(s & 0x1f_ffff) == 0`）、`caller[0] − slide` 必须落在 `trace_event_raw_event_rss_stat` 的 `[start, start+0x2000)` 窗口、栈里至少 6 个且几乎全部 caller 减 slide 后落在 `_text.._text+0x2500000` 镜像内；
- 对所有 CPU 的候选投票取众数，最后恢复 `stacktrace`/`enable`/`traceon` 原值。

**B3. `auto` 参数**：`main()` 的 argv[1] 接受 `<slide_hex|auto>`。传 `auto` 时走 `derive_slide()`（其中 stacktrace leak 仅在 `release == RELEASE_TARGET` 时尝试，避免在别的 release 上用错返址常量）。

**B4. App 侧的关键决策——不用 auto，改用本项目自建的 `kaslrleak`**（`chain.sh` L30-55）。这是优化里的重点，完整原理见 [KASLRLEAK.md](KASLRLEAK.md)：

- 本机 `kptr_restrict=2` 且 release 不是 6.6.139 ⇒ harness 内 `auto` 那条路（stacktrace leak 受 `release==RELEASE_TARGET` 限制）在本机必失败；
- 于是把 slide 获取**解耦到本项目自建的 kaslrleak 工具**：它靠 UHID 堆/文本指针泄漏算出 `slide = text − worker_cfi_link`（2MB 对齐校验），9.541 真机实测 `slide=0x13e5c00000`。源码在 `hidleak.rs::leak_slide` / `leak.rs::kaslr_slide` / `main.rs::kaslrleak` 子命令，是本项目自己的实现；App 随包下发完整 KASLR 定位引擎调用该子命令，取 `slide=0x…`，失败重试 3 次；
- 9.543 曾把它拆成独立小工具，结果 LTO 布局改变导致 UAF 竞态漂移、读不出 `report 3`，9.546 已删除并回退到完整引擎——这是"优化失败后主动回退"的记录；
- slide 来源优先级：`EK99235_SLIDE` 手动覆盖 → 自建 `kaslrleak` → `auto`（仅留兜底痕迹）。99235 只走自己的 slide 来源，绝不读其它链路共享的 slide 文件。

## C. 运行模式扩展：root / shell / cmd

上游固定"跑完五写 → `finit_module` 装 KO"。本地增强增加三种模式（`CVE99235_MODE`），让同一份写原语能服务不同阶段：

| 模式 | 行为 | 用途 |
| --- | --- | --- |
| `root` | 五写后 fork 子进程跑 `/system/bin/id`，打印 uid，不装 KO | 证明凭据交换成功（fork 让子进程继承伪造 cred，同时 `cred->usage++` 避免回收） |
| `shell` | 五写后用 `fcntl(fd, F_SETFD, 0)` 清掉 AF_UNIX skb 的 CLOEXEC，保住承载伪造 cred 的 socket，再 `exec /system/bin/sh -i` | 拿到交互式 root shell（SELinux 仍 permissive） |
| `cmd` | 五写后跑 `CVE99235_CMD` 指定的命令，然后走自清理 | 在 uid0+permissive 窗口内执行 `ksu_stage.sh` 装管理器，或跑诊断命令 |

配套改动：新增 `fcntl` 的 extern 声明；`kofd` 改为 `Option<File>`（root/shell/cmd 不打开 KO）；`finit_module` 调用改成 `if/else` 分派，只有默认模式才真正 `syscall(273, …)`。

**C1. cmd 模式的 slide 侧信道**（9.535）：exec 子脚本前，把解析出的 slide 写到 `CVE99235_SLIDE_FILE` 指向的文件。这样 `ksu_stage.sh` 的 `bindko` 步骤能拿到 slide 去绑定 UND 符号，不必依赖 App 通过 UserService 竞态推送 slide 文件。这是一个可观测性/可靠性的优化——把"时序竞争"改成"确定落盘"。

## D. 安全闸门：写前拒绝

**D1. release 校验**：没有从环境变量载入 profile 时，若 `running_release()` 与 `Profile::target().release` 不符，在**任何内核写之前**打印提示并 `exit 78`，逃生口 `CVE99235_IGNORE_RELEASE=1`。避免拿 6.6.139 的链接地址去打别的 release（地址错位是 panic 高发原因）。

**D2. profile 严格解析延续上游**：`CVE99235_PROFILE` 为空一律报错（文案从 "refusing g142 fallback" 改为 "refusing default profile"，与新的默认 profile 对齐）；7 键缺一即拒。上游原有的 `exit 70/78` 语义保留。

## E. App 侧编排优化

这些不在引擎源码里，但属于"相对上游做了什么"的一部分：

- **统一锻造器 `EkProfileForge.forge99235Text`**（`payload/kotlin/`）：7 个键全是 kallsyms 绝对符号，所以对任意新内核可以从符号表**全精确**现场锻造 profile——这是 99235 相对其它链路（含 99490）最大的标定优势，不需要猜函数内 code-site 偏移。
- **内置表 `Ek99235Table`（16 条 profile）**：按 `uname -r` 的 `g<12hex>` token 精确匹配，覆盖主流 release；表外内核走锻造器现场生成。
- **装管理器统一判据**：9.542 起 99235 复用 99491 那套 `ksu_stage.sh`（管理器自家 `ksud` late-load），不再走旧的 `post.sh`。这样日志里不再出现旧链路的 `EK*_*` 前缀，判据统一为 `KSU_LOADED` 字面行，避免多链路日志串味。
- **chain.sh 编排**：`CVE99235_MODE=cmd` + `CVE99235_CMD="sh $STAGE"`，把五写与装管理器串在同一个 uid0+permissive 窗口内；全程导出 `EK99235_*` 阶段日志便于真机判读。

## F. 刻意保留与未做

- 上游 SPDX-License-Identifier / Copyright 头、五写顺序、写原语、99163 读取器接口——逐字保留；99163 reader 的第三方出处在 `ACKNOWLEDGEMENTS.md` 单独致谢。
- **没有**为 99490 那样的"跨大版本强行跑"留退路：99235 的 release 闸门（D1）就是为了防止在未标定内核上盲打。
- **没有**把栈泄漏（B2）当作主路径：它在自己的 target release 之外不启用，主路径始终是可控的 `kaslrleak` 子命令。

## 改动清单速查

| # | 改动 | 类别 | 为什么 |
| --- | --- | --- | --- |
| A1 | 4 个 task/cred 偏移改 6.6.139 BTF | 适配 | 换内核必需，错则写错 cred 对象 |
| A2 | 默认 profile → `target()`，7 键 + RELEASE_TARGET + 单测 | 适配 | 上游默认 6.12 不能打 6.6 |
| B1 | kallsyms_address + derive_slide | slide | userdebug 直接拿 slide |
| B2 | stacktrace leak（约 180 行，投票过滤） | slide | user build `kptr_restrict=2` 兜底 |
| B3 | `auto` 参数 | slide | 命令行可选自动 |
| B4 | App 改用**本项目自建 kaslrleak**（UHID 泄漏，9.546 回退独立工具） | slide | 本机 auto 不可用；独立工具 LTO 布局失败；见 KASLRLEAK.md |
| C | root/shell/cmd 模式 + kofd Option + fcntl | 模式 | 一份写原语服务验证/shell/装管理器 |
| C1 | `CVE99235_SLIDE_FILE` 侧信道 | 可靠性 | bindko 拿 slide 从竞态改落盘 |
| D1 | release 校验 exit 78 + 逃生口 | 安全 | 写前拒绝错内核，防 panic |
| D2 | profile 空值/缺键严格拒绝 | 安全 | 延续上游严格解析 |
| E | 锻造器/16 表/ksu_stage 判据/chain 日志 | 编排 | 全精确标定 + 多链路日志隔离 |
| — | 写原语/五写/99163/SPDX 头 | 未改 | 上游已验证核心，刻意不动
