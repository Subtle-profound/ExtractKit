# 9.756：boot 范围 53361 / 98260 标定台账（含 9.755 历史记录）

9.756 以 `D:/boot` 的 34 个镜像 / 30 个唯一 release 为范围：98260 为 30/30（`tools/calibrate-98260.py` 从真实镜像重算，30 份 17 键档案，新增 g12ec、g142、g42fcf、g6cd、g890、gd1cd、gdf8 共 7 份；原 23 份值逐项不变）；53361 为 28/30（新增 g01d7b7f7ad74，`cred_uid_off=0x4` 经 BTF 核实），两颗 5.15（gd1cdcc28f0f7、g6cd3806ca286）无可用 53361 实现而 fail-closed，不写入表。另保留不在 boot 范围的历史 g19a495a97bff 53361 档案，合计 29 份；31 张共用完整符号表均入包。以上仅真镜像离线标定，尚未真机验证新增档或 5.15；99490 仍停用。

9.755 的 99491 档案：`TracefsProfile` 统一生成上游 `adapt/honor-fleet` 标准 105 键（87 数值 + 18 字符串），不再保留 9 个本地 direct-vals 键。模板 `ek99491tracefs-profile-6.6.json` 为 3,214 B / `21fc4ad351fcb0b87cc16ec5dd25d6600b341ad5111814bfec4835d195c81cee`，取自真实 g554 镜像；`profiles/` 的 28 份图库均由各自镜像的 BTF + kallsyms + 机器码重算并全部通过 `WacomCalib.validate`（无缺键、无重复、无未知键）。23 份 6.1/6.6 legacy 档案按旧 handler 路径记 `input_handle_size=80`、`input_handle_events_off=40`、两 KCFI 为 0，并用真实符号填 `sym_ihe_default` 槽（本实现优先 `input_inject_event`，上游脚本优先 `input_handle_event`；legacy 不使用该槽）；5 份 6.12 新引擎档（g142、g42fcf、gdf8、g5fd、g890）用真实 KCFI 入口前哈希、`input_handle_size=88` 和 `prepare_creds` 的 kmem 分配低 21 位。`cred_req/cred_bytes` 随 BTF 实际尺寸（g554 为 184），全部档案已重生成；没有内置 28 档之外的离线保证。现役 `exp.c` 仍为 9.754 恢复的完整上游 6131 行 / 131,704 B / `e9d6d715f0a4a8edf00e0e8941e9d68ac543b26500b9953fe3bcea7f771e3170`，本轮不改写 cred/caps 后半段；旧 114 键缓存被 `WacomCalibStore` 的 schema 门禁过滤，须重新标定。真机证据只到 g554 的 9.754 载荷 uid/euid=0 + permissive、`/proc/modules` Live 与 `su` 可用；管理器授权未确认、verified=false，其他 27 档及 5 个 6.12 档未逐机验证；99490 停用。以下为历史记录。

9.753 的 99491 恢复 Aoki-Shinshi 上游 tracefs non-mainline 完整引擎（三对象 exp.c+ko_patch.c+ksu_boot.c），cred/caps 后半段重新由 pchain/uchain/oracle 写；私有 direct-vals/ambient 路径已删除。恢复后的上游 `profile_validate` 要求 87 个数值键与 18 个字符串键全部存在且值合法；已逐份核对随包模板和 28 份内置档案（每份 114 键，必需键零缺失，9 个私有扩展键被上游解析器当未知元数据忽略）。新资产 131,704 B / `e9d6d715f0a4a8edf00e0e8941e9d68ac543b26500b9953fe3bcea7f771e3170`。无真机复测；以下 9.752 起为历史记录。

9.752 的 99491 通用能力提权收尾：9.751 真机确认载荷到达 uid/euid=0、窗口 permissive，但 finalizer 创建私有目录失败并 `rc=6` 回滚 enforcing。`exp.c` 新增 `arm_ambient_for_exec`，在 exec 前核对 `permitted/effective` 边界、设置并回读 `inheritable`、逐位 `PR_CAP_AMBIENT_RAISE`；父进程七处 `cred` 写入同步通用位图，ambient 位由最后写入清零，子进程 exec 前复验并在不一致时打印实际集合。C 运行时和 Kotlin `WacomCalib.validate` 均拒绝 `cred_cap_effective_off<10` 或越出 `cred_req` 的位图窗口；28 份内置档案全部过契约并逐份验七个写入起点。重建资产 44,768 B / `3856d6048bdd83c97a4a84596b519b9351c9a1bd470b547cbd8763ddb11d8b8d`；102 套 / 462 tests / 0 failures / 0 errors / 15 skipped，五闸门通过，APK 40,404,158 B / `4efd5c55770263e9193778c4ea64fc3a5c685b1739f4320f23dae544c9d5854c`。无真机连接，本轮 exec 能力修复的实际收尾仍待真机日志确认。

9.751 修改 `stage/ksu_stage.sh` 的私有工作目录创建：保留 `mktemp -d`，失败时用 `/dev/urandom` nonce 在 `umask 077` 下排他 `mkdir` 并 `chmod 700`；9.752 保留该回退并增加 mkdir 错误、目录属性与 Cap 状态诊断。当前 stage 12,322 B / `b25d1a63f447aabcaf16b88b3dfe280b2876aee0428ced3ef9220dff703aaeda`，内嵌 `payload/src/ksu_stage.h` 单源一致；统一 finalizer 未改，9,631 B / `60cfd9fbe0dfec509773f807b22a3060eab9a63be93778df92c07cb3619b47b1`。

9.750 撤回 9.749 的 31 位报告实验，恢复上游实测的 32 位 ToolSerial 泄漏（signed 32 位范围）。移植上游唯一 phys 匹配、多点重试，并删除错误的 2 MiB KASLR slide 对齐门槛；slide 由高/低 32 位原字相减并在非负、小于 256 GiB、canonical 地址范围内验收。资产 43,432 B / `3776d79d0e0a162c8998e278232227eb4311bc4a762c37379c4cd2c1b0fb60b6`；真机未连接，实际读数待日志确认。

9.749 修复 99491 的 32 位负低字漏读：ToolSerial 报告位宽改 31 位，利用 `wacom_wac_pen_event` 的第 30 位符号扩展与符号位清零，经高位字及 2 MiB KASLR 对齐恢复第 31 位。资产大小 42,816 B、SHA-256 `5ec9071c8d061f8b52120760106875aa0aebf5f26d250efcef2a9389d8c963d9`；28 份 profile 与 syms 不变。离线 102 套 / 461 tests / 0 failures / 0 errors / 15 skipped，发布包 40,402,882 B。真机未连接，实际提权未验；99490 仍停用。

9.748 修正 99491 的 Wacom 泄漏描述符：Logical Minimum 由 0 改为 INT32_MIN，允许 wacom_wac_event 的 signed 32 位范围检查接受高半地址为负的函数指针低/高字。资产仍 42,544 B，SHA-256 c606beac2e6cfe0f03adfe11c15c60352def6917d2e56d7b4ac73b2add8be8e9；28 份 profile 与 28 份对应符号表不变。下方 9.747 及更早段落保留为历史记录。

### 9.748 · KASLR 有符号范围修复与最终构建读数

- 真机 g554.118 日志：worker.func 候选低/高字读取无事件，自指 wait queue 诊断可读。g554 镜像 wacom_wac_event 入口对 logical_minimum/maximum 做 signed s32 比较；原描述符范围为 [0, 0x7fffffff]，内核链接基址 0xffffffc080000000 使 worker.func 等内核指针低字 bit31 为 1，故在发 EV_MSC/MSC_SERIAL 前被过滤。
- exp.c gen_rdesc：0x17 00 00 00 80（Logical Min INT32_MIN）+ 0x27 ff ff ff 7f（Logical Max INT32_MAX），report size 32 不变。离线 NDK r29 API24 双遍逐字节一致，重建资产 42,544 B / c606beac…8e9；包内字节核对新序列 1 次、旧序列 0 次。
- 五闸门：SHA256SUMS 214 行双份一致；ksu_stage.h matches；comment-nesting OK；Kotlin BALANCE OK；artifacts 6 项全部一致。离线 ./gradlew --offline --console=plain testDebugUnitTest assembleRelease 成功 1m 4s：102 套 / 461 tests / 0 failures / 0 errors / 15 skipped。ExtractKit-9.748.apk 40,402,782 B，SHA-256 98c5029be0d8e0d76d5eaf1b68528a92fa5a0de0807e6941f7df8f2f0d25c089；aapt2 com.extractkit.app 937/9.748 compile/targetSdk 35；apksigner v2 Verifies（Android Debug 证书 aeb5e7cf…5c92）；ZIP 822 条目 CRC 全通过，216 源 assets 逐字节一致，31 .ksyms / 0 .ksg，28 profiles / 28 符号表，内置 g554 档案 3,439 B / 4adad37e…aa9。无真机连接，实际提权/注册/恢复 enforcing 未验证；99490 停用。

9.747 新增持久标定缓存契约门禁：99491 的旧模板档案缺 9.745 载荷必填键时被 `WacomCalibStore` 拒绝并回退到随包固定哈希档案；143204 本机标定发射的高位堆地址必须是 C `pj_apply_num` 接受的带引号 `0x` 字符串，旧负十进制缓存被 `Ek143204Store.usableProfile` 过滤。以下 9.745 实测段落保留为历史覆盖证据，不代表 9.747 的持久缓存规则。

9.745 将 99491 的 Wacom 档案改为从 **28 个随包 release 对应的真实 boot 6.x 镜像**提取的完整档案；`/proc/kallsyms` 的精确 `sig_enforce` 清零及统一外部 finalizer 边界不变（Aoki-Shinshi direct vals UAF + 隔离 tracefs 新 AVC 节点 permissive）。共用完整 `.ksyms` 表仍为 31 个 token、20 份含精确 `sig_enforce`、11 份不含；本版变化的是 99491 自身的 28 份 release profile 和 28 份逐 release 子集符号表。以下 9.744 及更早段落保留为历史记录，数量和「未改 99491 档案」描述不代表 9.745。

### 9.745 · 99491 真实标定更新

- 来源镜像与提取器：`analysis/boot-adapt-20261221/extract_aoki_offsets.py`（Python + capstone，读取 `raw2/<release>.Image`；符号地址由 `out/sym`、`analysis/boot-kallsyms` 的完整表补齐）。每个 release 独立解析 BTF（cred、input_dev、uhid_device、avc_node、selinux_state 等）、kallsyms 与指令流，不按同 KMI 套用其他 release 的地址。
- 字段：`input_dev_sw_off`（镜像 BTF `input_dev.sw`；当前多数 464，6.12 为 448）、`input_dev_kaslr_idx`（由 uhid worker/input handle 字段关系实测，当前各 release 均为 2288）、`uhid_input_buf_data_off=86`、`lsm_blob_req_min/max`（6.18 外层 40；本批 6.x 为 24/32）、`avc_req`（BTF `sizeof(avc_node)`，当前 72）、`trace_layout`（本批 0）、`blob_site_low21`（`security_prepare_creds` 内首个分配调用点）、`avc_site_low21`（`avc_alloc_node` 或内联 `avc_compute_av` 的分配点），以及 `sym_selinux_avc` 的真实链接地址。`cred_site_low21`、`sym_uhid_worker`、`sym_inject_event`、`sym_selinux_state`、`sym_init_cred` 等冲突/别名统一由精确符号或结构字段重算。
- `WacomCalib.build` 动态解码并将上述键写入 JSON；`WacomCalib` 与 `exp.c` 双重校验，字段缺失、为零或站点越界即拒绝运行该链。`exp.c` 已删除旧 release 前缀猜 `dev_sw/kaslr_idx/blob_req/trace_layout` 以及 `selinux_state - 0x1820` 猜 AVC 地址的分支。
- 资产：`app/src/main/assets/payload/ek99491tracefs/profiles/` 恰 28 份规范文件 `ek99491tracefs-<完整release>.json`，`ek99491tracefs_syms-<完整release>.txt` 恰 28 份（format 1，真实地址来自对应 release 全表与 UND union 的交集，379–381 个符号）；没有 g19a 或旧 `ek99491tracefs_syms.txt` 默认项。模板 `ek99491tracefs-profile-6.6.json` 同时保存 `blob_site_low21` / `avc_site_low21` 键供 `putNum` 更新。
- 重建：`NDK=D:/deepseek work/toolchain/android-ndk-r29 bash tools/rebuild-99491.sh`，双遍一致 42,544 B，SHA-256 `bd51cfc264f95f18bcfdbf2d995cf9a7da307913fa37767b30ecbb7340d357fa`；随包 `ek99491tracefs-6.6`、`PayloadCatalog`、`fingerprint.json`、回归测试断言同步。
- 覆盖限制：本批是 28 个可用 boot 的离线标定与机器码提取，不代表 28 台真机运行验证；直接 UAF 写仍有概率崩溃。99490 维持停用。9.744 及以前的全量测试/APK 数字属于历史，不作为 9.745 证据。
- 9.745 实测：五道闸门通过（SHA256SUMS 214 行两份一致；stage 单源一致；注释嵌套 OK；Kotlin BALANCE OK；六项原生指纹一致）；`./gradlew --offline testDebugUnitTest assembleRelease` 成功（1m 19s），102 个测试套件 / 455 tests / 0 failures / 0 errors / 15 skipped。APK 822 条目、216 个源 assets 全部与包内逐字节一致、31 份 `.ksyms` / 0 份 `.ksg`，内含 99491 的 28 份 profile 与 28 份符号表；v2 签名验证通过（Android Debug 证书）。


9.741 标定页展示：boot 解析出的全符号表只用于两条展示判定——五链分别统一为 `√该链路可跑` / `×该链路不可跑`，以及精确符号 `sig_enforce` 对应的 `是否内核强制签名` 显示 `是` / `否`（未解析为 `未标定`，无 √ / ×）；不新增地址来源、不改各链引擎或 profile。实测随包 31 份全表中 20 份精确含该符号、11 份不含。下方 9.740 能力与历史构建记录保留。

范围：随包启用的 53361 / 99235 / 143204 / 99491 / 98260 五条链；已退役链的旧引擎与 profile 不随包。数据来自 `app/src/main/assets` 实际文件。当前共有 31 个内核 token。

## 1. 全符号表

- 随包 `payload/ksyms/ek-g<token>.ksyms` 只有 31 份，均为同一内核的**完整 kallsyms**，不是早期约 380 行的绑定子集。每份唯一符号数：g3cb4124251e1 为 99,484，其余 103,299–197,474。每份约 4.3–9.2 MB，运行期供绑定和各引擎自清时查询链接地址。独立的 `app/src/test/resources/kallsyms/<token>.ksg` 31 份是相同全表的 gzip（无注释头），只做单测基准，不进 APK；9.738 删除了 53361 重复下发旧 `.ksg` 的分支，APK 内不再出现第二套全表。
- 来源：30 个 token 由官方 boot 镜像的 kallsyms 全量读出（`analysis/boot-kallsyms/*.txt`）；`g01d7b7f7ad74`、`g12ec16899c1d` 对应后来下载的官方 OTA boot，内核 Image 各 39,578,112 B；`g3cb4124251e1` 对应 `6.1.157-android14-11-maybe-dirty.txt`（`selinux_state` 等地址与 profile 一致）；`g19a495a97bff` 无独立 boot 文本，由现有完整全量 gzip 解压重编。生成器 `tools/gen-full-syms.py --apply`，gzip 固定 mtime=0。
- 精确符号名 `sig_enforce` 出现在 **20** 份全表中：`g01d7b7f7ad74` `g08de1e2b38ba` `g12ec16899c1d` `g142ddad31e60` `g17aaa32c57d4` `g19a495a97bff` `g2646292297b1` `g3306a328b7be` `g42fcf008ff5c` `g52c266270871` `g5fd39602326e` `g890797cbdad4` `g8ad5c88ab453` `gaaa383620ebf` `gce4c681b9fb2` `gce4e205aeafb` `gd1cdcc28f0f7` `gdb3dc12cc397` `gdf8d34cadbf7` `geea2a15bc40e`。其余 11 份没有该精确符号（可能含 `is_module_sig_enforced` / `set_module_sig_enforced` / `__param_sig_enforce`，不误匹配）。
- 9.740 起，地址解析只在各链自身交接代码：先完整表，未命中再 `/proc/kallsyms`（`/proc` 已是运行时地址，不再加 slide）；不读取任何链路 profile。sysfs 可写时直接写 0 回读；只读失败才由本链正在运行的原语精确清 `sig_enforce` 低字节并回读：53361 dataref 减一、99235 保留高 7 字节一次性写、99491 在 9.740–9.743 用 EV_ABS 保留高 3 字节（9.744 起改为 Aoki 固定 8 字节零写+跨度校验与回读）、143204 32 位减一、98260 rb_erase 一次写 `[A-7,A]`。loader 的 `sigclear` 只核可见性、检查/尝试 sysfs，不 fork 引擎。

## 2. 各链内置 profile 数量

| 链 | 数量 | 存储 |
|---|---:|---|
| 53361 | 28 | `payload/ek53361/profiles/ek53361-g<token>.profile` |
| 99235 | 27 | `payload/ek99235/profiles/ek99235-g<token>.profile` |
| 143204 | 28 | `payload/ek143204/profiles/ek143204-*.json`（27 本机 + 1 上游） |
| 99491 | `WacomBuiltin` 28 条 + 28 份 release 专用符号表 | `payload/ek99491tracefs/profiles/ek99491tracefs-<release>.json` 28 份；`ek99491tracefs_syms-<release>.txt` 28 份 |
| 98260 | 23 随包 + 本机标定动态 | `payload/ek98260/profiles/ek98260-g<token>.profile`（18 键，运行期读取）；随包清单仅作离线覆盖，不再有编译期地址表 |

没有官方 boot 对应的 6.18.21 g5489049a8442 已删除：`Ek143204Table` 不再含该条目，`payload/ek143204/profiles/ek143204-pyb110-g5489049.json` 已移除，表与资产现为 28 条。其余 profile 数量与各自源码条目/目录逐份一致。

## 3. 31 个全表 token 的精确 `sig_enforce` 可用性

20 份有精确符号的全表可供该链引擎得到链接地址；11 份没有该精确符号的全表按跳过处理（参数已为 0 为 `already_zero`，参数不存在为 `skipped_absent`/`skipped_no_symbol`）。只要参数非零而本链清 sig 失败或无法回读 0，就不得继续交 finalizer；9.740 不依赖任何 profile 的 `sig_enforce_link`。`gd1cdcc28f0f7` 的全表已知符号地址为 `0xffffffc00b197688`；`g52c266270871` 为 `0xffffffc00a5801a0`；`gdb3dc12cc397` 为 `0xffffffc00a4adaa0`；其余以生成的全表为准。

## 4. 标定能力

- 完整 kallsyms：`EkSymsStore` 可保存标定得到的完整表到应用私有 `files/ek-syms/`，`EkKsyms.resolve` 运行期优先本机表、其次随包完整表。
9.739 起，标定页导入 boot 后对五条链逐一执行其**真实生成器**并给独立结论，9.740 延续，不是“符号表存盘即成功”：

- 53361：`EkSymsStore.save` 后立即运行 `Ek53361Gen.build(app, release, Ek53361Table.kmiOf(release), ekSymsBytes)`；同 KMI 精确模板（6.1/6.6/6.12）且本机全表含 `uhid_device_add_worker`、`selinux_state`、`prepare_creds`、`sock_alloc_send_pskb`、`core_pattern` 才标 ✓，生成失败标“缺符号或 KMI 模板（不可跑）”。运行期从已存本机全表现场生成同一 profile；内置 28 份命中时优先随包。
- 99235：同一批字节运行 `EkProfileForge.forge99235Text(release, ekSymsBytes, ek99235Layout)`，需 7 个链接（`trace_event_reg`、`global_trace`、`named_triggers`、`trigger_hist_cmd`、`init_task`、`ok_to_free_tracepoints`、`selinux_state`）与 BTF 推出的 58 个结构键；缺任何一项标“缺 BTF 字段/缺符号：需 7 个链接（不可跑）”。内置 27 份命中时优先随包。
- 143204：`EkProfileForge.forge143204` 针对 BTF 与 42 键契约推导，内置 28 条；覆盖 5.15 / 6.1 / 6.6 / 6.12 / 6.18 五个 KMI（视 BTF 是否满足契约）。
- 99491：`WacomCalib.build` 由模板与现场 BTF/kallsyms/机器码推导 JSON；磁盘 28 份规范 release 与内置 `WacomBuiltin` 28 条及 28 张符号表一一对应，缺真实字段或站点失败即该链不可跑。
- 98260：`Ek98260Calibrator.derive` 从 boot 镜像与符号表推导 17 项（`release` + timer/alloc/task/cred 槽位与上限），`Ek98260Profiles.save` 原子写入 `filesDir/ek98260/ek98260-g<token>.profile`；运行期 `Ek98260Profiles.load` 本地有效档案优先、随包 23 份兜底，严格匹配 `uname -r` 整串。新增内核无需再改 `SUPPORTED`；`kbuilds.h` 已删除。符号表名称不再描述成“随包 kbuild 清单”。
- 运行前门禁：53361/99235 表外不再只看符号表文件是否存在，分别调用完整生成器；生成失败报 `GateBlock("缺符号", …)`，98260 无可用 profile 时提示导入 boot 标定。一条链缺符号只禁该链，其余链仍可运行。

## 5. 交付验证

- 离线 `JAVA_HOME=D:/dsh-tool/jdk-21.0.12.1+1 ./gradlew --offline --console=plain testDebugUnitTest assembleRelease`：`BUILD SUCCESSFUL in 1m 31s`（128 actionable tasks）。测试 XML 共 102 套：452 tests / 0 failures / 0 errors / 15 skipped。
- 五闸门：`gen-sums.py --write` 194 行两份一致；`check-artifacts.py` 6 项全部一致；`gen-ksu-stage.py --check` 一致；comment-nesting OK；`check-kotlin.py` BALANCE OK。完整表含精确 `sig_enforce` 的份数实测 20。
- 交付 `D:/deepseek work/extract-kit/ExtractKit-9.740.apk`：40,500,667 B，SHA-256 `d92be47ca3eb4f3e260e5b88fc21e8225806356c8dbabba4593b0852e5f99a80`，`applicationId=com.extractkit.app`，versionCode 929 / versionName 9.740，compileSdk/targetSdk 35。`apksigner verify`：APK Signature Scheme v2 `true`（测试 Android Debug 证书 SHA-256 `aeb5e7cff1c8e2bc6812b2324ab13ff87379222a9b00c96c3022789ccde55c92`）；v1/v3 false。
- APK 共 802 条目，`app/src/main/assets` 196 个文件与包内 `assets/` 逐字节一致（另含构建生成的 `assets/dexopt/baseline.prof(m)`）。指纹 6/6 与源产物一致；31 份 `.ksyms` 原始 158,842,591 B / 压缩 33,335,082 B，`.ksg` 0 份。
- **真机仍未验证**（无设备连接）；不据此宣称实机注册成功。

### 9.741 构建复验

- `./gradlew --offline --console=plain testDebugUnitTest assembleRelease`：成功（1m 33s）；102 套 / 454 tests / 0 failures / 0 errors / 15 skipped。五道静态闸门通过（194 行、stage 生成、注释、Kotlin 平衡、六项指纹）。
- 交付 `ExtractKit-9.741.apk`：40,484,239 B，SHA-256 `4b7142ca4d3ff4a4fe911c651bdeb71efa0801ee5e3775a955c847650bff903d`，`com.extractkit.app` versionCode 930 / versionName 9.741，v2 签名 true；802 条目，31 份 `.ksyms`，无 `.ksg`。编译后的 dex 包含统一链路状态与强制签名状态文案，不含旧“可提权”“可以直接跑”或 `c_verdict`；随包资产与 9.740 相同。无设备，未做真机界面或运行验证。

### 9.742 构建复验

- `./gradlew --offline --console=plain testDebugUnitTest assembleRelease`：BUILD SUCCESSFUL（1m 23s）；102 套 / 454 tests / 0 failures / 0 errors / 15 skipped。五道静态闸门：两份 SHA256SUMS 194 行一致、stage 生成一致、注释嵌套 OK、Kotlin BALANCE OK、原生六项指纹一致。
- 交付 `D:/deepseek work/extract-kit/ExtractKit-9.742.apk`：40,352,215 B，SHA-256 `2d703c98735c21bb6159a61f87a157bb02c05eb95cd30c0ea07c7cd052c45c99`，`com.extractkit.app` versionCode 931 / versionName 9.742 / targetSdk 35；apksigner v2 true（Debug 证书 `aeb5e7cff1c8e2bc6812b2324ab13ff87379222a9b00c96c3022789ccde55c92`），aapt2 版本核对通过。
- APK 802 条目，31 份 `.ksyms`、0 份 `.ksg`；196 个源 assets 与包内逐字节一致，指纹 6/6。包内 `assets/payload/ek99491tracefs/ek99491tracefs-6.6` 为 104,472 B，SHA-256 `6e37870db95aae0ce1399acdec09b7fe3e30d8d27c4c3d62ab2725bc0a7ab8dc`，由 `tools/rebuild-99491.sh` 用 NDK r29 / API24 动态 PIE flags 双次构建一致后 strip。恢复 9.693 的 outq disarm、worker.func 校验与自愈诊断，保留当前统一 finalizer 与原生 sigclear；profile 数据未改。真机未连接，实机结果未验。
- 独立待办：99235 在 g082 的内核异常、g554 上 `ksud register_only` rc16 注册失败不属于本轮 99491 恢复范围，尚未修改。

### 9.747 · 缓存契约门禁与最终构建实测

- 99491 Wacom 缓存：g554.118 旧持久化 3,188 B 档案被过滤，自动选用随包 3,439 B / `4adad37e4470440539f735cb70fbc1831092217c1d0a9e8068f3ade45c6d8aa9`；28 份内置 profile 与 28 份符号表保留。
- 143204：生成器高位堆地址改用带引号 `0x` 词法；Store 落盘、读取与列表均用 44 行/42 键词法门禁。
- 最终闸门：SHA256SUMS 214 行两份一致；ksu_stage.h matches；注释嵌套 OK；Kotlin BALANCE OK；六项原生指纹一致。102 套 / 460 tests / 0 failures / 0 errors / 15 skipped（离线，1m 15s）。APK 40,402,778 B / `f1c7194b6f4f0fde568ff43184d31d1c1573559409de4e966f1ece4d782837b2`，822 条目、216 assets 全部逐字节一致、31 .ksyms / 0 .ksg、v2 Verifies、936 / 9.747。真机未连接；99490 停用。
