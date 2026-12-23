# 9.741 内核符号与 profile 覆盖台账

9.741 标定页展示：boot 解析出的全符号表只用于两条展示判定——五链分别统一为 `√该链路可跑` / `×该链路不可跑`，以及精确符号 `sig_enforce` 对应的 `是否内核强制签名` 显示 `是` / `否`（未解析为 `未标定`，无 √ / ×）；不新增地址来源、不改各链引擎或 profile。实测随包 31 份全表中 20 份精确含该符号、11 份不含。下方 9.740 能力与历史构建记录保留。

范围：随包启用的 53361 / 99235 / 143204 / 99491 / 98260 五条链；已退役链的旧引擎与 profile 不随包。数据来自 `app/src/main/assets` 实际文件。当前共有 31 个内核 token。

## 1. 全符号表

- 随包 `payload/ksyms/ek-g<token>.ksyms` 只有 31 份，均为同一内核的**完整 kallsyms**，不是早期约 380 行的绑定子集。每份唯一符号数：g3cb4124251e1 为 99,484，其余 103,299–197,474。每份约 4.3–9.2 MB，运行期供绑定和各引擎自清时查询链接地址。独立的 `app/src/test/resources/kallsyms/<token>.ksg` 31 份是相同全表的 gzip（无注释头），只做单测基准，不进 APK；9.738 删除了 53361 重复下发旧 `.ksg` 的分支，APK 内不再出现第二套全表。
- 来源：30 个 token 由官方 boot 镜像的 kallsyms 全量读出（`analysis/boot-kallsyms/*.txt`）；`g01d7b7f7ad74`、`g12ec16899c1d` 对应后来下载的官方 OTA boot，内核 Image 各 39,578,112 B；`g3cb4124251e1` 对应 `6.1.157-android14-11-maybe-dirty.txt`（`selinux_state` 等地址与 profile 一致）；`g19a495a97bff` 无独立 boot 文本，由现有完整全量 gzip 解压重编。生成器 `tools/gen-full-syms.py --apply`，gzip 固定 mtime=0。
- 精确符号名 `sig_enforce` 出现在 **20** 份全表中：`g01d7b7f7ad74` `g08de1e2b38ba` `g12ec16899c1d` `g142ddad31e60` `g17aaa32c57d4` `g19a495a97bff` `g2646292297b1` `g3306a328b7be` `g42fcf008ff5c` `g52c266270871` `g5fd39602326e` `g890797cbdad4` `g8ad5c88ab453` `gaaa383620ebf` `gce4c681b9fb2` `gce4e205aeafb` `gd1cdcc28f0f7` `gdb3dc12cc397` `gdf8d34cadbf7` `geea2a15bc40e`。其余 11 份没有该精确符号（可能含 `is_module_sig_enforced` / `set_module_sig_enforced` / `__param_sig_enforce`，不误匹配）。
- 9.740 起，地址解析只在各链自身交接代码：先完整表，未命中再 `/proc/kallsyms`（`/proc` 已是运行时地址，不再加 slide）；不读取任何链路 profile。sysfs 可写时直接写 0 回读；只读失败才由本链正在运行的原语精确清 `sig_enforce` 低字节并回读：53361 dataref 减一、99235 保留高 7 字节一次性写、99491 保留高 3 字节 EV_ABS、143204 32 位减一、98260 rb_erase 一次写 `[A-7,A]`。loader 的 `sigclear` 只核可见性、检查/尝试 sysfs，不 fork 引擎。

## 2. 各链内置 profile 数量

| 链 | 数量 | 存储 |
|---|---:|---|
| 53361 | 28 | `payload/ek53361/profiles/ek53361-g<token>.profile` |
| 99235 | 27 | `payload/ek99235/profiles/ek99235-g<token>.profile` |
| 143204 | 28 | `payload/ek143204/profiles/ek143204-*.json`（27 本机 + 1 上游） |
| 99491 | `WacomBuiltin` 内建 + 磁盘 18 份 release 专用符号表 | `payload/ek99491tracefs/profiles/`；`ek99491tracefs_syms-*.txt` 18 份，另有默认 `ek99491tracefs_syms.txt` 模板 |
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
- 99491：`WacomCalib.build` 由模板与现场 BTF/kallsyms 推导 JSON；磁盘 18 个完整表 release 与内置 `WacomBuiltin` 对应。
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
