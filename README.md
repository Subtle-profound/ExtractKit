# ExtractKit

ExtractKit 是 Android arm64 内核漏洞研究与验证工具（包名 `com.extractkit.app`，minSdk 31 / targetSdk 35）。它按**所选链路**下发文件、把内核漏洞跑到 `uid=0`，再把收尾工作统一交给 `ek_finalize.sh`：按所选装载器调用所选管理器、核实管理器模块存活并恢复 SELinux enforcing。统一收尾不要求 SELinux Permissive；是否能全程保持 enforcing=1 由各漏洞引擎自己的写原语决定。

| 项 | 值 |
| --- | --- |
| 当前版本 | 9.770（versionCode 959） |
| 发布 APK | [ExtractKit-9.770.apk](ExtractKit-9.770.apk)（仓库根目录 Release 产物） |
| 新漏洞怎么接入 | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| 资产、命名与标定 | [docs/ASSETS.md](docs/ASSETS.md)、[docs/COVERAGE.md](docs/COVERAGE.md) |
| 逐链审计与真机记录 | [docs/CHAIN-AUDIT.md](docs/CHAIN-AUDIT.md)、[CHANGELOG.md](CHANGELOG.md) |
| 字节来源与许可 | [payload/PROVENANCE.md](payload/PROVENANCE.md)、[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) |

## 工作方式

1. **选链与门禁**：界面选一条链路、一个装载器和管理器。`ChainGate` 先核对当前内核是否有该链的精确档案/标定；不满足就停在门前，不改用另一条链。
2. **只推所选链**：Runner 覆盖写入所选链的引擎、启动脚本、本链 profile、本次需要的符号表，以及共用的 `ek-loader`、`ek-extractko`、`ksu_stage.sh`、`ek_finalize.sh`。其它链的引擎不会下发或参与。
3. **提权即停**：链脚本只负责启动引擎与转发日志。引擎做到 `uid=0`（有效 uid 亦为 0）并确认 SELinux 状态可读后停止提权，交接给唯一收尾脚本；统一收尾、链脚本和 98260/53361/143204/97935 的最终窗口门不再把 `enforce=0` 当必要条件，`enforce=0` 或 `1` 均可通过。**引擎内部仍有为原语服务的 SELinux 写步骤**：98260 的 fake stage、143204 的 stage B、97935 的首个写入仍会尝试置 Permissive 并回读；这些步骤是否能在全程 enforcing 下绕过，尚未经过真机验证。53361 的最终门只回读状态；99235/99491 的窗口逻辑本次未改。不要把它理解为七条链均已验证全程 enforcing=1。驻留引擎只为保住已回收的内核对象，不再执行任何装载。
4. **统一收尾**：`ek_finalize.sh` 只硬性复核 `uid=0`，`enforce` 读取为 0 或 1 都放行；按所选装载器修补/装载或走管理器 late-load，尝试对所选管理器注册绑定，再确保并回读 `enforce=1`。模块是否存活按实时 `/proc/modules` 独立验收，注册绑定证据仅作诊断，不再否决已存活模块。

**模块签名开关**：六链各自按需处理 `module.sig_enforce`。参数不存在或已为 0（含 `N`/`n`）就跳过；先尝试正常 sysfs 写 0，不可用才用本链自己的内核写原语清除并回读。目标地址来自运行时全符号表或 `/proc/kallsyms`，不写死在二进制或链路 profile；清不掉就不交 finalizer。

**界面成功判据**：实时 `/proc/modules` 已出现所选管理器的内核模块，**或**本轮日志出现 `[+] ksu ready` 标记，二者命中一项即成功（`RunModel.settleOnModule`：`moduleLoaded || markerReady`）。链自己的严格收据（例如 `EK_FINALIZE=OK ... enforce=1 registered=verified`）是提权/注册过程的强校验和诊断，不覆盖这两项正向证据。即使启动前已有模块，本轮仍会完整走一遍所选链；链收尾失败而两项证据均未出现的，判失败并展示原因。

**边界与停用项**：引擎不负责装载内核模块、不解析/调用管理器 `ksud`、不注册管理器、不恢复 enforcing；这些只在最终收尾与已有装载组件里。CVE-2026-99490 当前停用（原随包引擎内建装载，未证明装载前已取得 uid=0），不属于下方现役六链。

## 现役六链

| 链路 | Kotlin 入口 | 随包载荷 | 完整源码 | 档案与门禁 |
| --- | --- | --- | --- | --- |
| CVE-2026-53361 | `Ek53361.kt` + `ek53361_chain.sh` / 薄 `ek53361_post.sh` | `payload/ek53361/`（`EK-53361`） | `payload/src/ek53361/`（Rust） | `Ek53361Table` 随包档或本机生成；28 个 6.x release 可用，两颗 5.15 fail-closed |
| CVE-2026-99235 | `Ek99235.kt` + `ek99235_chain.sh` | `payload/ek99235/` | `payload/src/ek99235/`（Rust） | `Ek99235Table` 随包档，或本机符号 + `EkProfileForge.forge99235` |
| CVE-2026-99491 | `ExtractEngine.kt` + Wacom/tracefs 引擎 | `payload/ek99491tracefs/` | `payload/src/ek99491/`（C：`exp.c`、`ko_patch.c`、`ksu_boot.c`） | `WacomBuiltin`、本机标定或 `WacomCalibStore`；严格 release 与字段校验 |
| CVE-2026-143204 | `Ek143204.kt` + `ek143204_run.sh` | `payload/ek143204/`（`uar` 旧引擎 + g160 专用 `uar-honor`） | `payload/src/ek143204/`、`payload/src/ek143204-honor/`（C） | `Ek143204Table` 或自定义标定，必须完整 release 匹配。PTP-AN10 / 6.6.139 g160 改用 Honor 完整源码 hybrid 引擎，强制只接受随包官方 111 键档案（含引擎 36 个运行字段；缺失/损坏/不匹配则门禁拒绝，不再生成或采用 legacy 本机档）；引擎符号与内核偏移从该档案动态读取，仅算法/调度参数留在二进制；其余档仍为旧引擎 |
| CVE-2026-98260 | `Ek98260Runner.kt` + timer 脚本 | `payload/ek98260/`（官方 timer `bin/ek98260`、`ek98260prep`、脚本与档案） | `payload/src/ek98260/`（C，运行时 profile） | 随包 30 份精确 release 档案，或由本机 boot/BTF/kallsyms 标定并保存 |
| CVE-2026-97935 | `Ek97935Runner.kt` + `ek97935_chain.sh` | `payload/ek97935/`（`bin/ek97935`、脚本、独立档案） | `payload/src/ek97935/`（C：`cve97935.c`、`profile.c`） | 本链随包 30 份独立档案（2×5.15、14×6.1、9×6.6、5×6.12），逐字匹配 release；标定页可为新内核现场生成并保存本机档案，Runner 优先加载本机档案，其余 fail-closed |

六链共用 [stage/ek_finalize.sh](app/src/main/assets/stage/ek_finalize.sh) 与 [stage/ksu_stage.sh](app/src/main/assets/stage/ksu_stage.sh)。各链完整可重建源码、出厂资产来源和已恢复/已重构范围见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) 与 [payload/PROVENANCE.md](payload/PROVENANCE.md)。已做的离线构建、回归和真机验证进度以 [docs/CHAIN-AUDIT.md](docs/CHAIN-AUDIT.md) 为准；随包档案来自静态标定不代表每台机器都实跑通过。

## 使用

### 执行提权

主页选择「执行链路」「管理器」「装载器」，再点「开始提权」。生产界面是 Kotlin Compose（`GlassMainActivity` + `GlassSheets`）；`ui-rust` 是实验场景，不绘制生产界面。链路执行列表、后端名和标题只显示纯 `CVE-2026-xxxx`，各漏洞机制说明只作为副标题，不拼入链路名。运行阶段统一为：① 推送本链文件 → ② 执行提权 → ③ 检查管理器注册。

### 更换装载器

主页「更换装载器」有两种模式，选择写入 SharedPreferences `backend.loaderMode`，对现役六链生效：

- **`kopatch → finit_module`**：从所选管理器的已安装 APK 用 `ek-extractko` 抽取 `manager.ko`/`ksud`；`ek-loader` 按本开机完整符号表与 KASLR slide 修补 `manager.ko`，再由它装载主模块，随后注册。
- **`ksud late-load`**：通用装载器不修补、不直接装载主 KO；统一收尾调用所选管理器自己的 `ksud` 做 late-load 并注册。

两条路都只在 `uid=0` 已实测后，由 `ek_finalize.sh` 启动，并且只操作所选管理器；是否曾进入 Permissive 窗口不构成前置门槛。

### 标定 boot 镜像

标定页只读取镜像、计算参数并保存本机档案：不提权、不需要 root、不下发文件到设备。请导入**与当前系统对应的** `boot.img` 或内核 raw Image（可识别压缩容器；不要选 OTA 整包 zip、recovery/vendor_boot）。解析日志会写 release、缺哪些符号/BTF 字段及保存结果。标定页按六条纯 CVE 名称 `CVE-2026-53361 / CVE-2026-99491 / CVE-2026-99235 / CVE-2026-143204 / CVE-2026-98260 / CVE-2026-97935` 逐条给出可跑/不可跑结论；主页「内核适配」标签也取同一 `ChainGate` 的真实结果，不再恒显示「已适配」。标定成功只说明参数生成通过，不等于该次漏洞运行必然成功。97935 可从导入的内核镜像现场标定：从 BTF/kallsyms/分配器 BL 生成 profile 并保存本机档案，Runner 与门禁优先读取，未命中本机档案才回落随包 30 份精确档案，其它 release fail-closed；98260 同样可生成并保存本机 profile，且 Runner 优先使用本机全符号表。143204 的 `6.6.139-android15-8-g160d27909d27-abogki586174352-4k` 只校验随包官方 Honor 档案（全 111 键、身份与布局几何），不会用旧模板现场 forge 或保存 legacy 档案；档案缺失、损坏或 release 不匹配时该链显示不可跑。

### 找包

「找包」将本机厂商/型号与内核 `os.version` 对照随包荣耀内核索引，匹配官方 OTA。可选「下载 boot.img」（只按 HTTP Range 取 boot 分区并还原成完整镜像，存到 `Download/ExtractKit/`）或「下载全量包」（流式下载完整 OTA zip，可能数 GB；需自行解出 boot）。索引在 `assets/symlib/linux_kernel_index.tsv`；未匹配到内核包时不会发起下载。

## 目录

```text
app/src/main/kotlin/com/extractkit/app/    生产 UI（GlassMainActivity/GlassSheets）、RunModel、ChainGate、各链 Runner/标定
app/src/main/assets/stage/                 共用 ksu_stage.sh、ek_finalize.sh
app/src/main/assets/payload/              各链引擎/脚本/档案、ek-loader、ek-extractko、共用 ksyms
payload/src/                              可修改、可重建的引擎源码（含 ek-loader、extractko、ksu_stage.h）
payload/artifacts/fingerprint.json        出厂二进制指纹、来源、可重建标志及禁止标记
tools/                                   重建脚本、标定工具、资产/源码闸门
docs/                                    架构、资产规范、覆盖、逐链审计；CHANGELOG 在仓库根
upstream/                                 上游只读对照快照，不参与默认打包
ui-rust/、glass/                          实验 UI 场景与玻璃辅助代码
```

## 构建与验证

使用 JDK 21 与离线 Gradle：

```bash
sh ./gradlew --offline testDebugUnitTest assembleRelease
# 修改资产或其指纹后先 --write，再跑无参数校验
python tools/gen-sums.py
python tools/check-artifacts.py
python tools/gen-ksu-stage.py --check
python tools/check-comments.py
python tools/check-kotlin.py
```

`gen-sums.py --write` 更新权威 `assets/SHA256SUMS.txt` 及其历史副本；`check-artifacts.py --write` 更新指纹基线。两者校验必须通过。Release APK 位于 `app/build/outputs/apk/release/app-release.apk`，发布时复制为根目录 `ExtractKit-<版本>.apk`。

重建示例（工具链按脚本内说明；`rebuild-99491.sh` 用 NDK r29 / API24，其余示例用 NDK r27b）：

```bash
sh tools/rebuild-97935.sh
sh tools/rebuild-98260.sh
NDK=/path/to/android-ndk-r29 bash tools/rebuild-99491.sh
```

`rebuild-99491.sh` 会自行编译两遍并逐字节比对；其余重建脚本输出后仍需独立重跑一次核对哈希。改动任何二进制后同步指纹、`PayloadCatalog`/链路资产表、清单与回归测试，命令细节见 [tools](tools/) 和 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。完整的适配、边界与验收清单见架构说明书。

## 许可

本仓库自有代码采用 [MIT License](LICENSE)。第三方上游代码、移植源与二进制继续遵循各自原始许可；逐项归属见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 与 [payload/PROVENANCE.md](payload/PROVENANCE.md)。

## 上游致谢

| 上游 | 许可 | 在 ExtractKit 中的使用 |
| --- | --- | --- |
| [AwesomeHyper/CVE-2026-97935](https://github.com/AwesomeHyper/CVE-2026-97935) | GPL-2.0-only | 97935 tracefs hist 引擎源与初始档案参考；已剥离管理器装载/注册段，只保留提权窗口与外部收尾 |
| [YuKongA/CVE-2026-98260](https://github.com/YuKongA/CVE-2026-98260) | MIT | 98260 官方 timer 载荷源与构建 |
| [woshigenm/CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260) | MIT | 98260 timer 基础研究与共同版权署名 |
| [AwesomeHyper/CVE-2026-143204](https://github.com/AwesomeHyper/CVE-2026-143204) | GPL-2.0 | 143204 引擎与标定源 |
| [zxcvbnm23333/CVE-2026-143204-honor-6.6.139-unprivileged](https://github.com/zxcvbnm23333/CVE-2026-143204-honor-6.6.139-unprivileged) | GPL-2.0-only | Honor 6.6.139 g160 完整 C 源、官方 profile 与 hybrid 边界改造基线；上游 helper 装载未随包 |
| [woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491) | GPL-2.0 | 99491 管理器集成、补丁与装载参考 |
| FANXIAOCHAO / CVE-2026-99491 | GPL-2.0 | 99491 tracefs 链原型与通用引擎源（随仓快照 `upstream/fanxiaochao-99491`） |
| [AwesomeHyper/CVE-2026-53361](https://github.com/AwesomeHyper/CVE-2026-53361)（原 Aoki-Shinshi） | GPL-2.0-only / MPL-2.0 | 53361 harness 参考 |
| [woshigenm/CVE-2026-53361](https://github.com/woshigenm/CVE-2026-53361) | 随仓快照 MPL-2.0，署名 Aoki-Shinshi | 53361 Rust harness 与管理器模块链参考 |
| [AwesomeHyper/CVE-2026-99235](https://github.com/AwesomeHyper/CVE-2026-99235)（原 Aoki-Shinshi） | MPL-2.0 | 99235 引擎与标定参考 |
| M6+Forge 1.2.19 | 随包未提供构建源 | `ek98260prep` 仅从已安装管理器 APK 抽取 `manager.ko`/`ksud`/meta，不参与提权与装载 |

App 内「致谢」页保留上游入口、贡献者与辅助工具致谢。
