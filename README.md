# ExtractKit

Android 端内核提权研究与验证工具集：环境探测 → 选链 → 下发资产 → 漏洞提权到 uid=0 → 统一收尾（装载 + 注册管理器 + 还原 enforcing）。界面为原版 Kotlin Compose + glass 玻璃动效（9.731 已完整还原，含首次启动免责声明；`ui-rust` 仅保留 JNI 核心与实验场景代码，不参与生产界面绘制），包名 `com.extractkit.app`，minSdk 31 / targetSdk 35，arm64-v8a。

| 项 | 值 |
| --- | --- |
| 当前版本 | 9.741（930） |
| 发布 APK | [ExtractKit-9.741.apk](ExtractKit-9.741.apk)（与本地 Release 产物同哈希） |
| 维护手册 | `docs/ASSETS.md`（目录/命名/加内核流程/校验闸门） |

仅用于自有设备/固件的本地安全研究。

## 链路

| 后端 | 入口 | 内核支持 | 装载方式 |
| --- | --- | --- | --- |
| CVE-2026-53361 | `Ek53361.kt` + `ek53361_chain.sh` / 薄 `ek53361_post.sh` | `Ek53361Table` 内置档 + 标定 | uid=0 且 permissive 后移交 `ek_finalize.sh` |
| CVE-2026-99235 | `Ek99235.kt` + `ek99235_chain.sh` | `Ek99235Table` | 同上（`ek_finalize.sh` 统一收尾） |
| CVE-2026-99491 | `ExtractEngine.kt` + `ek99491tracefs-6.6`（源码 `payload/src/ek99491`） | `WacomBuiltin` + 标定 | 载荷到 uid0 + permissive 后调用 `ek_finalize.sh`，两种模式均可 |
| CVE-2026-143204 | `Ek143204.kt` + `ek143204_run.sh`（无 post 脚本） | `Ek143204Table` + 自定义标定 | 同上 |
| CVE-2026-98260 | `Ek98260Runner.kt` + `payload/ek98260`（官方 timer `bin/ek98260` + `ek98260_chain.sh`） | 运行期读 `Ek98260Profiles`：随包 23 份 `profiles/ek98260-g<token>.profile`；标定可从本机 boot/BTF 与 kallsyms 派生并保存 17 项 profile，不受随包清单限制 | 官方 timer 提权到 uid=0 + Permissive 后交 `ek_finalize.sh`；kopatch/lateload 均由 finalizer 执行 |

成功判据（9.740）：本轮必须命中该链的 uid=0 + Permissive 窗口证据，并由唯一 `ek_finalize.sh` 输出唯一一行 `EK_FINALIZE=OK mode=<所选装载器> mgr=<所选管理器> enforce=1 registered=verified`。`/proc/modules` 里出现模块、载荷打印 `[+] ksu ready`、`ksud` 静默返回 rc=0 单独都不算注册成功。三步骤严格顺序执行：推所选链文件（同路径直接替换）→ 提权到 uid=0 且 SELinux Permissive → 唯一 `ek_finalize.sh` 按所选装载器注册管理器并回读 enforce=1。

**各引擎在自身窗口内清零 `sig_enforce`（9.740）**：地址只从完整符号表或 `/proc/kallsyms` 取，不读链路 profile；没符号的内核直接跳过。53361 薄 post 调 `EK-53361 sigclear --syms`（32 位 dataref 减一）；99235 以自有 tracefs H2 写保留高 7 字节、只清低字节；99491 在 `oracle_shutdown` 前经 `uchain_read` + EV_ABS 读改写低字节；143204 用 stage B 32 位减一（无借位）；98260 在唤醒 fake child 前经 rb_erase 八字节零写 `[A-7,A]`，只清 A 的最低位字节。只有 sysfs 写 0 回读或用本链原语回读参数为 0 才继续交 finalizer；失败拒绝继续。`ek-loader sigclear --syms` 只核全表可见性并尝试 sysfs，不 fork 任何引擎。非 53361 链不下发也不调用 `EK-53361`；kopatch 的 `extractko` 由独立辅助程序 `ek-extractko` 执行。随包 31 个 token 的 `ek-g*.ksyms` 是唯一一套完整 kallsyms；`.ksg` 对账基准在 `app/src/test/resources/kallsyms/`，不进入 APK。没有官方 boot 可对应的 6.18.21 g5489049a8442 表项已删除。

**标定与五链 profile（9.740）**：在「标定」页导入 boot 后，解析器依次用 53361 的 `Ek53361Gen.build`、99235 的 `EkProfileForge.forge99235Text`、99491 的 `WacomCalib.build`、143204 的 `EkProfileForge.forge143204`、98260 的 `Ek98260Calibrator.derive` 实际生成并校验 profile；前两条按本机原始符号表现场生成（存盘后运行期复用同一生成器），不依赖随包清单。98260 不再编译期内置地址表：标定成功即保存 `ek98260-g<token>.profile`，运行期严格匹配 `uname -r` 整串后下发；随包 23 份只是离线可用档。缺锚点、缺 7 个链接、BTF 字段不全或 KMI 无精确模板的链在标定结果和运行前门禁里都单独标为不可跑，其余链照常可用；门禁不再以“符号表文件存在”冒充该链可跑。

## 标定页判定（9.741 / versionCode 930）

导入 `boot.img` 并完成标定后，标定页直接回答下面两类问题：

| 界面项 | 判定来源 | 显示 |
| --- | --- | --- |
| 五条链逐条状态 | 本次导入 boot 的标定结果；每条链实际执行自己的 profile 生成器，缺符号/缺 BTF/无匹配模板即该链不可跑 | 可用：`√该链路可跑`；不可用：`×该链路不可跑` |
| `是否内核强制签名` | 本次标定从导入 boot 解析出的**完整 kallsyms 符号表**中是否存在精确符号 `sig_enforce` | 存在：`是`；不存在：`否`；尚未解析：`未标定` |

- `sig_enforce` 只按完整全表中的精确符号名判断；`is_module_sig_enforced`、`set_module_sig_enforced`、`__param_sig_enforce` 等近似符号不算，也不从本机 `/proc`、旧缓存或链路 profile 推测。
- 五条链状态与强制签名判断彼此独立；失败的链仍会继续完成其余链的标定和符号表判断。
- 下方旧的“可提权 / 可以直接跑”总结已经移除；详细成败原因仍写入「解析日志」，例如某条链缺哪个符号、缺哪个 BTF 字段或 profile 是否已生成保存。
- `是否内核强制签名` 只是状态文本，不加 `√` 或 `×`；五条链可用与不可用分别使用统一的 `√该链路可跑`、`×该链路不可跑`。

## 更换装载器

主页「更换装载器」可选：
- `kopatch → finit_module`：从已安装管理器 APK 现场抽 `manager.ko`/`ksud`，`ek-loader`（98260 已不内置装载器）按本次开机符号与 slide 重定位修补，再由 `finit_module` 装载主模块。
- `ksud late-load`：不修补、不直接装载主 KO；提权到 uid=0 且 permissive 窗口仍在时交 `ek_finalize.sh` → `ksu_stage.sh` 走管理器 `ksud late-load` 阶梯并注册。

选择写入 SharedPreferences `backend.loaderMode`，对 53361 / 99235 / 99491 / 143204 / 98260 五链生效。两种模式均只由 `ek_finalize.sh` 装载、注册、恢复 enforcing。

## 标定（预计算各链参数）

标定页只读取镜像并计算参数，**不执行提权，不需要 root，也不会下发文件到设备**。运行链仍在主页点「开始提权」；标定只是提前知道这台内核哪几条链有可用参数。

**操作步骤**

1. 点「导入 boot.img」，选择**与当前系统对应的 boot.img**（`boot.img` 或内核 raw Image，App 能识别的压缩容器会自动解开）。不要去选 OTA 整包 zip，也不要选 recovery/vendor_boot。文件选择器用系统文档界面，无需存储权限。
2. 等待解析。解析日志框会显示内核 release、符号表、偏移和跳过原因，内容可上下滚动。解析失败时日志会写明原因（例如不是 boot/内核镜像、缺少 BTF、缺少 kallsyms）。
3. 看「链路可用性」。未解析时五行都是「未标定」；解析后每行给出结论：行首 **● + 行内 `✓`** 表示该链有可用参数，**○** 表示该链缺输入或不适配，行尾就是具体原因。至少一条链为 ● 时，下方会汇总「✓ 本机有 N/5 条链拿到了可用参数」。

**五行分别代表什么**

| 链路 | 标定检查的输入 | 拿到 ✓ 的含义 |
| --- | --- | --- |
| 53361 AF_UNIX GC | kallsyms 符号表与相对基址 | 能算出本机 53361 所需的动态锚点/符号参数 |
| 99235 tracefs | 镜像内嵌 BTF | BTF 能提供 99235 的 25 个字段与 cred 槽 |
| 99491 Wacom | BTF + kallsyms | 已生成 99491 的扁平 JSON profile 并保存 |
| 143204 OOO-queue | KMI 5.15/6.1/6.6/6.12/6.18 + BTF + 5 个符号 | BTF 几何自检通过并保存 143204 profile |
| 98260 POSIX-timer | boot 内核符号与 BTF | 从导入镜像推导 17 项并保存 `ek98260-g<token>.profile`，运行期按 release 整串加载 |

98260 不再内置编译期地址表；随包 23 份 profile 是离线档，标定成功的新内核会保存到应用内部并可运行期下发。标定只是可用性结论，不代表每次运行都成功：漏洞窗口、SELinux enforcing、授权和所选装载器仍会影响实际提权。

**产物保存在哪里 / 怎么复用**

- 99491、143204 的链专用 profile 在解析成功时由 App 自动保存到应用内部存储，后续运行按当前内核 release 自动读取，无需手动点「保存 profile」。
- 只有通用 profile 通过评估并找到调用点时，页面底部才出现「保存 profile」「分享」，同时自动把本机 `device_config.h` / `device.cfg` 写到 App 专属外部目录的 `config/`，并标记下次运行重新探测；这些文件只留在本机，不会被下发到设备。
- 「保存 profile」把可分享的 `.profile` 存进 App 内部 profile 库；「分享」通过系统分享面板发送 text/plain 文件。
- 「导入 profile」读取此前保存/分享的 `.profile`，校验后存入 profile 库并触发重新探测；**它不解析 boot.img**。如果文件对应的内核 release 与本机不同，页面会给出「与本机不同」的警示；要用于另一台设备时，应使用与该设备内核 release 相同的 profile。

## 找包（匹配荣耀全量包并下载）

找包页把本机 `Build.MANUFACTURER` / `Build.MODEL` 与内核 `os.version` 对照随包内核索引，找到对应的荣耀官方 OTA 条目，再从官方 CDN 下载 boot 分区或整包。需要联网；不需要 root，也不需要先标定。

**操作步骤**

1. 进「找包」，在「本机 · 设备与内核」核对机型与内核字符串（内核取自系统实际运行的 `os.version`，不需要手输）。
2. 点「匹配全量包」。匹配后同一颗玻璃胶囊会展开成「匹配结果」卡，显示机型码（`<机型码>-AN00`）、系统版本、`version_id`、patch/SP 号、包大小，以及 boot.img 会保存到 `Download/ExtractKit`。
3. 匹配卡下方出现两个下载入口：「下载 boot.img」只取 boot 分区并还原成可标定的完整 boot.img；「下载全量包」取完整 OTA zip（可能数 GB）。任选一个，不要同时点另一个。

**下载区别与保存位置**

| 入口 | 做什么 | 产物 |
| --- | --- | --- |
| 下载 boot.img | 用 HTTP Range 只拉 boot 分区数据段（约 12MB），本地解 bz2/xz 并拼出完整 boot.img，不下载整包 | `Download/ExtractKit/<内核 release>.img`（取不到 release 名时回退为 `boot_boot_v<version_id>.img`），可回到标定页导入 |
| 下载全量包 | 先探测总长，再按 HTTP 200 流式写盘，不经过内存，上限 10 GiB，可取消 | `Download/ExtractKit/<原始 OTA zip 文件名>.zip`，是完整 OTA 包，不是 boot.img；上传到标定页前需先解出 boot.img |

**匹配规则与失败处理**

- 匹配以内核 release 全串为第一依据，再用机型码、SP 号、系统版本前三位加权；同分取 `version_id` 更大的条目。索引随 APK 打包（`assets/symlib/linux_kernel_index.tsv`），无法联网查新表；新机型需要更新索引后重新打包。
- 如果当前内核不在索引里，页面仍会展示选中结果，但点下载时不会发起网络请求，会明确显示「未找到匹配的内核包，请更新内核索引」。
- 下载中进度条显示百分比、速度与当前阶段。只有当前任务的入口保留并居中，另一个入口隐藏；切换页面不会丢任务。
- 失败时错误原因显示在下载区域：boot 入口变「重试下载」，全量包变「重试全量包」，重试会重新发起当前任务的下载；任务退出/清空后恢复两个入口。官方 CDN 对非荣耀包、下架包或网络异常会报错，按提示重试或更新索引。

## 目录

- `app/src/main/kotlin/com/extractkit/app/`：全部 Kotlin（`RunModel` 编排判定、`ChainGate` 内核门禁、`GlassMainActivity` + `GlassSheets` 界面、`Ek98260Runner` 98260 编排、各链 runner/标定）。
- `app/src/main/assets/stage/`：`ek_finalize.sh`（唯一收尾入口：前置 uid0+permissive、按模式装载、校验注册强证据、唯一恢复 enforcing）、`ksu_stage.sh`（只在所选管理器包目录内解析与执行 `ksud`；REGISTER_ONLY 不装载；注册成功输出 `EK_STAGE_REGISTERED` 强证据；不改 sysctl、`/data/adb` 或 enforce）。
- `app/src/main/assets/payload/`：`ek53361`、`ek99235`、`ek99491tracefs`、`ek143204`、`ek-loader`、`ek-extractko/ek-extractko`、`ek98260/{bin,scripts,profiles}`（`bin/ek98260` 官方 timer + `bin/ek98260prep` 管理器抽取，脚本 `ek98260_common.sh` / `ek98260_chain.sh`）。
- `payload/src/`：可读/可重建源码：`ek-loader` C、`ek99491` C、`ek143204` C、`ek98260` 官方 MIT timer C（运行期 `profile.h`，无 kbuilds）、`ek53361` 与 `ek99235` 完整 Rust crate、`common/ksyms_lookup.h`（只读全表/proc 与 sysfs 回读）及独立 `extractko` crate。
- `docs/ASSETS.md`：资产与目录规范 —— 新增内核、改路径、加资产之前先读。
- `payload/PROVENANCE.md`：每个出厂字节来源与可重建性。
- `tools/symtool.py <raw Image> -o OUT`：一次解析新内核完整 kallsyms（`kallsyms_<release>.txt` 与 `symbols/symbols-<release>.json`）并生成 53361/99235 profile、kaslr、ksyms、ko_syms；兼容 legacy/6.4/modern 格式，BTF 由镜像内嵌或 `--btf` 提供。
- `tools/gen-full-syms.py`：从 `analysis/boot-kallsyms/*.txt` 的官方 boot 全符号表生成 31 份完整 `ek-g<token>.ksyms`（唯一随包全表），并生成 31 份 gzip `ksg` 到 `app/src/test/resources/kallsyms/` 作对账基准；`--apply` 写回。
- `ui-rust/`、`glass/`：界面相关 Rust/glass 辅助代码。

## 构建与验证

```bash
# JDK 21，离线 Gradle
sh ./gradlew --offline -q testDebugUnitTest
sh ./gradlew --offline -q assembleRelease
# 资产汇总与指纹校验
python tools/gen-sums.py --write
python tools/check-artifacts.py --write
python tools/check-comments.py
python tools/check-kotlin.py
python tools/gen-ksu-stage.py --check
# 98260 官方 timer（NDK r27b，静态 aarch64，输出 bin/ek98260；双次构建哈希一致）
sh tools/rebuild-98260.sh
```

## 界面约定（9.726）

- 底部 toast 提示层整体移除：`UiStore.toast`、状态字段与所有调用已删除，不再渲染任何 toast 浮层。
- 找包页的下载入口未开始时并排显示「下载全量包」与「下载 boot.img」；点击任一下载后只保留当前任务按钮并居中（下载中、结果、失败重试、退场全过程），另一按钮隐藏；任务状态清空后恢复双入口。
- 后端设置、管理器、日志、内核、装载器等真正需要操作的底部面板保持不变。

- 内置内核表顶部标题显示当前选中的链路（如「98260 POSIX-timer · 内置内核表」），不再显示本机内核版本；标题与列表行共用同一个链路判定，默认 99491 也正确显示 Wacom/tracefs 表。

## 许可

本仓库自有代码采用 [MIT License](LICENSE)。第三方上游代码、二进制和参考快照继续遵循各自的原始许可，根目录 MIT 不覆盖这些部分；随包/移植组件的逐项归属、许可与可重建性见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 上游致谢

感谢以下开源研究与工具的作者；完整许可文本保留在各随仓快照或源码目录中。

| 上游 | 许可 | ExtractKit 中的使用 |
| --- | --- | --- |
| [YuKongA/CVE-2026-98260](https://github.com/YuKongA/CVE-2026-98260) | MIT | EK-98260 官方 timer 载荷（`payload/src/ek98260`、`payload/ek98260/bin/ek98260`） |
| [woshigenm/CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260) | MIT | 98260 timer 的基础研究与共同版权署名（`upstream/woshigenm-98260`） |
| [AwesomeHyper/CVE-2026-143204](https://github.com/AwesomeHyper/CVE-2026-143204) | GPL-2.0 | EK-143204 引擎与标定源码（`payload/src/ek143204`） |
| [woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491) | GPL-2.0 | 99491 manager 集成、补丁与装载参考（`upstream` 与 `payload/src/ek99491`） |
| FANXIAOCHAO / CVE-2026-99491（随仓快照 `upstream/fanxiaochao-99491`） | GPL-2.0 | 99491 tracefs rss_stat 链原型（`payload/src/ek99491/exp.c` 祖先） |
| [AwesomeHyper/CVE-2026-53361](https://github.com/AwesomeHyper/CVE-2026-53361)（原 Aoki-Shinshi） | GPL-2.0-only（另有 MPL-2.0） | 53361 harness 参考（`upstream/aoki-53361`） |
| [woshigenm/CVE-2026-53361](https://github.com/woshigenm/CVE-2026-53361) | 随仓快照为 MPL-2.0，NOTICE 署名 Aoki-Shinshi | 53361 Rust harness 与 KernelSU 模块链参考（`upstream/woshigenm-53361`） |
| [AwesomeHyper/CVE-2026-99235](https://github.com/AwesomeHyper/CVE-2026-99235)（原 Aoki-Shinshi） | MPL-2.0 | 99235 shell-only 引擎与标定参考（`upstream/aoki-99235`） |
| M6+Forge 1.2.19 | 上游未随包提供构建源 | `ek98260prep`（仅从已安装管理器 APK 抽取 `manager.ko` / `ksud` / meta，不参与提权与装载） |

App 内「致谢」页同样保留上游仓库入口及 testers、AI 辅助致谢。
