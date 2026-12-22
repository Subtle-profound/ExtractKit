# ExtractKit

Android 端内核提权研究与验证工具集：环境探测 → 选链 → 下发资产 → 漏洞提权到 uid=0 → 统一收尾（装载 + 注册管理器 + 还原 enforcing）。界面为原版 Kotlin Compose + glass 玻璃动效（9.731 已完整还原，含首次启动免责声明；`ui-rust` 仅保留 JNI 核心与实验场景代码，不参与生产界面绘制），包名 `com.extractkit.app`，minSdk 31 / targetSdk 35，arm64-v8a。

| 项 | 值 |
| --- | --- |
| 当前版本 | 9.731（920） |
| 发布 APK | [ExtractKit-9.731.apk](https://github.com/Subtle-profound/ExtractKit/releases/tag/v9.731)（与本地 Release 产物同哈希） |
| 维护手册 | `docs/ASSETS.md`（目录/命名/加内核流程/校验闸门） |

仅用于自有设备/固件的本地安全研究。

## 链路

| 后端 | 入口 | 内核支持 | 装载方式 |
| --- | --- | --- | --- |
| CVE-2026-53361 | `Ek53361.kt` + `ek53361_chain.sh` / 薄 `ek53361_post.sh` | `Ek53361Table` 内置档 + 标定 | uid=0 且 permissive 后移交 `ek_finalize.sh` |
| CVE-2026-99235 | `Ek99235.kt` + `ek99235_chain.sh` | `Ek99235Table` | 同上（`ek_finalize.sh` 统一收尾） |
| CVE-2026-99491 | `ExtractEngine.kt` + `ek99491tracefs-6.6`（源码 `payload/src/ek99491`） | `WacomBuiltin` + 标定 | 载荷到 uid0 + permissive 后调用 `ek_finalize.sh`，两种模式均可 |
| CVE-2026-143204 | `Ek143204.kt` + `ek143204_run.sh`（无 post 脚本） | `Ek143204Table` + 自定义标定 | 同上 |
| CVE-2026-98260 | `Ek98260Runner.kt` + `payload/ek98260`（官方 timer `bin/ek98260` + `ek98260_chain.sh`） | 支持随包官方 timer 已编译的 22 个 release（与 vendored kbuilds 一致）；21 个有随包全符号表可 kopatch，`6.1.157-android14-11-maybe-dirty` 仅 lateload | 官方 timer 提权到 uid=0 + Permissive 后交 `ek_finalize.sh`；kopatch/lateload 均由 finalizer 执行 |

成功判据（m01483 最终口径）：`/proc/modules` 存在管理器模块，或本轮日志命中 `[+] ksu ready`，二者任一即成功。三步骤仍严格顺序执行：推所选链文件（同路径直接替换）→ 提权到 uid=0 且 SELinux Permissive → 唯一 `ek_finalize.sh` 按所选装载器注册管理器并恢复 enforcing。屏幕只显示结论与标记，完整原始诊断仅落盘。

## 更换装载器

主页「更换装载器」可选：
- `kopatch → finit_module`：从已安装管理器 APK 现场抽 `manager.ko`/`ksud`，`ek-loader`（98260 已不内置装载器）按本次开机符号与 slide 重定位修补，再由 `finit_module` 装载主模块。
- `ksud late-load`：不修补、不直接装载主 KO；提权到 uid=0 且 permissive 窗口仍在时交 `ek_finalize.sh` → `ksu_stage.sh` 走管理器 `ksud late-load` 阶梯并注册。

选择写入 SharedPreferences `backend.loaderMode`，对 53361 / 99235 / 99491 / 143204 / 98260 五链生效。两种模式均只由 `ek_finalize.sh` 装载、注册、恢复 enforcing。

## 目录

- `app/src/main/kotlin/com/extractkit/app/`：全部 Kotlin（`RunModel` 编排判定、`ChainGate` 内核门禁、`GlassMainActivity` + `GlassSheets` 界面、`Ek98260Runner` 98260 编排、各链 runner/标定）。
- `app/src/main/assets/stage/`：`ek_finalize.sh`（唯一收尾入口：前置 uid0+permissive、按模式装载、校验注册强证据、唯一恢复 enforcing）、`ksu_stage.sh`（注册阶梯与 `EK_STAGE_REGISTERED` 证据）。
- `app/src/main/assets/payload/`：`ek53361`、`ek99235`、`ek99491tracefs`、`ek143204`、`ek-loader`、`ek98260/{bin,scripts}`（`bin/ek98260` 官方 timer + `bin/ek98260prep` 管理器抽取，脚本 `ek98260_common.sh` / `ek98260_chain.sh`）。
- `payload/src/`：可读/可重建源码（`ek-loader` C、`ek99491` C、`ek143204` C、`ek98260` 官方 MIT timer C 与 kbuilds）。
- `docs/ASSETS.md`：资产与目录规范 —— 新增内核、改路径、加资产之前先读。
- `payload/PROVENANCE.md`：每个出厂字节来源与可重建性。
- `tools/symtool.py <raw Image> -o OUT`：一次解析新内核完整 kallsyms（`kallsyms_<release>.txt` 与 `symbols/symbols-<release>.json`）并生成 53361/99235 profile、kaslr、ksyms、ko_syms；兼容 legacy/6.4/modern 格式，BTF 由镜像内嵌或 `--btf` 提供。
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
