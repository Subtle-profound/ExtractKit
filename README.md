# ExtractKit

Android 端内核提权研究与验证工具集：环境探测 → 选链 → 下发资产 → 漏洞提权到 uid=0 → 统一收尾（装载 + 注册管理器 + 还原 enforcing）。Compose 单 Activity，包名 `com.extractkit.app`，minSdk 31 / targetSdk 35，arm64-v8a。

| 项 | 值 |
| --- | --- |
| 当前版本 | 9.703 (versionCode 892) |
| 交付 APK | `D:/deepseek work/ExtractKit-9.703.apk` |
| 源码 | `D:/deepseek work/extract-kit` |
| 状态台账 | `D:/deepseek work/EXTRACTKIT-STATE.md` |
| 维护手册 | `docs/ASSETS.md`（目录/命名/加内核流程/校验闸门） |

仅用于自有设备/固件的本地安全研究。

## 链路

| 后端 | 入口 | 内核支持 | 装载方式 |
| --- | --- | --- | --- |
| CVE-2026-53361 | `Ek53361.kt` + `ek53361_chain.sh` / `ek53361_post.sh` | `Ek53361Table` 内置档 + 标定 | `kopatch → finit_module` 或 `ksud late-load` |
| CVE-2026-99235 | `Ek99235.kt` + `ek99235_chain.sh` | `Ek99235Table` | 同上（`ek_finalize.sh` 统一收尾） |
| CVE-2026-99491 | `ExtractEngine.kt` + `ek99491tracefs-6.6`（源码 `payload/src/ek99491`） | `WacomBuiltin` + 标定 | 载荷到 uid0 + permissive 后调用 `ek_finalize.sh`，两种模式均可 |
| CVE-2026-143204 | `Ek143204.kt` + `ek143204_run.sh` / `ek143204_post.sh` | `Ek143204Table` + 自定义标定 | 同上 |
| CVE-2026-98260 | `M6Runner.kt` + `payload/m6`（上游 M6+Forge 原生链） | 随包 6.1.157 `g84ffa64b710b` / `g7db56fb8f741`；标定的其他内核由 `M6Calib.generate98260` 现算 profile + `exploit-98260-dyn` 装载（`geea2a15bc40e` 已修复） | `kopatch → finit_module` 或 `ksud late-load` |
| CVE-2026-99490 | `M6Runner.kt` + `payload/m6` | 随包 6.1.157 `g84ffa` / `g7db56fb8f741` / `geea2a15bc40e`；标定的 6.1/6.6/6.12 内核由 `M6Calib.generate99490` 按布局现算 profile（`wacom_hid_str` 继承模板） | 仅 `kopatch`（credload 内建 `finit_module`，无法拆成 ksud late-load） |

成功判据：`/proc/modules` 出现 kernelsu 系模块；M6 链还要求注册证据（kopatch `@@OK|crown|`，lateload `EK_FINALIZE=OK`）。

## 更换装载器

主页「更换装载器」可选：
- `kopatch → finit_module`：从已安装管理器 APK 现场抽 `manager.ko`/`ksud`，`ek-loader`（或 M6 自带 `kopatch`）按本次开机符号与 slide 重定位修补，再由 `finit_module` 装载主模块。
- `ksud late-load`：不修补、不直接装载主 KO；提权到 uid=0 且 permissive 窗口仍在时交 `ek_finalize.sh` → `ksu_stage.sh` 走管理器 `ksud late-load` 阶梯并注册。

选择写入 SharedPreferences `backend.loaderMode`，对 53361 / 99235 / 99491 / 143204 / 98260 生效；99490 仅支持 kopatch。

## 目录

- `app/src/main/kotlin/com/extractkit/app/`：全部 Kotlin（`RunModel` 编排判定、`ChainGate` 内核门禁、`GlassMainActivity` + `GlassSheets` 界面、`M6Runner` M6 编排、各链 runner/标定）。
- `app/src/main/assets/stage/`：`ksu_stage.sh`（统一收尾/注册/回滚 enforcing）、`ek_finalize.sh`（uid0 后统一入口）。
- `app/src/main/assets/payload/`：`ek53361`、`ek99235`、`ek99491tracefs`、`ek143204`、`ek-loader`、`m6/{bin,scripts,profiles,syms}`。
- `payload/src/`：可读/可重建源码（`ek-loader` C、`ek99491` C、`ek143204` C）。
- `docs/ASSETS.md`：资产与目录规范 —— 新增内核、改路径、加资产之前先读。
- `payload/PROVENANCE.md`：每个出厂字节来源与可重建性。
- `ui-rust/`、`glass/`：界面相关 Rust/glass 辅助代码。

## 构建与验证

无在线设备/模拟器，Android 侧结论仅到编译、单测与产物静态检查；真机行为未验证。

```bash
# 离线单测 + Release（Windows 下用批处理保证含空格 classpath 不被拆开）
cmd /c "D:\deepseek work\analysis\build-ek694.bat"
# 资产汇总与指纹校验
python tools/gen-sums.py --write
python tools/check-artifacts.py
python tools/check-comments.py
python tools/check-kotlin.py
python tools/gen-ksu-stage.py --check
# 98260 动态二进制（NDK r30，逐字节可复现）
sh tools/rebuild-98260.sh
```

构建条件：JDK 21、Gradle wrapper 离线缓存；`ek-loader`/`ek99491` 源码可用 NDK r30 重编。
