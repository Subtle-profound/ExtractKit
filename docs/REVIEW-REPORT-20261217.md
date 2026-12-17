# ExtractKit 全量人工代码审查报告

- 日期：2026-12-17
- 仓库：`D:\deepseek work\extract-kit`（审查前 `git init`，无历史版本控制）
- 基线提交：`a2da207 baseline: before full manual review`（493 tracked 文件）
- 修复提交：`8127344 review: full manual audit fixes (naming, refs, correctness, cleanup)`（67 文件变更，787 insertions / 2190 deletions）
- 零警告提交：见第 6 节（17 个 Kotlin 警告清理 + 构建工具链升级）
- 完整备份：`D:/deepseek work/_review-backup-extract-kit-20261217`（robocopy，不含 .gradle/.kotlin/build/target/.git）

## 1. 审查范围与方法

对非构建源码做逐行人工审查：app Kotlin 约 20269 行 / 203 个 .kt、glass 2143 行、payload 约 10000 行 C/H/SH、tools 约 3000 行 py/sh、ui-rust 约 800 行、app/src/test 约 8416 行 / 98 测试类。

12 个子智能体并行分工：core-exec、core-config（核心 Kotlin）、ui、ui2（UI/glass/Rust）、payload、payload2（C/payload）、tools、tools2（脚本）、build、build2（构建配置）、tests-assets、tests2（测试与资产文档）。中途的 PI_AI_ERROR / AUTH 403 / QUOTA 402 均为环境错误，经重启或恢复后各路均交付结论。

## 2. 已修复问题（按类别）

### A. 核心执行链正确性（app/src/main/kotlin/com/extractkit/app/）

- `KallsymsFinder.kt`：plausibleAddr 上界由恒假交集（`u < 0x1000000000000uL` 与 `u >= 0xFFFF000000000000uL` 无交集）改为仅判高位，absoluteLayout 不再恒失败；与 `tools/find-kallsyms.py` 的 0xFFFFFF8000000000 判据对齐。
- `PayloadCatalog.kt`：leak_uid0 successMarkers 改为 payload 实际输出的 `[+] leak-only run complete`，原长串永不命中。
- `ImageUnpack.kt`：unpackZip 先扫描 targetName、关闭流后重新 openInputStream 定位同名条目；unpackZstd 的 pump 失败改为 getOrNull() 落到 chunked 分支。
- `HonorOtaDownloader.kt`：op 目标改为 dstBlock/numBlocks 范围校验 + Math.multiplyExact/addExact 溢出检查 + MAX_DOWNLOAD 上限；httpStream 只接受 206；fetch 校验 mLen；非零写前校 dstOff+data.size。
- `ExtractEngine.kt`：deploy 的 cfgBytes==null 分支先删除旧 device.cfg；run 链成功后以 `observeKsudModule(20_000L) == LOADED` 为写入 last_ok_boot/last_ok_manager 的前提，避免 uid0 出现即误判成功。
- `RunModel.kt`：settleOnModule 在模块已加载时按 localBootId 写 last_ok_boot 与 managerPkg（覆盖独立链）；refresh 的 rooted 探测移入 `if (!busy)` 防止与 start 并发覆盖。

### B. payload C 源码（payload/src/）

- `ek-core-uid0.c`：harvest 槽位数 600000→400000 与 g_evs 匹配；`g_lay_raw_n > 0` 守卫；site 回填加越界检查；每轮 attempt 清零 cred 全局；osrelease 读取失败即拒绝运行并记 guard 日志；fragmented range 失败路径 munmap+close；spray sock_count<1 直接返回；cred verify 失败 park。
- `ek98260-6.12/cve98260.c`：wr() 改为处理短写/EINTR 的循环；start_spray_threads 中 per<=0 直接返回；非 KSU 链以 child 的 setuid/reuid 返回值 + waitpid 退出码判定 child_ok，失败不再 return 0。
- `ek98260-6.12/ekmain.c`：补 `sys/wait.h`；找到可用管理器后 setenv EXTRACTKIT_MGR；ek_prep_ksu 失败置 ksu_prep_ok=0，仅在 rc==0 && ksu_prep_ok 时打印 KSU_LOADED，否则 rc=2。
- `ek98260-6.12/uid0.c`：spray sock_count 守卫；plant V 偏移超出 sockbuf 时记日志并保留 zombie，不再越界写。
- `vuln_precheck.h`：仅 verified 才 ok=1；known 未 blocked 未 verified 时要 --force。
- `ek-calib.c`：wr() 检查负值返回 -EIO 与短写。
- `ksu_stage.sh`：try_load 去管道，改重定向临时文件取 $?；删除 /data/adb/ksu/lib insmod 回退，仅以 /proc/modules 判定。
- `runtime_cfg.h`：注释更新 count=38（含 cred_uid_off）/39（早期 v2 跳过重复读取）。
- `payload/tools/perf_probe.c`：sysconf 页大小校验、ioctl RESET/ENABLE 失败报错并 munmap/close；修复两处被物理断行的 printf 格式串。

### C. 构建与配置

- `app/build.gradle.kts`：由 GBK 混合截断字节重写为 UTF-8，恢复被损坏注释吞掉的语言资源过滤配置；noCompress 去掉不存在的 ek98260-6.18；移除失效的 assets/ekcalib/libekcalib.so exclude；AGP 8.11+ 弃用 resourceConfigurations，第 6 节已迁至 `androidResources.localeFilters`。
- `app/proguard-rules.pro`：重写为干净 UTF-8，去除重复的 rikka/moe keep，保留实际存在的 `com.extractkit.app.IExtractService`（含 $Stub）与 ExtractUserService。
- `app/src/main/AndroidManifest.xml`：删除 `WRITE_EXTERNAL_STORAGE(maxSdk28)`（与 minSdk31 冲突）。
- `app/src/main/res/values/themes.xml`：删除重复的 windowLightStatusBar。
- 两份 `SHA256SUMS.txt`：按磁盘实际资产重算 157 条，修正 28 条失效哈希，两份逐字节一致。

### D. 编码与文档

- `README.md`：原文有 918 处三字节 UTF-8 被截成两字节+0x3F 的损坏（备份副本同样损坏，无干净源可逐字恢复）；按原 6 章结构重写为干净 UTF-8，保留技术事实并修正过时版本号（9.667/856→9.668/857）与构建输出路径。成品 13529 B / 145 行，U+FFFD=0。

### E. 测试规范化

- 8 个测试文件（Boot612ProbeTest、Calib612ImgTest、CalibBoot4Test、WacomProbe401Test、KoSymsGenTest、PpgImageTest、G142ParserSyncTest 等）把缺素材即静默 return / throw 改为 `org.junit.Assume.assumeTrue` / `AssumptionViolatedException`，跳过原因可见。
- `PayloadCatalogTest.kt`：新增 sha256SumsMatchesEveryAssetOnDisk，校验清单每条存在且哈希匹配、磁盘文件全部入清单、payload 副本与根清单一致。

### F. 工具脚本（tools/）

- `check-kotlin.py`、`check-comments.py`：按词法重写（剥离 raw 串/注释/字符串/字符字面量），消除 INTERP、UNCLOSED、反斜杠奇偶等误报。
- `check-parity.py`、`check-honor-funcs.py`、`check-honor-parity.py`：honor/brm/k618 链已移除，缺产物/缺参考时改为 [skip] exit 0。
- `gen-sums.py`：改为默认校验、仅 `--write` 才重写，覆盖整个 assets/，校验逐条哈希+磁盘覆盖+两份一致。
- `build-perfprobe.py`：SRC 改为 payload/tools/perf_probe.c，NDK_HOME 默认 D:/dsh tool/android-ndk-r30，自动建输出目录，缺源/缺 NDK [skip]。

### G. 过时文件清理

- `tools/archive/`：删除 24 个零外部引用的历史脚本（build510/build879~889/build_payload/split-fam/probe-kallsyms 等）。
- `ui-rust/android-debug/`：删除 6 个 tracked 文件（陈旧调试脚手架，硬编码常量与 Rust 实现不一致、外部零引用）；编译残留 perfprobe 产物目录一并清理。

## 3. 验证结果

| 项 | 结果 |
| --- | --- |
| `testDebugUnitTest --rerun-tasks` | BUILD SUCCESSFUL；98 xml / 444 tests / 0 failures / 0 errors / 14 skipped（跳过均为缺外部素材探针，已 assumeTrue 规范化） |
| `assembleRelease` | BUILD SUCCESSFUL；app-release.apk 28,630,070 B（零警告编译后，见第 6 节） |
| `check-kotlin.py` | BALANCE OK，exit 0 |
| `check-comments.py` | comment-nesting OK，exit 0 |
| `gen-sums.py` | 157 rows verified; both SHA256SUMS.txt identical，exit 0 |
| `check-honor-funcs.py` / `check-honor-parity.py` / `check-parity.py` / `check-env-plumbing.py` | 全部 exit 0（移除链按 [skip] 处理） |
| 源码编码扫描 | .kt/.kts/.c/.h/.py/.sh/.md/.xml/.pro/.toml/.aidl/.gradle 中非法 UTF-8 或 U+FFFD 文件数 = 0 |
| diff 质量 | 行尾符已归一（HEAD 为 LF，修复了 7 个被翻成 CRLF 的文件）；最终 787 insertions / 389 deletions，逻辑改动可读可回滚 |

## 4. 未修复项（保留并说明理由）

- **Rust .so 陈旧**：预编译 libextractkit_ui.so（413008 B）与 ui-rust/lib 同哈希，但 target aarch64 release（407104 B）无 JNI_OnLoad/Java_*，且不含 lib.rs 现码字符串；jni modified UTF-8 对 emoji/NUL 处理有缺陷。需 NDK 重编 Rust 库，超出本次源码审查范围。
- **UI 低优先项**：GlassMainActivity tick 无生命周期、KitTabs 下载 scope 不取消、部分死代码（CenterCapBtn、UiTiming、adaptLabel 同值分支）、ShapeProvider 无 stable key。属优化项，不影响正确性。
- **docs 历史台账**：docs/chain-* 系列为已移除链的记录；98260-flow.md 有少量行号/Bytes 过时与死链。保留作审查证据来源，未改写。
- **payload 低优先项**：6.12 uid0 宽松尺寸匹配、ko_patch strtoull/vermagic/partial 返回值、logf 每行 fsync、ksu_stage 引号与 chmod 0666、core MODE_PTR 死代码。风险较低，留待后续。
- **16 个无 assert 的生成器型测试**：属项目既有的"生成器即测试"设计，未改其语义。

## 5. 回滚方式

- 撤销审查修复：`git revert 8127344`（保留基线）或 `git reset --hard a2da207`（回到审查前状态）。
- 撤销零警告编译改动：revert 第 6 节对应提交（见 git log）。
- 完整文件级备份：`D:/deepseek work/_review-backup-extract-kit-20261217`。
- 审查日志：`D:/deepseek work/_review-test-final.log`、`D:/deepseek work/_review-release-build.log`；零警告构建日志：`D:/deepseek work/_final-hack-clean-build.log`。

## 6. 零警告编译收尾（2026-12-17）

目标：在审查修复基础上进一步达成"最干净编译"——清零 Kotlin 编译器警告、Gradle 弃用提示与 R8 Kotlin metadata 解析警告。

### 改动

- Kotlin 警告共 33 处（主源码 11 + 测试 22）：去掉多余 `!!`、冗余 `?.` / `.toLong()` / `.toFloat()`、恒真条件；魔数判定 `b[1].toInt() != 'E'.code.toInt()` 改为 `b[1] != 'E'.code.toByte()`；`pi.versionCode` 加 `@Suppress("DEPRECATION")`（minSdk31 下该分支不可达，仅为编译期 API 兼容）。涉及 17 个 .kt 文件。
- `glass/build.gradle.kts`：删除 `-Xcontext-parameters`（Kotlin 2.4.10 默认启用，属冗余）。
- `app/build.gradle.kts`：`resourceConfigurations += listOf("zh", "en")` 迁至 `androidResources { localeFilters += listOf("zh", "en") }`（AGP 8.11+ 弃用前者）。
- `gradle/wrapper/gradle-wrapper.properties`：Gradle 8.9 → 8.14.4，networkTimeout 10000 → 120000（Kotlin 2.5 起最低要求 8.14.4；官方 distributionUrl 直连超时，改腾讯云镜像下载）。
- 根 `build.gradle.kts`：AGP 8.7.2 → 8.13.2；新增 buildscript classpath `com.android.tools:r8:9.1.57`，覆盖 AGP 内置过旧 R8（Kotlin 2.4.10 metadata 需 R8 9.1.29+）。

### 关键排查结论

- 官方兼容表：Kotlin 2.4 需 AGP 8.5.2+ / R8 9.1.29+。
- AGP 8.7.2 + R8 hack：metadata 0，但新增 2 条 async parsing + 1 条 resource shrinker 提示（AGP provider 太旧）。
- AGP 8.13.2 纯用（严格 clean）：metadata 23（自带 R8 仍太旧）、async 0。
- `--rerun-tasks` 不清 buildscript 缓存，"纯 AGP metadata 0" 是 hack 残留缓存的假象，必须以 `clean` 为准。
- 最终组合 AGP 8.13.2 + R8 9.1.57：clean 构建 metadata 0 / deprecated 0 / Kotlin 0，仅剩 2 条 R8 async parsing 降级诊断。

### 最终验证（clean --rerun-tasks）

| 项 | 结果 |
| --- | --- |
| Kotlin 编译器警告 | 0 |
| Gradle 弃用提示 | 0 |
| R8 Kotlin metadata 解析警告 | 0（23→0） |
| R8 async parsing 降级诊断 | 2（工具链固有，非项目代码，不可从项目侧消除，不影响产物） |
| 单测 | 98 xml / 444 tests / 0 failures / 0 errors / 14 skipped |
| BUILD | SUCCESSFUL |
| APK | 28,630,070 B |

### 残留说明

2 条 `WARNING: R8: Class file resource provider does not support async parsing: com.android.builder.dexing.r8.ClassFileProviderFactory$OrderedClassFileResourceProvider` 是 R8 尝试异步解析程序资源时，AGP 内部 provider 未实现异步接口而回退同步的性能提示。AGP 的 provider 类不可从项目侧替换，R8 jar 内亦无开关（版本降到 9.1.31 仍触发），属工具链固有降级诊断，不影响编译成功、产物正确性与警告归属，故保留。

构建日志：`D:/deepseek work/_final-hack-clean-build.log`。

审查修复改动已提交于 `8127344`（修复）与 `e2c75d6`（报告）；零警告编译改动见本节。

## 7. 链路专项审查（第二轮，2026-12-17 晚）

- 专项提交：`038eeed review: fix chain verdict semantics, routing order and RunModel refresh races`（11 文件，181 insertions / 127 deletions）
- 方式：按链路拆分子智能体并行只读审查（98260、99235、53361、98937、99491 tracefs raw、wacom 99491、perf 标定/verdict），lead 合并修复。chain-99235、chain-verdict 交付；其余子智能体因服务端 502/403/402 未交付，其结论未混入本提交。

### 7.1 已修复

1. **Ek53361.kt / Ek99235.kt 成功判据**：脚本成功行是 `EK53361_RESULT=OK ok=1 ... root=0 ... what=module_live` / `EK99235_RESULT=OK module_live=1 via=proc_modules`，不含 `root=1`；原 `val ok = layers.root` 恒 false，改为 `layers.ok`。Ek53361 全量表推送日志路径由错误的 `.ksyms.gz` 改为 `.ksg`（post.sh 解压并改名）。Ek99235 结构键注释由 25/26 等旧数订正为 58 键（47 布局字段 + 9 cred 身份槽 + tpf_stride + cred_off）。
2. **流式成功判据（StreamLifecycle.kt / ExtractEngine.kt）**：新增 `streamOutcomeOk(marker, clean, failed, fatal, parked=false)`，要求命中 marker、clean 收尾、无 failed、非 fatal、非 parked；streaming 的 ok 不再吞失败证据。失败标记改为不依赖 `marker == null` 独立判定，成功行之后的 PARKED / forged cred 等仍记账。
3. **tracefs 链 late load**：`late` 改为 `res.ok && marker=="[+] ksu ready" && failed==null && !fatal && !timedOut && !parked`，marker 后超时/ parked 不再判 rooted。
4. **RunModel 并发裁决**：`settleOnModule` 推进 `verdictSeq` 并置 `settledThisRun`；`refresh()` 的 rooted 覆盖与 boot 成功态读盘写均校验 `verdictSeq == vgen`，运行期间发起的刷新不再把已落定的成功翻回；`finally` 仅在本轮未落定（`!settledThisRun`）且未 rooted 时才 refresh。settleOnModule 成功时同步 `okManagerPkg/succeededThisBoot`。
5. **路由一致性**：统一为 `98937 > CALIB > 53361 > 99235 > 默认`（backendOf 标签顺序、start 执行顺序、UI 选中态一致）；`useCALIB` 补上 BackendSheet 入口（原无 UI 可选项）；99491 tracefs raw 结构上恒失败，start 不再读取该旧开关，UI 该行置灰不可点，旧 prefs 残留不再进入必然失败链路。
6. **注释订正**：ExtractEngine 明确本层 Outcome.ok 仅表 extract 层 uid/cred 证据，模块是否加载最终由 RunModel.settleOnModule 读 /proc/modules 裁决；Verdict.kt KDoc 同步两段判据并删除「已加载 kernelsu」的不实描述。
7. **测试**：StreamLifecycleTest 新增 parked=true 断言；RunModelTest 更新计数并新增 `startRoutingOrderMatchesBackendLabelPriority` 固化路由顺序；PayloadChainRegressionTest 断言新的 late 与 streamOutcomeOk 写法。

### 7.2 本轮验证

| 项 | 结果 |
| --- | --- |
| `testDebugUnitTest --rerun-tasks`（首轮） | 445 tests / 1 failed（本次新增的注释关键字误触发 text 断言），已修断言 |
| `testDebugUnitTest`（修复后） | 98 xml / 446 tests / 0 failures / 0 errors / 14 skipped，BUILD SUCCESSFUL in 27s |
| `assembleDebug` | BUILD SUCCESSFUL in 28s（日志 `D:/deepseek work/_chain-review-build.log`） |
| `assembleRelease` | BUILD SUCCESSFUL in 52s；app-release.apk 28,630,070 B；仅余 2 条 R8 async parsing 工具链诊断（日志 `D:/deepseek work/_chain-review-release.log`） |
| 换行/空白 | `git diff --check` 无输出；RunModelTest 被子智能体转成 CRLF 已还原 LF，全部改动文件 w/lf |
| 单测日志 | `D:/deepseek work/_chain-review-test3.log` |

### 7.3 专项未处理（低优先，保留说明）

- Ek99235Table.readiness 对两个 NO_BUNDLED_KASLR token 在本机已标定时判 READY，但实际仍需 forge53361 成功，略乐观；手动 slideHex 无格式校验；Ek99235 脚本失败路径不打印 EOF 结束哨兵（Kotlin 靠 ReaderDone 仍能收尾判 FAIL）；EkProfileForge 头注键数待同步。
- chain-99235 / chain-verdict 以外链路的子智能体未交付，98260、98937、wacom99491 的专项结论本轮未形成；本提交仅包含 lead 已核对并可测的部分。
