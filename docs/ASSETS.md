# 资产与目录规范（维护手册）

本文件是 ExtractKit 的「文件放哪里、叫什么、怎么加」的唯一约定。改路径前先改这里。

## 1. 工作区（仓库根）三级结构

```
extract-kit/
├─ README.md                 产品入口：版本、链路表、装载器说明
├─ docs/                     维护文档（本文件；新增文档一律放这里）
├─ app/                      应用模块（唯一出货目标）
├─ payload/                  载荷源码与溯源
│  ├─ PROVENANCE.md          每份二进制/源码的上游与许可
│  ├─ src/                   可重建 C/Rust 源码（ek-loader / ek99491 / ek143204 / ek98260 / ek53361 / ek99235 / ek97935 / ek-extractko / common）
│  ├─ tools/                 载荷构建脚本
│  └─ artifacts/             构建产物留档（不入 APK）
├─ tools/                    仓库级校验与生成（gen-sums / gen-ksu-stage / symtool 生态）
├─ ui-rust/                  玻璃 UI 的 Rust 核心（schema 真源）
├─ glass/                    玻璃 UI 设计素材/参考
├─ upstream/                 上游快照（只读，不再分发；保留血统与许可证据）
└─ gradle/, gradlew*, *.kts  构建
```

规则：
- 一级只允许上面这些目录 + 构建文件；临时脚本、日志、反编译中间产物不进仓库（放 `D:/deepseek work/analysis/<主题>-<日期>/`）。
- 源码目录不再使用 `app/src/main/java/`；Kotlin（含测试）统一 `app/src/main/kotlin/` 与 `app/src/test/kotlin/`，包名 `com.extractkit.app`。
- 新增顶层目录必须在 README「目录」段与本文件同步登记，否则视为违规。

## 2. 软件资产（APK 内）三级结构

```
app/src/main/assets/
├─ SHA256SUMS.txt                资产总清单（tools/gen-sums.py --write 生成）
├─ stage/
│  ├─ ksu_stage.sh               仅解析管理器并注册/校验 appid；不装载、不改 enforce
│  └─ ek_finalize.sh             uid=0+Permissive 后唯一收尾：sigclear 核验、装载、注册、还原 enforcing
├─ symlib/                      共用索引（linux_kernel_index.tsv 与说明；不含 .ksg）
└─ payload/
   ├─ ek-loader/ek-loader        静态 aarch64 ELF：patch / load / sigclear（只核符号+sysfs，不调用引擎）
   ├─ ksyms/ek-g<token>.ksyms     共用完整内核符号表（31 个 token，各引擎自清和标定共用）
   ├─ ek-extractko/ek-extractko   独立 Rust 辅助程序：kopatch 从管理器 APK 抽 mgr.ko；无引擎/装载/注册
   ├─ ek53361/{EK-53361, ek53361_chain.sh, ek53361_post.sh, profiles/}（29 份：覆盖 boot 的 28 个 6.x release，另留历史 g19a；两颗 5.15 fail-closed）
   ├─ ek99235/{ek99235, ek99235_chain.sh, profiles/}
   ├─ ek99491tracefs/ek99491tracefs-6.6
   ├─ ek143204/{...}
   └─ ek98260/{bin, scripts, profiles}  EK-98260 官方 timer 链（bin/ek98260 + ek98260prep + 30 份 17 键运行期 profile，覆盖 boot 的 30 个唯一 release；kopatch/lateload 交 ek_finalize.sh）
```

命名规则：
- profile：`<链>-g<12 位小写 build token>.profile`，例如 `ek53361-g554929766a0d.profile`；release 里没有 build token 的自编内核，token 用该 profile 自己 `release=` 行的 12 位哈希，**不允许**再出现 `gg` 双前缀。
- ksyms：`payload/ksyms/ek-g<token>.ksyms`（共用，不按链分目录）；本机标定生成的表优先生效，随包表是回落。
- 全量表：随包只放 `payload/ksyms/ek-g<token>.ksyms`（31 份）；独立 gzip 对账基准 `app/src/test/resources/kallsyms/<token>.ksg`（31 份）自 9.738 迁出 main assets，不进入 APK。两者是同一内核完整 kallsyms（`.ksyms` 多两行 `#` 头）：30 个 token 直接读官方 boot 的 `analysis/boot-kallsyms/*.txt` 三列符号；`g19a495a97bff` 由已有完整 gzip ksg 解压重编；`g3cb4124251e1` 与 `6.1.157-android14-11-maybe-dirty.txt` 同源。`ek-g*.ksyms` 运行期供绑定和各引擎自身 `sigclear` 查询链接地址，未命中只回落 `/proc/kallsyms`；不读链路 profile。loader 的 `sigclear` 只核可见性并尝试 sysfs，不持有写原语；测试资源 `.ksg` 只供单测对账。9.738 删除 `Ek53361` 的旧 `full-*.ksg` 重复下发，不再在运行期解压第二份全表。生成 `python tools/gen-full-syms.py --apply`，gzip mtime=0。`g5489` 无官方 boot 对应，表项与 profile 已删除。
- 脚本：`<链>_chain.sh`（Kotlin 启动、超时/日志）、`<链>_post.sh`（uid=0 后）两级；跨链共用脚本只放 `stage/`。
- 二进制：保留上游可执行名（`EK-53361`、`ek-loader`），不加版本号后缀；版本由 APK versionCode 承载。

## 3. 新增一颗内核（标准流程）

1. 在 App「标定」页导入官方 boot.img/raw Image：解析完整 kallsyms、BTF，依次运行五链真实生成器并保存各链 profile（缺符号/字段的链单独不可跑）。也可用 `tools/symtool.py <镜像> -o <out>` 离线生成报告及符号表。
2. 更新共用 `payload/ksyms/ek-g<token>.ksyms`（全表来源 `analysis/boot-kallsyms/*.txt`）；`python tools/gen-full-syms.py --apply` 同步生成测试资源 `.ksg` 对账基准，仍不进入 APK。
3. 将对应链 profile 放入其 `profiles/<链>-g<token>.profile`；98260 使用 `ek98260-g<token>.profile`。若需在随包内核表展示，更新对应 `Ek*Table.ENTRIES`：release 与 profile `release=` 整串一致。
4. 53361 需全表五锚点与匹配 KMI；99235 需 7 链接（或 `/proc/kallsyms` 可读的对应链接）与 BTF 58 键；99491/143204/98260 由标定器生成并校验，不拿“全表文件存在”冒充链可跑。
5. `python tools/gen-sums.py --write`、`python tools/gen-ksu-stage.py --check` 后跑五闸门与 `:app:testDebugUnitTest`；覆盖 `Ek53361SymTableCoverageTest`、`Ek99235ReadinessTest`、`Ek98260CalibrationTest`、`CalibrationChainProfilesTest`。
6. 真机判据以设备日志的唯一 `EK_FINALIZE=OK` 为准；真机未连时只声明离线验证。

## 4. 校验闸门

| 命令 | 作用 |
| --- | --- |
| `python tools/gen-sums.py` | 校验全部资产 sha256（`--write` 重建清单） |
| `python tools/gen-ksu-stage.py --check` | `stage/ksu_stage.sh` 与 `payload/src/ksu_stage.h` 单源一致 |
| `python tools/check-comments.py` | 禁止源码里出现旧版本号/历史注释 |
| `python tools/check-kotlin.py` | Kotlin 结构与命名粗检 |
| `python tools/check-artifacts.py` | 六项指纹资产（含 loader、独立提取器）字节/required/forbidden 对账 |
| `sh tools/rebuild-98260.sh` | NDK r27b 重建 98260 官方 timer（payload/src/ek98260，输出 bin/ek98260）；两次构建哈希一致 |
| `NDK=<r29路径> bash tools/rebuild-99491.sh` | NDK r29 API24 重建 99491 动态 PIE（payload/src/ek99491）；脚本自动双次构建并比对，当前期望 131,704 B / `e9d6d715f0a4a8edf00e0e8941e9d68ac543b26500b9953fe3bcea7f771e3170`（上游三对象） |
| `payload/src/ek53361` / `ek99235` / `extractko` | `cargo build --release --target aarch64-linux-android --offline`（NDK r27b linker），静态 strip 双次逐字节一致；叁个产物分别放 `payload/ek53361/EK-53361`、`payload/ek99235/ek99235`、`payload/ek-extractko/ek-extractko` |
| C 资产 | runner 默认静态旗标见 `tools/build-payload.sh`；**99491 例外**：NDK r29 `aarch64-linux-android24-clang.cmd -O2 -g -Wall -Wextra -Wno-unused-parameter -fPIE -fstack-protector-strong` 编 `exp.c`/`handoff.c`，`-pie` 链 `libdl.so`/`libc.so` 后 `llvm-strip -s`，两次逐字节一致。其余静态 C 资产 NDK r27b 构建；双次一致后更新资产 |

构建（Windows，离线）：

```
"D:\dsh-tool\jdk-21.0.12.1+1\bin\java.exe" -Dorg.gradle.appname=gradlew ^
  -classpath "gradle\wrapper\gradle-wrapper.jar" ^
  org.gradle.wrapper.GradleWrapperMain --offline --console=plain ^
  :app:testDebugUnitTest :app:assembleRelease
```

## 5. 清理约定

- 过期的 `docs/*.md`、截图、一次性脚本直接删，不留在仓库里「供参考」；血统证据只保留在 `upstream/` 与 `PROVENANCE.md`。
- 代码注释只解释「现在为什么这样」，不写 `9.6xx` 版本历史；历史写在 `D:/deepseek work/EXTRACTKIT-STATE.md`。
