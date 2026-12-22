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
│  ├─ src/                   可重建 C 源码（ek-loader / ek99491 / ek143204）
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
│  ├─ ksu_stage.sh               统一收尾：注册管理器 / late-load / 还原 enforcing
│  └─ ek_finalize.sh             uid=0 后统一入口（kopatch 或 lateload 模式）
├─ symlib/kallsyms/<token>.ksg   全量符号表（按需，体积大，只有测试用）
└─ payload/
   ├─ ek-loader/ek-loader        静态 aarch64 ELF：patch / load / probe / anchor
   ├─ ksyms/ek-g<token>.ksyms     共用内核符号表（28 颗，所有链同源）
   ├─ ek53361/{EK-53361, ek53361_chain.sh, ek53361_post.sh, profiles/}
   ├─ ek99235/{ek99235_harness, ek99235_chain.sh, profiles/}
   ├─ ek99491tracefs/ek99491tracefs-6.6
   ├─ ek143204/{...}
   └─ ek98260/{bin, scripts}   EK-98260 官方 timer 链（bin/ek98260 + ek98260prep；kopatch/lateload 交 ek_finalize.sh）
```

命名规则：
- profile：`<链>-g<12 位小写 build token>.profile`，例如 `ek53361-g554929766a0d.profile`；release 里没有 build token 的自编内核，token 用该 profile 自己 `release=` 行的 12 位哈希，**不允许**再出现 `gg` 双前缀。
- ksyms：`payload/ksyms/ek-g<token>.ksyms`（共用，不按链分目录）；本机标定生成的表优先生效，随包表是回落。
- 全量表：`symlib/kallsyms/<token>.ksg` 只供测试对账，运行期不用；g12ec 无 boot 镜像/全量表，`__tracepoint_sys_exit` 为 enter+0x48 推断，6 个管理器 late import 暂缺（`__warn_printk`/`ksys_unshare`/`init_cred`/`fsnotify_destroy_group`/`anon_inode_getfd`/`mutex_trylock`），运行期回退 `/proc/kallsyms`，取不到时该内核建议 lateload。
- 脚本：`<链>_chain.sh`（Kotlin 启动、超时/日志）、`<链>_post.sh`（uid=0 后）两级；跨链共用脚本只放 `stage/`。
- 二进制：保留上游可执行名（`EK-53361`、`ek-loader`），不加版本号后缀；版本由 APK versionCode 承载。

## 3. 新增一颗内核（标准流程）

1. `tools/symtool.py <raw Image 或 boot.img> -o analysis/boot-adapt-<date>/out/sym/<name>/`，产出 `profile`、`ksyms`、`report.txt`。
2. 把 `ek53361-g<token>.profile`、`ek99235-g<token>.profile`（同 token）拷进对应资产目录，`ksyms` 放共用目录 `payload/ksyms/ek-g<token>.ksyms`。
3. 在 `Ek53361Table.ENTRIES` 与 `Ek99235Table.ENTRIES` 各追加一条（release 必须与 profile 内 `release=` 逐字一致；`tested=false`、`bindMiss=null`）。
4. `python tools/gen-sums.py --write` 重写 `assets/SHA256SUMS.txt`。
5. 跑 `:app:testDebugUnitTest`：`Ek53361TableTest`（条数与唯一性）、`Ek53361SymTableCoverageTest`（精简表 vs 全量表）、`Ek99235ReadinessTest`（每条都要有 53361 KASLR profile）。
6. README 链路表的「内核支持」列不用逐颗列；以两张表为准。

## 4. 校验闸门

| 命令 | 作用 |
| --- | --- |
| `python tools/gen-sums.py` | 校验全部资产 sha256（`--write` 重建清单） |
| `python tools/gen-ksu-stage.py --check` | `stage/ksu_stage.sh` 与 `payload/src/ksu_stage.h` 单源一致 |
| `python tools/check-comments.py` | 禁止源码里出现旧版本号/历史注释 |
| `python tools/check-kotlin.py` | Kotlin 结构与命名粗检 |
| `python tools/check-artifacts.py` | 载荷产物与 PROVENANCE 对账 |
| `sh tools/rebuild-98260.sh` | NDK r27b 重建 98260 官方 timer（payload/src/ek98260，输出 bin/ek98260）；两次构建哈希一致 |

构建（Windows，离线）：

```
"D:\dsh tool\jdk-21.0.12.1+1\bin\java.exe" -Dorg.gradle.appname=gradlew ^
  -classpath "gradle\wrapper\gradle-wrapper.jar" ^
  org.gradle.wrapper.GradleWrapperMain --offline --console=plain ^
  :app:testDebugUnitTest :app:assembleRelease
```

## 5. 清理约定

- 过期的 `docs/*.md`、截图、一次性脚本直接删，不留在仓库里「供参考」；血统证据只保留在 `upstream/` 与 `PROVENANCE.md`。
- 代码注释只解释「现在为什么这样」，不写 `9.6xx` 版本历史；历史写在 `D:/deepseek work/EXTRACTKIT-STATE.md`。
