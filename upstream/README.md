# upstream/ — 每条链的上游源码快照

这里放的是各条链**上游仓库的原样快照**，只读、不做本地修改。目的是让 `payload/` 与
`app/src/main/assets/` 里的每一个移植件都有对应的、可读可改的上游对照——审计一条链时先读上游，
再读我们的改动；要改行为时先确定改的是上游逻辑还是本地补丁。

## 目录

| 目录 | 上游 | 许可 | 文件 | 体积 | 备注 |
|---|---|---|---|---|---|
| `woshigenm-53361/` | woshigenm · CVE-2026-53361（Rust harness） | MPL-2.0（NOTICE 署名 Aoki-Shinshi） | 63 | 996 KB | 含 `REPORT.md` 364 KB 真机日志、`CHAIN-PRINCIPLES.md`、`KSU-CHAIN.md`、`mod/`、`profiles/` |
| `aoki-53361/` | Aoki-Shinshi · CVE-2026-53361 | GPL-2.0-only（另有 `LICENSE-MPL`） | 36 | 554 KB | `harness/` 9 个 shell 脚本，与 Kit 的 `ek53361_*.sh` 同代 |
| `aoki-99235/` | Aoki-Shinshi · CVE-2026-99235（Rust） | MPL-2.0 | 12 | 111 KB | 只有 `src/main.rs` + `src/profile.rs`，**没有 harness 脚本** |
| `woshigenm-98260/` | woshigenm · CVE-2026-98260 | MIT | 36 | 363 KB | git HEAD `8c0a63f363f8ed69b3e03ad94f797542abf8ee81`（2026-11-12），含 `app/native/`、`app/assets/`、`src/` |
| `fanxiaochao-99491/` | FANXIAOCHAO · CVE-2026-99491 | GPL-2.0 | 22 | 517 KB | `src/exp.c` 220 KB 是 tracefs 那条链的祖先，`scripts/`、`data/` 齐全 |

合计 169 个文件、约 2.5 MB。业务代码量远小于二进制：随包的引擎二进制（`EK-53361`、`ek99235`、
`ek99491tracefs-6.6`、`ek-calib`）都没有对应的可编译源码，见下面「没有源码的部分」。

## 内容怎么钉住

这几棵树在本地拿到时都不带 `.git`（`woshigenm-98260` 的 HEAD 已记在上面），所以用**内容**而不是提交号固定：

- `upstream/VENDOR.sha256` 逐文件列 sha256（路径相对仓库根），169 行。
- 校验：`python tools/gen-upstream-sums.py` → `[ok] 169 vendored files verified`；漂移会打出坏文件的清单并 `exit 1`。
- 重建：`python tools/gen-upstream-sums.py --write`（只在**有意**更新快照时用，并在对应 `VENDOR.md` 写明差异）。
- 排除项：`target/`（构建产物）、`.git/`、`*.log`、`.gitignore`（上游忽略规则会污染本仓库）。
- 每个子目录的 `VENDOR.md` 记了取用来源、日期、许可、文件数、体积和整棵树的指纹，
  指纹算法 = 按路径排序后把每行 `<file sha256>  <path>` 用 LF 连接再取 sha256。

## 我们的文件 ← 上游文件

### 逐字节相同（可直接把上游文件拿回来替换，不影响行为）

| 我们的文件 | 上游文件 | 说明 |
|---|---|---|
| `payload/src/ek98260-6.12/lifecycle.h` | `woshigenm-98260/src/lifecycle.h` | 251 行，sha `52252705195a3dcc…` |
| `payload/src/ek98260-6.12/trace_ids.h` | `woshigenm-98260/src/trace_ids.h` | 875 行，sha `40e4dbd213eefbbe…` |

### 同源但已改（改了什么要看差异，不要拿上游覆盖）

| 我们的文件 | 上游文件 | 我们的行数 / 上游行数 |
|---|---|---|
| `payload/src/ek98260-6.12/cve98260.c` | `woshigenm-98260/app/native/cve98260.c` | 2,809 / 2,681 |
| `payload/src/ek98260-6.12/ko_patch.c` | `woshigenm-98260/app/native/ko_patch.c` | 952 / 923 |
| `payload/src/ek98260-6.12/kernel_profile.h` | `woshigenm-98260/src/kernel_profile.h` | 158 / 108 |
| `payload/src/ek98260-6.12/vuln_precheck.h` | `woshigenm-98260/src/vuln_precheck.h` | 217 / 214 |
| `payload/src/ek98260-6.12/ekmain.c` | `woshigenm-98260/app/native/launcher.c` | 375 / 73（重写） |
| `assets/payload/ek53361/ek53361_chain.sh` | `aoki-53361/harness/ksu_chain.sh` | 506 / 171 |
| `assets/payload/ek53361/ek53361_post.sh` | `aoki-53361/harness/cve53361-post.sh` | 5,626 / 493 |

两个 53361 脚本的**同代证据**：改动前快照与 Kit 早期副本 sha256 前 16 位相同（`aaecdeaab74119ce` / `dc8704c675e9abb7`），
现在的前 16 位是 `56c7d3336541b28e` / `01fcfee6140f1fce`（本轮加了 KON 白名单、字节钉与 `trap` 回滚）。

### 没有同名上游（本地自研或生成物）

| 文件 | 性质 |
|---|---|
| `payload/src/ek-core-uid0.c`（3,062 行） | 自研；上游 `woshigenm-98260/src/uid0.c` 已被上游提交 `3c1550c` 删除，`exp.c`/`poc.c` 也不是它的祖先 |
| `payload/src/ek53361_llpatch.c` | 自研（llpatch 注入）；逻辑参照 `aoki-53361/src/` 的 kopatch 路线 |
| `payload/src/ek-calib.c` | 自研（EXKEXT01 标定器） |
| `payload/src/runtime_cfg.h`、`device_config.h`、`trace_layout.h`、`ekassets.h` | 自研契约头 |
| `payload/src/ksu_stage.h` | **生成物**，由 `tools/gen-ksu-stage.py` 从 `assets/stage/ksu_stage.sh` 生成，不要手改 |
| `assets/stage/ksu_stage.sh`（946 行） | 自研 staging 脚本；与上游 `woshigenm-98260/app/assets/root_stage.sh`（1,754 B）不是同一代 |
| `assets/payload/ek99235/ek99235_chain.sh` | 自研；`aoki-99235` 树里没有任何 shell 脚本可对照 |

## 没有源码的部分（随包二进制）

`payload/artifacts/fingerprint.json` 里的 10 项就是全部随包二进制。它们的出处与缺口：

| 资产 | 源码状态 |
|---|---|
| `EK-53361`（675,208 B）、`EK-53361-SIG`（621,832 B） | 上游 `src/` 缺 `bindko.rs`、`mgrreg.rs`、`extractko.rs`（`ek53361_post.sh` 里引到 `bindko.rs:217`），本机也**没有 rustc**，只能做指纹级溯源 |
| `EK-53361-LLPATCH`（257,928 B） | 与 `ek53361_post.sh` 内嵌 base64 逐字节相同，属于我们的派生物 |
| `payload/ek99235`（395,096 B） | 随包二进制是比 `aoki-99235/src` 更晚的修订（cmd 模式、auto slide 等源码里没有），无法由本地源码复现 |
| `payload/ek99491tracefs-6.6`（131,776 B） | 是 `fanxiaochao-99491` 的第三修订（revision C），但 KSU 集成整段（late-load / `sig_enforce` / `--allow-shell`）在那棵树里找不到 |
| `payload/ek98260`（496,336 B） | 现源可编译（`tools/build-payload.sh`），但出厂字节是 9.211 代，与现源不同代 |
| `payload/fam/ek98260-6.6`（476,048 B） | 源 `payload/src/fam/66.c` 不在仓库里 |
| `payload/fam/ek98260-6.12`（103,632 B） | 上游 `refdata/98260/build401` 产物，比现源旧 |
| `payload/ek-calib`（424,848 B） | 比 `payload/src/ek-calib.c` 早一代（日志前缀不同），仓库无法复现 |

## 许可

各子目录保留上游自己的 `LICENSE` / `NOTICE` / `THIRD_PARTY_NOTICES.md`，本仓库不再分发这些树的二进制。
GPL-2.0-only（`aoki-53361`、`fanxiaochao-99491`）与 MPL-2.0（`woshigenm-53361`、`aoki-99235`）在源码形态下共存，
随包二进制仍各自遵守原本的许可与署名；App 内的致谢见 `KitTabs.kt` 的来源链接表。

## 怎么用

- 审计某条链：先读本目录对应树，再读 `payload/` / `app/src/main/assets/` 的移植件，差异才是我们加的。
- 升级上游：把新快照整棵替换进同名目录 → `python tools/gen-upstream-sums.py --write` → 在 `upstream/<tree>/VENDOR.md`
  记一节「本次更新」（上游提交号、日期、与上一版差异要点）→ 跑 `python tools/gen-sums.py` 与 `:app:testDebugUnitTest`。
- 不要改这里的文件：改了就不再是上游快照，映射表与指纹都会失真。要改行为请改 `payload/` 或 App 侧，并在 `payload/PROVENANCE.md` 记一笔。