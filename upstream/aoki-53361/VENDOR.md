# VENDOR.md — aoki-53361

| 项 | 值 |
|---|---|
| 上游 | Aoki-Shinshi / CVE-2026-53361（含 shell harness 的上游分支） |
| 本地来源 | `D:/deepseek work/_dl53361_wsh/CVE-2026-53361-main` |
| 取用日期 | 2026-12-18 |
| 许可 | GPL-2.0-only（`LICENSE`，NOTICE 里 SPDX 写明）；`LICENSE-MPL` 覆盖其中 MPL 部分 |
| 文件 | 36 个（`upstream/VENDOR.sha256` 已覆盖） |
| 体积 | 554 KB |
| 整树指纹 | `01aa07f56a5ccced915af4022e3a2ff4a52ceb766932d6bab4619f78d52b776c` |
| 排除 | `target/`、`.gitignore` |

整树指纹算法：树内相对路径排序后，每行 `<sha256>  upstream/aoki-53361/<path>`，用 LF 连接，再取 sha256。
校验整棵仓库的快照：`python tools/gen-upstream-sums.py`。

## 内容

- `harness/` 9 个脚本：`cve53361-post.sh`（22,335 B）、`ksu_chain.sh`（6,315 B）、`stage_and_run.sh`、`allinone22.sh`、`run_safegate.sh`、`app_uid_scan.sh`、`audit_fix_all_apps.sh`、`fix_app_uids.sh`、`fix_sdcard_top.sh`。
- `src/`：Rust 引擎源码；`profiles/`：内核 profile；`Makefile`；`README.md` / `README.zh-CN.md`。

## 与 Kit 的关系

这是 Kit 里两个 53361 脚本**直接祖先**：改动前的 Kit 副本与 `harness/cve53361-post.sh`、`harness/ksu_chain.sh` 的 sha256 前 16 位相同（`dc8704c675e9abb7` / `aaecdeaab74119ce`）。
读这两个脚本的**流程与失败码来源**（`HB_CHAIN_DONE`/`HB53361_DONE` 一路演化成今天的 `EK53361_RESULT=R0..R13`）看这里；读**当前行为**看 Kit 版。

## 注意

`target/` 是上游的构建产物，已排除；`Cargo.lock` 是上游提交的原样文件（0 字节占位），保留是为了忠实快照。
