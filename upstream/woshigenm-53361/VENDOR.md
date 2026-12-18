# VENDOR.md — woshigenm-53361

| 项 | 值 |
|---|---|
| 上游 | woshigenm / CVE-2026-53361（Rust harness + KernelSU 模块链） |
| 本地来源 | `D:/deepseek work/refdata/53361-gh` |
| 取用日期 | 2026-12-18 |
| 许可 | MPL-2.0（`LICENSE`）；`NOTICE` 署名 Aoki-Shinshi；另有 `LICENSES/` 与 `THIRD-PARTY-NOTICES.md` |
| 文件 | 63 个（`upstream/VENDOR.sha256` 已覆盖） |
| 体积 | 996 KB |
| 整树指纹 | `e1780f32942255731d35f627c376cfd8b9a125cd4bcf68eec95627c99cd24057` |
| 排除 | `target/`、`.gitignore` |

整树指纹算法：树内相对路径排序后，每行 `<sha256>  upstream/woshigenm-53361/<path>`，用 LF 连接，再取 sha256。
校验整棵仓库的快照：`python tools/gen-upstream-sums.py`。

## 内容

- `src/`：Rust 主体（bindko / loadko / slide 路线）。
- `mod/`：`hb-manager.ko` 一侧的模块数据。
- `harness/`：整套 shell 驱动（`allinone22.sh`、`stage_and_run.sh` 等）。
- `profiles/`：内核 profile。
- `stubs/`：链接期桩。
- 文档：`CHAIN-PRINCIPLES.md`、`KSU-CHAIN.md`、`CRED-PAIRING-20261126.md`、`PORT.md`、`RELEASE.md`、`SECURITY.md`、`cve_reachability_report.md`；`REPORT.md` 364,596 B 是上游的真机日志，排查失败码时比代码更好用。

## 与 Kit 的关系

Kit 的 53361 引擎（`assets/payload/ek53361/EK-53361`、`EK-53361-SIG`）在字符串级别与这棵树同源（`BINDKO=`/`LOADKO=`/`SLIDE=` 等契约串），但引擎源码**没有** `bindko.rs`、`mgrreg.rs`、`extractko.rs` 三个文件（`ek53361_post.sh` 引到 `bindko.rs:217`），所以无法重编。
Kit 的 `assets/payload/ek53361/ek53361_chain.sh` / `ek53361_post.sh` 的驱动骨架来自 `harness/` 同代快照，但 Kit 版本更长（506 / 5,626 行 vs 171 / 493 行）——多出的部分是本地补丁（KON 白名单、字节钉、`trap` 回滚、R0…R13 失败码）。

## 注意

本机没有 `rustc.exe`（rustup 只装了 cargo），这棵树只能读、不能编；见 `payload/PROVENANCE.md` §2。
