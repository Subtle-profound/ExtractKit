# VENDOR.md — aoki-99235

| 项 | 值 |
|---|---|
| 上游 | Aoki-Shinshi / CVE-2026-99235（Rust，shell-only escalation） |
| 本地来源 | `D:/deepseek work/_dl99235/CVE-2026-99235-main` |
| 取用日期 | 2026-12-18 |
| 许可 | MPL-2.0（`LICENSE` / `LICENSES/MPL-2.0.txt`）；NOTICE 署名 Aoki-Shinshi |
| 文件 | 12 个（`upstream/VENDOR.sha256` 已覆盖） |
| 体积 | 111 KB |
| 整树指纹 | `22fd837610e26ba6f0f15a726425d9e770a341d071bb35ae300b43daa6e3d0e5` |
| 排除 | `target/`、`.gitignore`、`build.log`、`build-android.log` |

整树指纹算法：树内相对路径排序后，每行 `<sha256>  upstream/aoki-99235/<path>`，用 LF 连接，再取 sha256。
校验整棵仓库的快照：`python tools/gen-upstream-sums.py`。

## 内容

- `src/main.rs`（48,288 B）：命令行与整条利用流程。
- `src/profile.rs`（16,142 B）：profile 解析（键集很小，未知键静默忽略）。
- `Makefile`、`README.md`、`README.zh-CN.md`、`Cargo.lock`（160 B 占位）。
- **没有 harness 脚本**：Kit 的 `ek99235_chain.sh` 在这棵树里找不到对照物。

## 与 Kit 的关系

`assets/payload/ek99235/ek99235`（395,096 B）的祖先，但随包二进制是**更晚的修订**：`CVE99235_MODE` / `CVE99235_CMD`（cmd 模式）、auto slide、`CVE99235_IGNORE_RELEASE`、内建 g160 默认，这些在 `src/main.rs` 里都没有实现。
profile 方言也不兼容：随包 21 份 profile 是 68 键且无 `trace_layout`，而 `profile.rs` 只认约 15 键，并且对 `6.6.` 开头强制要求 `trace_layout=66`。用这棵树重编去跑随包 profile 会 `exit 78`。

## 注意

不要用这棵树当「随包 ek99235 的审计源码」——行为对不上。它只能用来理解算法思路。
