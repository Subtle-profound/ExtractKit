# VENDOR.md — fanxiaochao-99491

| 项 | 值 |
|---|---|
| 上游 | FANXIAOCHAO / CVE-2026-99491（tracefs rss_stat 链） |
| 本地来源 | `D:/deepseek work/_upstream-live/CVE-2026-99491-FANXIAOCHAO-main` |
| 取用日期 | 2026-12-18 |
| 许可 | GPL-2.0（`LICENSE`） |
| 文件 | 22 个（`upstream/VENDOR.sha256` 已覆盖） |
| 体积 | 517 KB |
| 整树指纹 | `6621c60b3ac09e770ed9b80ddbe7b4f30a1313972f58fcb9381675314e80c705` |
| 排除 | `.gitignore` |

整树指纹算法：树内相对路径排序后，每行 `<sha256>  upstream/fanxiaochao-99491/<path>`，用 LF 连接，再取 sha256。
校验整棵仓库的快照：`python tools/gen-upstream-sums.py`。

## 内容

- `src/exp.c`（220,076 B）：tracefs 利用主体。
- `src/ko_patch.c`（34,601 B）、`src/ksu_boot.c`（44,410 B）、`src/ksu_boot.h`、`src/parked.h`、`src/poc.c`、`src/profile.h`。
- `scripts/`：`adapt.py`（52,050 B）、`ksu_matrix.sh`、`run_adb.sh`、`leak/`（`gen_rdesc.py`、`leakgen.c`、`run-leak.sh`）。
- `data/`：`profile.json` + `ko_syms_6.12.58-android16-6-g142ddad31e60-abogki576095858-4k.txt`（8,043 B）。
- `assets/donate.jpg`、`Makefile`、`README.md` / `README.zh-CN.md`。

## 与 Kit 的关系

`assets/payload/ek99491tracefs/ek99491tracefs-6.6`（131,776 B）的祖先，属于这棵树的**第三修订（revision C）**：字面量重合 `exp.c` 98.9% / `ko_patch.c` 97.1% / `ksu_boot.c` 84.8%。
KSU 集成那一整段（`[ksu] late-load via the packaged CLI`、`/sys/module/module/parameters/sig_enforce`、`--allow-shell`、worker mismatch 拒推 slide）**在这棵树里没有**，那部分是后加且无源码。
`CVE-2026-99491-5.15.194-adapt`（另一份本地副本，108 MB）是**另一代**，字面量重合只有 40%，不要拿它当对照。

## 注意

Kit 用到的符号表格式是 `NAME 0xADDR` 三段表头 + release==uname -r；`data/` 里那份 ko_syms 是上游口径，格式与 Kit 的 `ek99491tracefs_syms-<release>.txt` 不同，不能直接互换。
