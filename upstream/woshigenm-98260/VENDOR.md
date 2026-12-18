# VENDOR.md — woshigenm-98260

| 项 | 值 |
|---|---|
| 上游 | woshigenm / CVE-2026-98260（Android host app + native） |
| 本地来源 | `D:/deepseek work/refdata/98260-gh` |
| 取用日期 | 2026-12-18 |
| 许可 | MIT（`LICENSE`）；`THIRD_PARTY_NOTICES.md` |
| 文件 | 36 个（`upstream/VENDOR.sha256` 已覆盖） |
| 体积 | 363 KB |
| 整树指纹 | `43c05a14a9728fd3d3be5a394e4d1a55977973404ece0f87fec85ce9d9229bc3` |
| 排除 | `.git/`、`.gitignore` |

整树指纹算法：树内相对路径排序后，每行 `<sha256>  upstream/woshigenm-98260/<path>`，用 LF 连接，再取 sha256。
校验整棵仓库的快照：`python tools/gen-upstream-sums.py`。

## 内容

- `app/native/`：`cve98260.c`（90,336 B）、`ko_patch.c`（29,009 B）、`launcher.c`（2,085 B）、`build_native.sh`。
- `src/`：`exp.c`、`uid0.c`（40,643 B）、`poc.c`、`lifecycle.h`、`trace_ids.h`、`kernel_profile.h`、`vuln_precheck.h`。
- `app/assets/`：`run.sh`、`clean.sh`、`root_stage.sh`、`ko-syms-6.12.38.txt`、`ko-syms-6.12.58.txt`、`lib.sh`。
- `app/src/`（Java 宿主）、`app/AndroidManifest.xml`、`app/build_apk.sh`、`app/pack_apk.py`。
- `scripts/`（`dump_device.sh`、`fetch-deps.sh`、`run-adb.sh`）、`docs/`、`Makefile`、`deps.lock`。

## 与 Kit 的关系

`payload/src/ek98260-6.12/` 的直接上游：`lifecycle.h`、`trace_ids.h` **逐字节相同**（sha `52252705195a3dcc…` / `40e4dbd213eefbbe…`）；`cve98260.c`、`ko_patch.c`、`kernel_profile.h`、`vuln_precheck.h` 同源已改（改成 device.cfg 驱动）；`ekmain.c` 是 `launcher.c` 的重写（375 行 vs 73 行）。
Kit 的 `assets/payload/ek98260`、`assets/payload/fam/ek98260-6.12*` 都出自这棵树的构建产物（`build401` 一代）。

## 注意

上游已于提交 `3c1550c` 删除 `src/uid0.c`；Kit 的 `ek-core-uid0.c` 与它无继承关系，不要拿它当上游覆盖。
