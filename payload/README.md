# payload

App 之外的那一半：C 源码、出货字节的账本、指纹基线。**所有随包二进制都不在这里** ——
它们在 `app/src/main/assets/payload/`；两份 `SHA256SUMS.txt`（assets 根 + assets/payload）
由 `tools/gen-sums.py` 生成，`artifacts/fingerprint.json` 由 `tools/check-artifacts.py` 校验。

| 路径 | 是什么 |
|---|---|
| `src/ek143204/` | CVE-2026-143204 链：上游 `uar.c`（67,625 B，与上游逐字节相同）+ 本项目的 `lateload.inc`（`UAR_POST_SH` 集成）、`stageb.inc`、`profile.c` / `profile.h`、`NOTES.md` |
| `src/ek53361_llpatch.c` | 53361 链的内核内补丁片段（供调试与审计读，不进随包字节） |
| `src/ek-calib.c` | 标定期读 kallsyms / BTF 的取证片段 |
| `src/device_config.h`、`runtime_cfg.h`、`trace_layout.h`、`ksu_stage.h` | 98260 代的头文件；9.688 起随包没有 C 源再 `#include` 它们，保留作历史导出与单源校验（`ksu_stage.h` 仍由 `assets/stage/ksu_stage.sh` 生成） |
| `artifacts/fingerprint.json` | 5 条出货原生资产的 size / sha256 / required / forbidden 基线 |
| `tools/perf_probe.c` | 性能探针源码（`tools/build-perfprobe`） |
| `PROVENANCE.md` | 每个资产的来源、能不能重建、为什么不能 |

## 重建 uar（唯一可逐字节复现的原生资产）

```bash
NDK=/path/to/android-ndk ./tools/build-payload.sh     # 默认写回 assets/payload/ek143204/uar
```

期望产出 350,104 B / sha256 `b0b7d24fcd84…`（2026-12-19 在本机 NDK r30 实测逐字节相同）。
`uar.c` 靠 `#include "stageb.inc"` 与 `#include "lateload.inc"` 内联同目录文件，所以脚本会
先 `cd payload/src/ek143204` 再编；两个 `.inc` 不能改名、不能搬目录。

改完字节后按这个顺序同步（顺序错了会先红测试、后红清单）：

```bash
python tools/check-artifacts.py --write   # size / sha256 基线
python tools/gen-sums.py --write          # 两份 SHA256SUMS.txt
./gradlew :app:testDebugUnitTest          # PayloadCatalogTest 会逐条比对清单与盘上字节
```

## `src/ksu_stage.h` 是生成物

由 `app/src/main/assets/stage/ksu_stage.sh` 生成，**不要手改**：

```bash
python tools/gen-ksu-stage.py          # 重新生成 src/ksu_stage.h
python tools/gen-ksu-stage.py --check  # 与资产不一致就 exit 1（build-payload.sh 会先跑这个）
```

9.688 起头文件已无 C 消费者（内嵌 `KSU_STAGE_SCRIPT` 的 uid0 payload 随 98260 下架删除），
生成器与 `--check` 保留，保证「脚本只有一个源」这条约束还在。

## 其余链的字节从哪来

`EK-53361`、`EK-53361-SIG`、`ek99235`、`ek99491tracefs-6.6` 都是上游/不同代产物，本机工具链
重建不出相同字节（原因逐条写在 `PROVENANCE.md` 第 1 节）。要换字节只能拿上游新发布，
并按上面的顺序同步三处哈希。
