# payload

随包二进制与脚本的源/出处/指纹说明集中在这里；实际字节位于 `app/src/main/assets/payload/`，由 `tools/gen-sums.py` 生成两份 SHA256SUMS。

| 路径 | 内容 |
|---|---|
| `src/ek-loader/ek-loader.c` | 自写 `ek-loader`：`patch/load/probe/anchor/extractko`（ko 符号重定位、vermagic、CALL26 NOP、finit_module） |
| `src/ek99491/` | 99491 tracefs 载荷 C 源（含 `EK_FINALIZE_SH` 交接），NDK r30 可重编 |
| `src/ek143204/` | 143204 `uar` 源（上游 `uar.c` + `lateload.inc`/`stageb.inc`/`profile.c`） |
| `src/ksu_stage.h` | `assets/stage/ksu_stage.sh` 的生成物 |
| `artifacts/fingerprint.json` | 出厂原生资产 size/sha256/required/forbidden 基线 |
| `PROVENANCE.md` | 每个资产出处、哈希、可否重建 |

M6 链资产（`assets/payload/m6`）为 M6+Forge APK 原样提取，没有可重建源，详见 `PROVENANCE.md` §2。
