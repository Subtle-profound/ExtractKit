# ExtractKit 第三方许可与上游致谢

本文件说明随仓分发与随包资产中的第三方组件来源。

## 1. 本仓库自有代码

Copyright (c) 2026 ExtractKit contributors，采用 [MIT License](LICENSE)。该许可不改变任何第三方上游代码、二进制或其参考快照的原始许可。

## 2. 随包/移植组件

| 组件 | 随仓位置 | 上游与版权 | 许可 | 许可文本位置 |
| --- | --- | --- | --- | --- |
| EK-98260 官方 timer（源码与二进制） | `payload/src/ek98260/`、`app/src/main/assets/payload/ek98260/bin/ek98260` | YuKongA/CVE-2026-98260；Copyright (c) 2026 YuKongA、Copyright (c) 2026 woshigenm | MIT | `payload/src/ek98260/LICENSE` |
| EK-98260 管理器抽取辅助 | `app/src/main/assets/payload/ek98260/bin/ek98260prep` | M6+Forge 1.2.19 APK 资源原样提取 | 上游未附构建源；随包仅作管理器 APK 抽取 | 见 `payload/PROVENANCE.md` |
| EK-143204 `uar` | `payload/src/ek143204/`、`app/src/main/assets/payload/ek143204/uar` | AwesomeHyper/CVE-2026-143204 | GPL-2.0 | `upstream/fanxiaochao-99491/LICENSE`（GPL-2.0 全文） |
| EK-99491 tracefs | `payload/src/ek99491/`、`app/src/main/assets/payload/ek99491tracefs/ek99491tracefs-6.6` | FANXIAOCHAO/CVE-2026-99491 tracefs 链原型；woshigenm/CVE-2026-99491 补丁与装载集成 | GPL-2.0（`ko_patch.c` 等文件保留各自文件头中的许可与版权声明） | `upstream/fanxiaochao-99491/LICENSE` |
| EK-53361 / EK-99235 引擎及其脚本参考资料 | `upstream/aoki-53361/`、`upstream/woshigenm-53361/`、`upstream/aoki-99235/` | Aoki-Shinshi（GitHub 现为 AwesomeHyper）、woshigenm | 53361：GPL-2.0-only 及 MPL-2.0；woshigenm-53361 快照：MPL-2.0；99235：MPL-2.0 | 各快照目录内 `LICENSE`、`NOTICE`、`THIRD-PARTY-NOTICES.md`、`LICENSES/` |

`ek-loader` 与统一收尾脚本为本仓自写实现，见 `payload/PROVENANCE.md`；KernelSU 管理器 APK、模块与 `ksud` 由用户设备上的管理器提供，不随本仓二进制分发。

## 3. 上游源码快照

`upstream/` 下的目录为上游仓库的原样只读快照，完整保留其原始 `LICENSE`、`NOTICE`、`THIRD_PARTY_NOTICES.md` 与 `LICENSES/` 文件；当快照许可与上游仓库当前许可不一致时，以随仓快照内的许可文本为准。

| 快照目录 | 上游 | 许可 |
| --- | --- | --- |
| `upstream/woshigenm-98260/` | woshigenm/CVE-2026-98260 | MIT（Copyright (c) 2026 woshigenm） |
| `upstream/fanxiaochao-99491/` | FANXIAOCHAO/CVE-2026-99491 | GPL-2.0 |
| `upstream/aoki-53361/` | Aoki-Shinshi（AwesomeHyper）/CVE-2026-53361 | GPL-2.0-only，另有 MPL-2.0 文本；NOTICE 署名 Aoki-Shinshi |
| `upstream/woshigenm-53361/` | woshigenm/CVE-2026-53361 | MPL-2.0；NOTICE 署名 Aoki-Shinshi |
| `upstream/aoki-99235/` | Aoki-Shinshi（AwesomeHyper）/CVE-2026-99235 | MPL-2.0 |

## 4. 致谢

感谢 YuKongA、woshigenm、Aoki-Shinshi / AwesomeHyper、FANXIAOCHAO 与 M6+Forge 作者在 Android 内核提权研究与工具方面的工作；也感谢 Linux 内核与 KernelSU 社区，以及 App 内致谢页列出的酷安 testers 与 AI 辅助工具。

上游名称与链接仅用于说明来源与版权归属，不代表上游作者对本项目的认可或背书。
