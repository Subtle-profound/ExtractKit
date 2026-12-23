# Public release checklist and compliance statement

Status: prepared for public release under Subtle-profound. No binary, manager APK, LKM or `ksud` is attached.

## Compliance inventory

| Material | Where | License | Bundled? |
|---|---|---|---|
| ExtractKit 原创代码/文档（payload/、docs/、顶层文档、App 集成与适配脚本） | `payload/`, `docs/`, root `*.md` | MPL-2.0 (`LICENSE`, `NOTICE`) | yes |
| 99235 引擎（参考上游核心思路并适配） | `engine/src/main.rs`, `engine/src/profile.rs` | MPL-2.0，上游 `Copyright (C) 2026 Aoki-Shinshi` SPDX 头逐字保留 | yes（源码） |
| 进程内 99163 字符串读取 | `engine/src/main.rs` | MPL-2.0，适配自 `cc99233-m8-shell-root` | yes（源码内） |
| Linux 内核代码段（原理文档引用） | `engine/CHAIN-PRINCIPLES.md`, `docs/` | GPL-2.0-only | quoted in docs only；说明见 `THIRD-PARTY-NOTICES.md` |
| KASLR `kaslrleak` 子命令 | 本项目自建 KASLR 定位引擎 | MPL-2.0 | no；运行时调用，本仓不含其代码 |
| KernelSU / `ksud` / 管理器 LKM | 外部输入 | GPL-3.0（上游） | **no**；使用者运行时提供 |
| Shizuku | 外部输入 | Apache-2.0 | no；仅作为 ADB 通道 |
| Rust 标准库 | 静态链接进产物 | MIT OR Apache-2.0 | no vendored source |
| Cargo dependencies | `engine/Cargo.lock` | — | none（仅本包） |
| Kernel profiles / 符号表 / 偏移表 | `engine/profiles/`, `engine/tools/`, `payload/profiles/` | facts（地址/偏移） | yes |

归属与致谢细节见 [NOTICE](../NOTICE)、[THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md)、[ACKNOWLEDGEMENTS.md](../ACKNOWLEDGEMENTS.md)。

## Checklist

- [x] 顶层 `LICENSE`（MPL-2.0）、`NOTICE`、`THIRD-PARTY-NOTICES.md`、`ACKNOWLEDGEMENTS.md`、`SECURITY.md`、`README.md` 就位；`engine/LICENSES/` 含 MPL-2.0 全文。
- [x] 致谢与许可以 **ExtractKit 自身软件为主** 重写：先讲本软件原创构成，再列参考来源，不沿用 fork 口吻。
- [x] 确认无外部 Rust crate（`engine/Cargo.lock` 仅本包）。
- [x] 确认无 KernelSU / 内核 / 管理器源码或二进制被跟踪（`.gitignore` 排除 `*.ko`、`*.bin`、`engine/target/`、`*.apk`）。
- [x] 引擎源码顶部保留上游 SPDX-License-Identifier: MPL-2.0 与 Copyright (C) 2026 Aoki-Shinshi。
- [x] 仓库树与历史无本地工作区绝对路径、无 PAT / token / 密钥 / 设备序列号 / IMEI / MAC。
- [x] 顶级布局采用 `engine/` + `payload/` + `docs/` 三段式。
- [x] 文档结构：`engine/README` + `engine/CHAIN-PRINCIPLES` + `engine/RELEASE`、`payload/README`、`docs/{calibration,how-it-works,supported-kernels}`。
- [x] 漏洞链原理（`engine/CHAIN-PRINCIPLES.md`）与相对上游的改动/优化（`engine/ADAPTATIONS.md`）单列成文；写原语逐字保留。
- [ ] 推送后核验 GitHub 识别本仓为 MPL-2.0（根 `LICENSE`）。
- [ ] 若将来要打 tag / Release：确认附带 `LICENSE` 与 `THIRD-PARTY-NOTICES.md`。

## Notes

- 本仓是 ExtractKit 多链路工具集里的 99235 链路分发包，按 `uname -r` token 精确匹配内核。
- 链路改写内核凭据、可开 permissive 窗口、加载模块，失败可能 panic / 重启；仅在自有或明确授权设备上使用，见 `SECURITY.md`。
- 不做通用利用承诺；支持矩阵与已知缺口见 `docs/supported-kernels.md`。
