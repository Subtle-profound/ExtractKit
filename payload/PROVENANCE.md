# PROVENANCE —— 出厂字节来源与可重建性

以随包 `SHA256SUMS.txt` 为字节清单。`tools/gen-sums.py --write` 生成两份一致清单；`tools/check-artifacts.py` 校验原生资产指纹。当前发布 9.740（929）。

## 原生资产与重建

| 资产（`app/src/main/assets/`） | 大小 B | SHA-256 | 来源 / 重建 |
|---|---:|---|---|
| `payload/ek-loader/ek-loader` | 291,472 | `c2766b058342b53e419fcf8f952993c16ad0683a62e66d89432c34aa466c5938` | `payload/src/ek-loader/ek-loader.c` + `payload/src/common/ksyms_lookup.h`；只保留 patch、load、sigclear。sigclear 仅 `--syms` 查全表/ proc 与参数核验并尝试 sysfs，无 fork/engine/写原语；NDK r27b android35 静态 strip 双次一致。 |
| `payload/ek99491tracefs/ek99491tracefs-6.6` | 377,200 | `10c862691c6bbae8a045480aa90a4f261175436ca00ee665bbd20b9fb0d32178` | `payload/src/ek99491/exp.c` + `handoff.c` + common；9.732 去掉旧启动预检，9.740 在 Permissive 窗口读改写 `sig_enforce` 低字节并于 `oracle_shutdown` 前验收。NDK r27b android35 静态 strip 双次一致。 |
| `payload/ek143204/uar` | 337,488 | `27366ce44719e010ff9350fee3a2423a4af4d6dae1d3e502f12107522c43b17c` | 上游 AwesomeHyper/CVE-2026-143204（GPL-2.0）与 `payload/src/ek143204/uar.c`、`profile.c`；窗口后原生 stage B 32 位减一清 `sig_enforce`，回读才 fork `EK_FINALIZE_SH`。NDK r27b android33 静态 strip 双次一致。 |
| `payload/ek98260/bin/ek98260` | 312,320 | `4d07f7ea6c430d0a24d57f45336d7eb6b7d0c0deac9b23315ef2ac6d5c1e230c` | `payload/src/ek98260/timer.c`（YuKongA/CVE-2026-98260，MIT）+ `main.c` + `profile.h`；运行期严格解析 18 键 profile，无 kbuilds 地址表；fake 窗口前以本链 rb_erase 一次性清零 `sig_enforce` 并回读。NDK r27b 双次一致。 |
| `payload/ek98260/bin/ek98260prep` | 605,512 | `85a487e4f0fad91dbcc8654e2f9602463fc9fa1061490bc3d61e22b9f92a3128` | M6+Forge 1.2.19 APK 原资产；只抽取已选管理器安装包内 `mgr.ko`/`ksud`/meta，不参与提权、装载或注册。上游构建源未随仓。 |
| `payload/ek53361/EK-53361` | 611,120 | `8b2cd065ebfe1eaabdf57e2b234636022422e73dc0b826618b8f8fc55f52fafd` | `payload/src/ek53361` 完整 Rust crate（package/bin `ek53361`/`EK-53361`，20 个模块均可改）；删除旧链内装载/注册/授权路径。`sigclear` 只用完整表的链接地址并走 chain2 目标原语；`extractko.rs` 为与独立工具共享的纯提取实现。cargo release LTO/strip 双次一致。 |
| `payload/ek99235/ek99235` | 389,136 | `5c7f9cb540f7804e8e5d51b94fbcdfc5a6c6e2b2e3db6fb3cf942f704c98c2b0` | `payload/src/ek99235` 完整 Rust 源（`main.rs`、`profile.rs`、自有 `evdev`/`uhid`/`kaslr_leak`）；自有 UHID KASLR 泄漏、原生 tracefs 任意写清 `sig_enforce`，窗口内 `sh -c CVE99235_CMD` 交唯一 finalizer 后撤旧凭据。cargo release LTO/strip 双次一致。 |
| `payload/ek-extractko/ek-extractko` | 312,568 | `d09b135a18694b33d723878800fd0b3ad5bd11a0ac8a8c12d875ce668d13a75a` | 独立 crate `payload/src/extractko`，与 `ek53361` 仅共享纯提取源码；kopatch 从管理器 APK 找匹配 KMI 的 `mgr.ko`，无权限写、无装载、无引擎调用。cargo release LTO/strip 双次一致。 |

表中双次编译一致是本地 NDK r27b / Cargo 产物复现，不是逐发布包在远端 CI 重建。原始 ELF 不随仓的只有 `ek98260prep`。

## 98260 与 profile

`payload/src/ek98260/profile.h` 严格校验 release、timer/alloc/task/cred 槽位与上限等 17 项，地址必须符合高位、低位与结构尺寸；`Ek98260Runner` 优先本地标定档案，随包 23 份 `profiles/ek98260-g<token>.profile` 只是离线档。新增 release 不需改编译期静态清单，可在 App 标定页导入对应官方 boot 由 `Ek98260Calibrator.derive` 从 BTF/kallsyms 生成并原子保存。`tools/gen-98260-profiles.py` 和 `kbuilds.h` 均已删除。

`payload/src/ek98260/timer.c` 的 `sigclear` 目标仅取自完整符号表或 `/proc/kallsyms`，不从 profile 取。没有精确 `sig_enforce` 的内核跳过；有符号先尝试 sysfs 写 0，失败以 `stage_write` 的 `rb_erase` 原语一次性写 `[A-7,A]` 八字节零并在唤醒 child 前回读参数。该窗口不动 6.12 的 A+1 `init_param_lock.__key`，但可能触及前一对象尾部/空闲锁高位；真机未验，属明确保留风险。

## 其他可审阅源

`app/src/main/assets/payload/ksyms/` 的 31 份随包完整表与 `app/src/test/resources/kallsyms/` 的 31 份测试基准来自 `analysis/boot-kallsyms/*.txt`：g01d7b7f7ad74 与 g12ec16899c1d 由对应官方 OTA boot 镜像读取；g3cb4124251e1 与 `6.1.157-android14-11-maybe-dirty.txt` 同源（99,484 唯一符号，无精确 `sig_enforce`）；g19a495a97bff 由已有完整 gzip 对账表解压重编。生成器 `tools/gen-full-syms.py --apply`，gzip mtime=0；`.ksg` 只留测试资源，不进入 APK。无官方 boot 对应的 6.18.21 g5489049a8442 已从 `Ek143204Table`、profile 资产和表中删除。

`app/src/main/assets/stage/ek_finalize.sh`、`ksu_stage.sh` 为纯文本唯一源；`payload/src/ksu_stage.h` 由 `tools/gen-ksu-stage.py --write` 生成。各启用链只下发自身引擎和公用的 loader、stage 脚本与独立 `ek-extractko`；143204、98260、99491、99235 的 Kotlin 与脚本已去除跨链 `EK-53361` 的推送/调用，只有 53361 自身携带并使用 `EK-53361`。`upstream/` 为历史研究参考，不进入 APK。完整链路边界、风险与交付校验见 `docs/CHAIN-AUDIT.md`。
