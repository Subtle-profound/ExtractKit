# payload

此目录是构建和审阅用的载荷源，APK 实际出厂资产在 `app/src/main/assets/payload/`。

- `src/ek-loader/`：C，patch / load / sigclear 可见性与 sysfs 核验；不调用任何引擎。
- `src/ek99491/`：C，tracefs 提权；到窗口后先用自有 uinput 写清 `sig_enforce` 并回读，再交统一 finalizer。
- `src/ek143204/`：C，提权至 uid=0 + Permissive 后以自有减法写清 `sig_enforce`，再 exec finalizer。
- `src/ek98260/`：官方 MIT timer 源码与运行期 `profile.h`（无 kbuild 静态表）；timer 自清并回读，`tools/rebuild-98260.sh` 可重建。
- `src/ek53361/`：完整 Rust crate（`EK-53361`）；自清调用只由 53361 自身 post 使用，其他链不再调用。
- `src/ek99235/`：完整 Rust crate；内置自有 UHID KASLR 泄漏与 sigclear，脚本不再调用 53361。
- `src/extractko/`：独立 `ek-extractko` crate，仅提取 `mgr.ko`，供 kopatch 装载阶段调用。
- `src/common/`：全表/proc 只读地址解析与 sysfs 状态核验；不包含链路 profile 解析。
- `src/ksu_stage.h`：由 `assets/stage/ksu_stage.sh` 生成，勿手改。

来源、哈希、未真机验证项见 `PROVENANCE.md` 与 `docs/CHAIN-AUDIT.md`；目录规则见 `docs/ASSETS.md`。
