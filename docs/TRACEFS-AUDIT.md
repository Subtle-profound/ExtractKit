# 99491 tracefs 引擎审计（当前 9.755）

## 9.755 标定更新
- `WacomCalib` 已改为委托 `TracefsProfile`：当前模板与 28 份内置档案全部是上游 105 键（87 数值 + 18 字符串），不再携带旧私有 9 键；`WacomCalibStore` 对新旧档案都跑同一严格校验，旧 114 键缓存被拒绝。
- 23 个 6.1/6.6 档按 legacy 布局生成，`input_handle_events_off=40`、`input_handle_size=80`、KCFI=0 是脚本明确的 ASSUMED 路径；`sym_ihe_default` 回退槽本实现优先 `input_inject_event`，与上游脚本的回退顺序不同，但 legacy 实际走 `input_handle_event`，不能将此槽当作真实 IHE 入口。5 个 6.12 档的 KCFI、handle 尺寸与 cred 分配点来自真实镜像，尚未真机验证。
- 现役 `payload/src/ek99491/exp.c` 仍为 6131 行完整上游恢复版（SHA-256 `2404be3b8f48965e2a3131f424e99996167825185618d8c522f4e11e4313e16d`），本轮不改写 cred/caps 后半段；上游 pchain/uchain/oracle 路径仍在。
- 真机 g554 的 9.754 日志已到 uid/euid=0、permissive 与 `/proc/modules` Live，`su -c id -u` 为 0；finalizer 报告模块授权未确认、verified=false，不能把 UI 的 `/proc/modules` 成功提示当作授权已验证。其余档未真机复测，99490 停用。

## 结论

9.753 的 `payload/src/ek99491/exp.c` 恢复为完整 Aoki-Shinshi/FANXIAOCHAO 上游 tracefs non-mainline 引擎，不再使用本地私有 cred/caps 写入器。历史 9.75x 的私有 `direct_uaf_write_ex` / `build_direct_uaf` / `arm_ambient_for_exec` / `g_pair_cred` 路径已从源码与 ELF 删除；旧版审计仅作为历史问题记录，不是当前源码状态。

## 当前证据

- 源码 6,131 行，SHA-256 `2404be3b8f48965e2a3131f424e99996167825185618d8c522f4e11e4313e16d`，含上游 `pchain_first`、`uchain_re`、`nt_write`、`oracle_free_alloc`、`run_tracefs`。构建按上游布局链接 exp.o、ko_patch.o、ksu_boot.o；本地 handoff.c 已删除。
- 9.754 接口核对：上游 wait 子进程读取 \`EK_FINALIZE_SH\`，宿主 finEnv 已同时导出该名字与 \`EXTRACTKIT_FINALIZE_SH\`，修复 9.753 只导旧名导致 \`[-] ksu: finalizer missing\` 的断点；宿主回归断言锁定变量名。\n- 现役路径：Wacom/UHID 泄漏 KASLR → tracefs kmem_cache_alloc 泄漏目标 cred 地址 → 上游 pchain/uchain 与 uinput carrier 写 cred/caps → oracle 验证回收 → 成功后交外部唯一 finalizer 装载、注册并回 enforce；finalizer 前实测 uid=0、permissive，sigclear 只走完整符号表和回读。
- 二进制 131,704 B，SHA-256 `e9d6d715f0a4a8edf00e0e8941e9d68ac543b26500b9953fe3bcea7f771e3170`；PayloadChainRegressionTest 以 elf 标记与源码符号同时断言私有写入器不存在，StageMap 识别上游 PARKED (reboot required)。
- 档案：模板与 28 份内置 profile 均覆盖上游 87 数值键+18 字符串键（各 114 键），没有必需键缺失；9 个私有扩展字段不被恢复后的上游解析器消费。

## 清理与未验证边界
- 源码树旧 \`payload/src/ek99491/ek99491tracefs\` ELF 与 \`handoff.c\` 已删除；工作树无私有 writer 符号。

- 本轮仅离线编译、哈希双遍一致、静态回归与档案覆盖；没有连接真机，未验证恢复版在本机能否完整走到 uid0/装载成功。
- 99490 仍因预装载 root 前提未证明而停用；其余五链和长期六链验收状态见 `docs/CHAIN-AUDIT.md`。
