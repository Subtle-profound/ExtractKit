# 99235 全链路分步原理

> 本文引用的 Linux 内核代码片段为 **GPL-2.0-only**，不属于 ExtractKit 的 MPL-2.0 许可；说明见根目录 [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md)。

本文说明 ExtractKit 中 CVE-2026-99235 链路的完整路径：**tracefs hist use-after-free → AF_UNIX skb 重占 → 进程内 99163 回读闸门 → static_call 八字节写 → 五笔写换 cred → 装载管理器模块**。链路自身完成全部写原语，不调用其它链路的任何引擎。

---

## 0. 总览

```
[enforcing]
   │  ① 建 H1/H2 两个 hist，制造 hist_trigger_data UAF
   ▼
[UAF 窗口]
   │  ② AF_UNIX skb(kmalloc-2048) 重占悬垂槽，伪造 trace_event_file/call/tracepoint
   │  ③ 进程内 99163 reader 回读伪造槽（闸门：确认重占成功才继续）
   ▼
[写原语就绪]
   │  ④ tracepoint_probe_unregister → __static_call_update 写 8 字节
   │  ⑤ 五笔写：ok_to_free=0 → permissive → real_cred → cred → enforcing 恢复
   ▼
[uid 0 + enforcing]
   │  ⑥ ksu_stage.sh 装管理器，KSU_LOADED
   ▼
[KSU Live]
```

关键：整条链只有**一种**内核写能力——一次 8 字节的 `*(u64 *)tp->static_call_key = tp->iterator`。-profile 里的 7 个键全是 kallsyms 绝对符号，不猜结构地址。

## 1. 基础漏洞：tracefs hist field_var UAF

在两个 tracepoint 上建 histogram：

- **H1**：`power/suspend_resume`，带命名 hist 字段；
- **H2**：`kmem/rss_stat`，其 `onmatch(...)` 持有对 H1 的 `hist_trigger_data` 的引用。

删除 H1 时内核释放 `hist_trigger_data`，但 H2 侧仍握着指向它的 `event_file`（结构里 `event_file->trigger_data` 悬垂）。这就是可控的 UAF 窗口。

## 2. 重占：AF_UNIX skb（kmalloc-2048）

`hist_trigger_data` 的大小落在 kmalloc-2048。用 AF_UNIX `SOCK_DGRAM` 发一段 1600 B 数据，让内核分配一个 `sk_buff`，其数据缓冲正好落进刚释放的槽。

在这段数据里伪造三个嵌套结构：

| 结构 | 关键字段 | 本链取值 |
| --- | --- | --- |
| `hist_trigger_data`(2024 B) | `event_file` 指针 | 指向伪造的 `trace_event_file` |
| `trace_event_file`(+0xE0 起) | `tr` / `call` | `call` 指向伪造的 `trace_event_call` |
| `trace_event_call` → `tp` | `class->reg` | **真实** `trace_event_reg` 地址（CFI 兼容） |
| `tracepoint` | `static_call_key` +0x18 / `iterator` +0x28 | 写目标地址 / 写入值 |

`class->reg` 指向内核里真实的 `trace_event_reg()`——这是绕过 CFI 校验的关键：反注册路径会用间接调用校验函数指针类型，指向真函数才能过关。

## 3. 闸门：进程内 99163 reader 回读

直接触发 `del_h2` 有风险：如果重占没命中，写会打到错误对象上。所以先做一次只读回读：

- 在同一进程内建一个 synthetic event（99163 是作者自述仓库 `cc99233-m8-shell-root` 的 `src/kread99163.rs` 技法的适配），读取伪造槽里的内容；
- 只有回读值与我们写入的伪造结构一致，才认定重占成功，进入破坏性的 `del_h2`。

这道闸门把「UAF 是否命中」变成可判定的，避免盲写。该读取器适配自 MPL-2.0 的 `cc99233-m8-shell-root`，出处见 `ACKNOWLEDGEMENTS.md`。

## 4. 写原语

`del_h2` 触发 `tracepoint_probe_unregister(tp, ...)`，内核沿这条路径走到 `__static_call_update()`，执行：

```c
static_call_update(key, func) {
    ...
    WRITE_ONCE(*(void **)key, func);   /* *(u64 *)tp->static_call_key = tp->iterator */
}
```

因为 `tp` 是我们伪造的，`key`（`static_call_key`）和 `func`（`iterator`）都由我们控制。一次调用 = 一次任意 8 字节写。

## 5. 五笔写换 cred

按严格顺序触发五次写原语：

| 序 | 写目标 | 写入值 | 作用 |
| --- | --- | --- | --- |
| 1 | `ok_to_free_tracepoints` | 0 | 关掉释放后的二次校验，避免后续操作被回滚 |
| 2 | `selinux_state.enforcing` | 0 | 打开 permissive 窗口 |
| 3 | 当前进程 `real_cred` | 目标 cred | 换主体凭据 |
| 4 | 当前进程 `cred` | 目标 cred | 换有效凭据，拿到 uid 0 |
| 5 | `selinux_state.enforcing` | 1 | 恢复 enforcing，收窄窗口 |

前三步拿到 uid 0，第五步恢复 enforcing 让系统回到一致状态。写目标地址来自 `task_struct` 的 `cred` 偏移（6.6 BTF：`real_cred` 0x818 / `cred` 0x820），当前进程 `task_struct` 由 `init_task` + 遍历 `tasks` 链定位。

## 6. 装管理器模块

uid 0 + permissive 窗口内执行 `payload/ksu_stage.sh`：用管理器自带的 `ksud` late-load 装入同 KMI 的 `kernelsu.ko`。最终判据 `KSU_LOADED`。这一步与 99491 同系列，脚本不产生链路专属的 `EK*_*` 日志，便于统一判据。

## 7. KASLR 与 profile

所有 7 个键都是「编译期 kallsyms 地址 + KASLR slide」。`kptr_restrict=2` 时 `/proc/kallsyms` 全 0，slide 走本项目自建 KASLR 定位引擎的 `kaslrleak` 子命令取得（也可用 `CVE99235_SLIDE` 手动给）。

7 个键：`trace_event_reg` / `global_trace` / `named_triggers` / `trigger_hist_cmd` / `init_task` / `ok_to_free_tracepoints` / `selinux_state`，按 `uname -r` 的 build token（`g<12hex>`）精确匹配。这是 99235 相对其它链路好标定的地方——**不需要猜函数内偏移**。

## 8. 失败模式

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| 闸门回读不一致 | skb 没重占上悬垂槽 | wrapper 重跑，不绕过闸门 |
| `exit 78` | slide 拿不到（release 不匹配 / kptr_restrict） | 手动给 `CVE99235_SLIDE`，或加标定 profile |
| 写后无 uid 0 | 五写某一步地址错（cred 偏移不对） | 查 BTF 偏移与 profile 的 `init_task` |
| `finit_module` 失败 | KO 非同 KMI / slide 不对 | 换同 KMI 的 ko，重算 slide |
| 设备 panic | UAF 竞态控制失败（跨大版本强行跑） | 停在该内核，补精确 profile 或退出该链 |

## 9. 6.x 适配清单

换内核 token 需要：

1. **7 个 kallsyms 符号**：从该 release 的 vmlinux / boot.img 抽出，写入 profile；
2. **结构偏移**：`hist_trigger_data` 2024 B、`event_file` +0xE0、`tracepoint` 的 `static_call_key` +0x18 / `iterator` +0x28 / `funcs` +0x48（6.6 与 6.12 一致）；`task_struct` 的 `cred`/`real_cred` 按 BTF 取；
3. **KASLR slide**：`kaslrleak` 能拿到，或现场标定；
4. **同 KMI 的 ko**：管理器内有该 KMI 的 `kernelsu.ko`。

适配值放进独立 `payload/profiles/ek99235-g<token>.profile`，引擎按 `uname -r` 读取；不要在代码里硬编码多内核分支。profile 只提供数据。
