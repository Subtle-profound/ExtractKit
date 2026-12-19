# ek143204 载荷源码（vendored）

来源：https://github.com/AwesomeHyper/CVE-2026-143204 ，GPL-2.0（LICENSE 见该仓库）。
只取编译 `uar` 必需的五个文件；`tools/`、`device/`、`evidence/` 未随包。

| 文件 | 上游字节 | 本地改动 |
|---|---|---|
| `uar.c` | 67,625 | 见下（4 处） |
| `profile.c` / `profile.h` | 18,343 / 5,538 | 未改 |
| `stageb.inc` | 29,923 | 未改 |
| `lateload.inc` | 20,055 | 未改 |

## 本地改动

1. **vivo `module_sect_read` / hooks_defend 门改为运行期开关。** 上游在拿到 uid0 后无条件张望 `phle_kobj_delta`（vivo 6.12.58 的 `module_sect_read` 桩地址差），再对 `module_notify_list` 做 4 个字写。OPPO 系内核没有这个语义，照跑会破坏 `module_notify_list+0x40` 的头。改法：`const int gate_on = g_prof.phle_kobj_delta != 0;` 并给四处使用点加守卫；profile 里 `phle_kobj_delta=0` 即整段跳过。
2. **sys_exit tracepoint 只读探针的守卫** 从「`sym_tracepoint_sys_exit` 非零」改成「`phle_kobj_delta` 非零」。该探针只服务 vivo 诊断，但地址在部分镜像上解析不全，会以 `VERIFY_FAIL tp funcs read` 卡死。
3. **门禁取证（9.683）**。`run_race` 的四道门（候选 / 可用 / root / 连接）任一不过就 `goto round_done` 静默退出，384 组全灭时无法判断卡在哪一道门。加文件作用域计数器 `g_gate_misses` 与 `gate_log()`，在 `round_done` 打一行 `[!] gate a= err= morph= cand= usable= root= conn= ooo= ooo_after= rmem= bl= post_err= mem_err= vdone= infl= lbv= miss=`（前 8 例全打，之后每 32 例打一次）；`run_leak_stage` 的 `leak race err` / `leak race no hazard` 也各打一行。只写 stderr，不参与判定。同一处把 `bool candidate_gate, usable_gate, root_gate, connected;` 与 `struct lane vl, ql` 的 `memset` 提到第一个早退点之前 —— 原稿早退路径会读未初始化的栈值（真 bug，不只是日志问题）。
4. **横扫钳制与摘要（9.683）**。`UAR_LEAK_SWEEP_MAX` 环境变量可把 384 组缩短（真机上用来快速区分「门禁全灭」与「时序未收敛」）；横扫跑完仍未命中时打一行 `[!] leak sweep exhausted: tries= race_err= no_hazard= max= gate_miss=`。

## 重编（字节可复现）

```
D:/dsh tool/android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe \
  --target=aarch64-linux-android33 -O2 -s -static -Wall -Wextra \
  -Wno-unused-parameter -pthread -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -o uar uar.c profile.c
```

产物应为 351,512 B 的静态 ET_EXEC / e_machine=183；sha256 与 `assets/payload/ek143204/uar` 一致（指令见 `payload/PROVENANCE.md` §1）。