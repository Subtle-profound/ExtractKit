# ek143204 载荷源码（vendored）

来源：https://github.com/AwesomeHyper/CVE-2026-143204 ，GPL-2.0（LICENSE 见该仓库）。
只取编译 `uar` 必需的五个文件；`tools/`、`device/`、`evidence/` 未随包。

> **9.688（m11708）状态：下面「本地改动」1–10 条已全部撤回。** 随包 `uar` 就是上游 `uar.c`
> （**67,625 B**，与上游逐字节相同）编出来的，本地只保留 `lateload.inc` 里的 `UAR_POST_SH`
> 集成（让 uar 拿满 caps 后调 `post.sh`）。门禁取证、辅助对早停、热过滤器自适应、optmem 选长、
> 成对探测这些都不在源码里了，仅作失败史记录。下表 `uar.c` 的 81,048 是当年改动后的体积。

| 文件 | 上游字节 | 本地改动 |
|---|---|---|
| `uar.c` | 67,625（当前） | **无**（9.688 已还原上游原字节；曾改 10 处，见下，均已撤回） |
| `profile.c` / `profile.h` | 18,343 / 5,538 | 未改 |
| `stageb.inc` | 29,923 | 未改 |
| `lateload.inc` | 20,055 | 未改 |

## 本地改动

1. **vivo `module_sect_read` / hooks_defend 门改为运行期开关。** 上游在拿到 uid0 后无条件张望 `phle_kobj_delta`（vivo 6.12.58 的 `module_sect_read` 桩地址差），再对 `module_notify_list` 做 4 个字写。OPPO 系内核没有这个语义，照跑会破坏 `module_notify_list+0x40` 的头。改法：`const int gate_on = g_prof.phle_kobj_delta != 0;` 并给四处使用点加守卫；profile 里 `phle_kobj_delta=0` 即整段跳过。
2. **sys_exit tracepoint 只读探针的守卫** 从「`sym_tracepoint_sys_exit` 非零」改成「`phle_kobj_delta` 非零」。该探针只服务 vivo 诊断，但地址在部分镜像上解析不全，会以 `VERIFY_FAIL tp funcs read` 卡死。
3. **门禁取证（9.683）**。`run_race` 的四道门（候选 / 可用 / root / 连接）任一不过就 `goto round_done` 静默退出，384 组全灭时无法判断卡在哪一道门。加文件作用域计数器 `g_gate_misses` 与 `gate_log()`，在 `round_done` 打一行 `[!] gate a= err= morph= cand= usable= root= conn= ooo= ooo_after= rmem= bl= post_err= mem_err= vdone= infl= lbv= miss=`（前 8 例全打，之后每 32 例打一次）；`run_leak_stage` 的 `leak race err` / `leak race no hazard` 也各打一行。只写 stderr，不参与判定。同一处把 `bool candidate_gate, usable_gate, root_gate, connected;` 与 `struct lane vl, ql` 的 `memset` 提到第一个早退点之前 —— 原稿早退路径会读未初始化的栈值（真 bug，不只是日志问题）。
4. **横扫钳制与摘要（9.683）**。`UAR_LEAK_SWEEP_MAX` 环境变量可把 384 组缩短（真机上用来快速区分「门禁全灭」与「时序未收敛」）；横扫跑完仍未命中时打一行 `[!] leak sweep exhausted: tries= race_err= no_hazard= max= gate_miss=`。
5. **建连自检（9.684）**。6.6.118 上 Stage A 384 组全部在 `make_aux_pair` 就 `ENOMEM`，而原稿只打 `leak aux pair: Out of memory`，分不清是哪个调用。加文件作用域 `g_step`，在 `make_v4_listener`（`v4.socket` / `v4.reuseaddr` / `v4.nodelay` / `v4.bind` / `v4.listen` / `v4.getsockname`）与 `make_aux_pair`（`aux.tx.socket` / `aux.tx.nodelay` / `aux.tx.connect` / `aux.tx.accept` / `aux.rx.nodelay` / `aux.rx.filter`，原先合并的 `a || b` 判断拆开）逐调用赋值，失败打 `[!] leak aux pair: <step>: <err>: <errno>`。`attach_filter` 拆出 `attach_filter_n(fd, prog, len)`。冒烟前先跑 `probe_env()`：打 `[*] probe af_inet= filter1= filter4096=`、`[*] limits nofile/as/memlock/nproc/optmem/rmem_max/somaxconn/jit_limit`、`/proc/self/cgroup` 与对应 `memory.current|memory.max`，并用合成程序跑长度阶梯 `[*] filter ladder: 64= 512= 2048= 4096=`（每项是 errno，0 即可挂）。
6. **辅助对连续失败早停（9.684）**。`g_aux_fail` 连续 16 次（`AUX_FAIL_LIMIT`）建不出辅助对就打印 `[!] aux pair failing at <step> (errno=N, M in a row); stop sweep after T tries` 并结束横扫，随后照常 `sweep exhausted` + `LEAK_FAIL` —— 建连前置失败是确定性的，没必要跑完 384 组再等超时。

7. **自适应热过滤器长度（9.685）**。9.684 真机读数：1 条与 2048 条的合成过滤器都能挂上，4096 条 `ENOMEM(12)`，`memlock` 软上限正好 65,536 B —— 上游写死 4096 条（`BPF_MAXINSNS`）在这批 OPPO 上根本挂不上去，Stage A 连一组都没开跑。改法：`build_hot_filter(x_divs, total)` 参数化（`total` = 实际指令数，热区按 4081 比例缩，`total`=4096 时与上游逐条相等），新增 `pick_hot_insns()` 用**真实指令形态**逐个试 `{4096,3584,3072,2560,2048,1792,1536,1280,1024,768,512}`（`UAR_FILTER_INSNS` 可强制），首个 attach 成功即采用并打 `[*] hot filter try insns= err=` 与 `[*] hot filter insns= (max 4096)`；全失败打 `FILTER_FAIL` 后 park（`ek143204_run.sh` 认这个标记提前收尾，不再等 1740s）。
8. **自检加强（9.685）**。`probe_env()` 先 `setrlimit(RLIMIT_MEMLOCK, rlim_max)` 把软上限抬到硬上限再探（打 `[*] memlock before= max= after=`），长度阶梯从 4 档扩到 9 档（512…4096），`read_long_file()` 改返回 `long`（`bpf_jit_limit` 等 sysctl 常是超大值，`int` 会截断成 -1）；`probe_cgroup()` 追加 cgroup v1 的 `/dev/memcg/apps/uid_<uid>/pid_<pid>/memory.usage_in_bytes|memory.limit_in_bytes` 与 `/dev/memcg/system/memory.usage_in_bytes`（Android 的 memcg 在 v1，v2 层级里看不到 memory 控制器）。

9. **按 optmem_max 选长、探测去自污染（9.686）**。9.685 真机读数：阶梯里 2048 能挂、2560 起全 `ENOMEM`，
   但 `pick_hot_insns()` 最终只挑到 512 —— 每个失败档都会先向 `RLIMIT_MEMLOCK` 计入（程序按页计费）
   再经 RCU 释放，累计把后面的探测挤死。反查 `__sk_attach_prog`（镜像 symtab 0xffffffc08071cd74）
   确认真正的闸是 `net.core.optmem_max`：`fsize = len*8 + 80` 与 `sysctl_optmem_max` 比较，
   本机 20480 ⇒ 上限 2550 条，与「2048 成 / 2560 败」逐位吻合。改法：`probe_env()` 直接读 `optmem_max`
   算上限（`(v-80)/8`，钳在 `[512, 4096]`）只探一次并打 `[*] probe … filter_cap= err= optmem=`；
   `pick_hot_insns()` 从上限按 1、3/4、1/2、1/3、1/4 派生候选（去重），进循环前 `usleep(200ms)`、
   每次失败 `usleep(120ms)`，不再试必然失败的档；9 档阶梯整块退役。另加 `[*] leak schedule: …`
   与 `usable=` 计数（横扫里有多少组真的走到 root 门），并在走 `UAR_POST_SH` 时不再尝试自带 late-load
   的管理器解析（去掉 `manager resolve failed` 噪声）。

10. **成对挂载探测（9.687）**。9.686 的 22:11 真机读数：`filter_cap=2550 err=12`，之后 1912 / 850 / 637 也全
    `ENOMEM`，而 1/2 那一档根本没打印（候选表第三项误写 2/2，去重后消失）。两处修正：
    (a) `__sk_attach_prog` 第二道检查是 `sk_omem_alloc + fsize >= optmem_max`（`b.hs`），全新 socket
    上 `sk_omem_alloc=0`，所以 `8n+80` 必须**严格小于**上限 ⇒ `cap = (optmem-80)/8 - 1`（2549）；
    (b) 候选分数改 `1、3/4、1/2、1/3、1/4`。真正的原因在计费：850 条的 `fsize` 只有 6.8 KB，
    远小于 64 KiB memlock，却依旧 ENOMEM ⇒ 失败来自 `bpf_prog_alloc` 的 `RLIMIT_MEMLOCK` 计费累积
    （JIT 镜像与 RCU 延迟都算），而 Stage A 每轮要挂 **两个** 内核 prog（victim listener 与辅助 rx）。
    所以探测改成 `probe_pair()`：同一长度在两个 socket 上各挂一次，与真实每轮一致；每档试两次、
    间隔 `UAR_FILTER_SLEEP_MS`（默认 1500 ms）；命中后再睡同样长，让探测自身的计费落下去再进横扫；
    `build_hot_filter()` 返回 NULL 时打 `[!] build_hot_filter rejected insns=`，不再静默跳过；
    全灭时打 `[!] no attachable hot filter length (cap=N memlock=M)` 再 `FILTER_FAIL`。

## 重编（字节可复现）

```
D:/dsh tool/android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe \
  --target=aarch64-linux-android33 -O2 -s -static -Wall -Wextra \
  -Wno-unused-parameter -pthread -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -o uar uar.c profile.c
```

产物应为 356,504 B 的静态 ET_EXEC / e_machine=183；sha256 与 `assets/payload/ek143204/uar` 一致（指令见 `payload/PROVENANCE.md` §1）。