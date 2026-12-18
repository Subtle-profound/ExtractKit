# CVE-2026-98260 技术笔记

## 漏洞信息

| 项目 | 值 |
|---|---|
| CVE | CVE-2026-98260 |
| 类型 | LPE，use-after-free（timerqueue rb-tree erase） |
| 设备 | 荣耀 MagicPad3 Pro 13.3 YLP-W00，Android 16 |
| 内核 | `6.12.38-android16-5-gfde7767f6ef6-abogki481467632-4k`、`6.12.58-android16-6-g3a7ac1674240-abogki541502914-4k`、`6.12.58-android16-6-g142ddad31e60-abogki576095858-4k`（117 SP4，静态适配） |
| SELinux | Enforcing；利用链先经阶段 1 置 permissive |
| 缓解措施 | KASLR/SMEP/SMAP/PAN 开；KASAN 编译未启用 |

## 漏洞原理

非 leader 线程 `execve()` 失败时，`de_thread()`/`exec_mmap()` 已把线程的
pid 摘链，但 `exit_itimers()` 只释放 `k_itimer` 对象，没有从
`posix_cputimers` 的 timerqueue 摘除节点。父进程回收 zombie 时：

```text
release_task()
  -> __exit_signal()
     -> posix_cpu_timers_exit()
        -> cleanup_timerqueue() -> timerqueue_del() -> rb_erase(stale node)
```

`rb_erase()` 操作的是已释放 slab 页里的节点；页被重新占用并写入伪节点后，
擦除路径会把受控值写到受控地址。

## LPE 链技术细节

**共用原语。** 子进程 `execve()` 分配的私有 cred 来自 cred_jar
（size 0xb8）；`kmem_cache_alloc` trace 只取 `pid == 子进程 &&
site & 0x1fffff == cred_low21` 的记录；KASLR slide 由 timer 分配调用点
减去 profile 里的静态地址得到。

victim 的 k_itimer slab（order-1，32 对象）在全部释放后归还 buddy；
spray 线程用 AF_UNIX send 的分片页（order 0–3）重新占用该页，payload 在
`V + 0x78` 处放伪节点：

```text
node + 0x00 = A            ; __rb_parent_color = V + 0x78（节点自身地址）
node + 0x08 = 0            ; rb_right
node + 0x10 = target       ; rb_left
```

`A` 同时是节点地址，所以 `RB_EMPTY_NODE(node)` 为真、`rb_next(node)`
返回 NULL，`cleanup_timerqueue()` 的循环只处理这一个节点后结束。
`__rb_erase_augmented()` 走 left-child 分支，`[target] = A 或 0`。

命中判定：spray 线程的 `mm_page_alloc` 覆盖 `(V - page_offset_base) >> 12`
且 gfp 符合分片页形态；命中后 `waitpid()` 触发擦除。

**A. Trigger（`src/poc.c`）。** 不带 payload：reap 对已释放内存执行
`rb_erase`，panic 在 `cleanup_timerqueue()`。

**B. Fake cred（`src/exp.c`）。** 两次 reap 把 helper 的 `cred` 指向喷在
回收页里的 fake cred（`user_ns`/`group_info`/`ucounts` 复用 `init_*`
符号）；`getuid()==0 && geteuid()==0` 验证原语。不能 exec：
`commit_creds()` 的 `BUG_ON(cred != real_cred)`（kernel/cred.c:403），
且 fake cred 的 `security = NULL`。

**C. Real-cred 零写（`src/uid0.c`）。** 原地写 `target = cred + 8`
（`uid`/`gid`）；子进程 `setuid(0)`（kuid == old uid，无需 CAP_SETUID）
后 `execve("/system/bin/sh")`，得到 `u:r:shell:s0` 的 uid 0（仅
bounding set，无 `CAP_DAC_OVERRIDE`）。

**D. KernelSU（`app/`）。** 同一原语追加三次写：`selinux_state - 7`
（permissive，回读 `enforce == 0`）、`cred + 0x40`（`cap_effective`，
bit16，回读 `CapEff`）、`cred + 8`（loader uid/gid，`setfsuid(0)` 派生
fsuid）。loader `finit_module()` 加载按当前 release 打补丁的
`kernelsu.ko`（vermagic 重写、226 符号按 slide 重定位），`su -c id`
返回 `u:r:ksu:s0`。

## 适配版本

| release | 设备 / 系统 | timer low21 | task low21 | cred low21 | selinux_state | 状态 |
|---|---|---|---|---|---|---|
| 6.12.38-android16-5-gfde7767f6ef6 | YLP-W00 / MagicOS 10.0.0 | 0x199f70 | 0x1a63b4 | 0x18a248 | 0xffffffc0826663c8 | 已验证 |
| 6.12.58-android16-6-g3a7ac1674240 | YLP-W00 / MagicOS 11.0.0.109 | 0x11a110 | 0x1f0d64 | 0x19c474 | 0xffffffc0827e7a60 | 已验证 |
| 6.12.58-android16-6-g142ddad31e60 | YLP-W00 / MagicOS 11.0.0.117(SP4) | 0x11a918 | 0x1f06e0 | 0x1935e4 | 0xffffffc0827e7a60 | 静态适配，待实测 |

结构体偏移在上述三个 release 上一致：

```text
task_struct: posix_cputimers 0x858, real_cred 0x8f8, cred 0x900
k_itimer:    size 0x100, it.cpu 0x78
             node 0x78 (parent 0x78, right 0x80, left 0x88, expires 0x90)
cred:        size 0xb8, uid 0x8, gid 0xc, cap_effective 0x40,
             cap_bset 0x48, security 0x80, user 0x88
```

`ko-syms-6.12.38.txt` / `ko-syms-6.12.58.txt` 各 226 条符号，按 slide 重定位。

## 运行命令

```sh
make            # build/poc
make exp        # build/exp
make uid0       # build/uid0
make apk        # app/CVE98260Root.apk

adb push build/uid0 /data/local/tmp/uid0
adb shell chmod 755 /data/local/tmp/uid0
adb shell /data/local/tmp/uid0 --check   # 只打印 profile/环境结论
adb shell /data/local/tmp/uid0           # 提权并打印 id + context
adb shell /data/local/tmp/uid0 shell     # 交互 shell
```

## 已知失败模式

- **readback miss（约 7%）**：hit 命中后写未落地。目标页在
  `[hit_ts, reap_ts]` 内无 free、无 realloc，节点处内容不是 payload；读回
  验证会拦截并重试，未观察到 panic。
- **held zombie**：victim slab 未释放（30s/5s 窗口）或 burst 未命中的
  plant 会保留 zombie，keeper 随之 park（`PARKED=1`），需重启；不要在
  同一次 boot 内重跑或清理。
- **5s 窗口**：`alloc_seen=0` 的 victim 等待 5s 而不是 30s；默认协议下
  触发率很低，20 轮基线中未触发。
