<!-- SPDX-License-Identifier: GPL-2.0-only -->
<!-- Copyright (C) 2026 woshigenm <woshigenm@gmail.com> -->

# CVE-2026-53361 — AF_UNIX GC/oob_skb 释放后使用（Android LPE）

[English](README.md) | 简体中文

Android 本地提权（LPE）研究。本仓库包含针对 `__unix_gc()` /
`unix_stream_recv_urg()` 中 AF_UNIX 垃圾回收器释放后使用的洁净室 Rust
harness。链路从 `uid 2000` shell、SELinux enforcing 出发，用同一原语打开
permissive 窗口、改写 exec 子进程的凭据，并加载 KernelSU 兼容的管理器
LKM 及其 `ksud` 用户态。

上游项目：<https://github.com/Aoki-Shinshi/CVE-2026-53361>（MPL-2.0）。

## 状态

| 项目 | 值 |
|---|---|
| CVE | CVE-2026-53361 |
| 类型 | LPE，释放后使用（CWE-416） |
| 组件 | `net/unix/garbage.c`（`__unix_gc()`）、`net/unix/af_unix.c`（`unix_stream_recv_urg()`） |
| 目标 | HONOR YLP-W00（arm64，4 KiB 页） |
| 已验证内核 | `6.12.58-android16-6-g142ddad31e60-abogki576095858-4k` |
| 起点 | `uid 2000` shell，SELinux enforcing，bootloader 已锁，无 `su` |
| Gate | `seen=512 confirmed=true`；冷启动 SELinux gate 用了 281/300 次，凭据 gate 用了 37 次 |
| 结果 | `uid 0`，`CapPrm/CapEff/CapBnd=0xffffff88`，`kernelsu` LKM 在线，`ksud` 安装完成，SELinux 恢复 enforcing |
| Profile | `profiles/cve53361-g142ddad31e60.profile`（要求 release 精确匹配） |
| 验证 | 2026-11-30，热启动与冷启动；冷启动 slide `0x252b000000` |
| 上游 | <https://github.com/Aoki-Shinshi/CVE-2026-53361> |

只有 `release=` 与当前 `uname -r` 精确匹配的 profile 才会被使用；其它内核
build 一律 fail-closed。

## 根因

`AF_UNIX` 流式套接字上的一个 `MSG_OOB` 字节会创建 skb，同时挂到
`unix_sock->oob_skb` 与接收队列。`__unix_gc()` 从 hitlist 释放该 skb 时
没有清空 `oob_skb`。后续 `recv(MSG_OOB)` 以悬垂指针进入
`unix_stream_recv_urg()`，先清空该字段，再把 `oob_skb->prev` 当作活动
skb 使用。若被释放的 256 字节 skb 槽已被攻击者数据回收，
`__skb_unlink()` 会执行两次链表写入（任意 8 字节写），`consume_skb()`
还提供 32 位 dataref 递减。

链路把递减用在 `selinux_state.enforcing`（1→0），把配对写入用在凭据的
capability 字段。完整分析笔记保留在本地，不随仓库分发。

## 利用链

**阶段 1 — 原生 SELinux safegate**

1. gate 让 `__unix_gc()` 与 `recv(MSG_OOB)` 竞速。它等待 GC 真实的
   `skb:kfree_skb(S)` 记录，刷新 watch CPU 的 skbuff partial list，并在
   目标槽上布防 512 个 kmalloc-256 载体（fsetxattr / UHID），载荷为伪造
   sk_buff。
2. 只有在释放槽地址确认被载体回收后，才执行破坏性接收。命中后
   `selinux_state.enforcing` 递减为 0。

**阶段 2 — 凭据写入**

3. UHID/Wacom 锚点给出 KASLR slide 与 `uhid_device` 堆基址；引擎随后从
   `kmem_cache_alloc` 记录泄漏 exec 子进程私有的 `struct cred` 地址。
4. 一次 UAF 命中在 `cred+0x44`（`cap_bset`）与 `cred+0x34`
   （`cap_permitted`）做配对写入。文件 capability 可跨 exec 生效，即使
   shell 的 securebits 已锁定，子进程仍保留 `CAP_SYS_MODULE`。
5. 子进程 `setuid(0)` 并验证 `uid=0`，然后带文件 capability 重新 exec
   引擎。只在私有 mount namespace 内把 `/data` 重挂载为不带
   `MS_NOSUID`。

**阶段 3 — KernelSU 交接**

6. `ko_patch` 按当前 boot 的 slide 解析管理器 LKM 的导入符号，并把
   vermagic 改写为当前 `uname -r`。
7. post 复制 `ksud`、修补 LKM 的 late-load enforcing 分支、调用
   `finit_module`、安装用户态、下发 KSU feature、可选执行
   `ksud late-load`，最后恢复 enforcing。

## 构建

依赖：

- Rust 工具链与 `aarch64-linux-android` target
- Android NDK r29，默认 `/opt/android-ndk-r29`（可用 `NDK=` 覆盖）
- GNU make
- adb（部署）

```sh
make                         # cargo build --release --target aarch64-linux-android
make NDK=/path/to/ndk
make push                    # 引擎、profile 与 harness 推到 /data/local/tmp
make help
```

二进制位于 `target/aarch64-linux-android/release/cve53361`，不依赖外部
crate。

## 用法

仓库不附带管理器 LKM、`ksud`、内核符号表或补丁器。harness 期望
`/data/local/tmp` 下存在：

| 文件 | 用途 |
|---|---|
| `hb-manager.ko` | 管理器 LKM（管理器 APK 内嵌的 `kernelsu.ko`） |
| `syms_kernel.txt` | 与当前 release 精确匹配的符号表 |
| `ko_patch` | 由配套的 `ko_patch.c` 源码构建的补丁器 |
| `ksud-cleanroom` | 管理器 APK 的 `lib/arm64-v8a/libksud.so` |
| `cve53361-post.sh` | post/KSU 安装脚本 |
| `ksu_chain.sh` | 全链包装脚本 |
| `cve53361.profile` | 与 `uname -r` 匹配的 profile |

从已安装管理器提取模块沿用其内置二进制的提取流程：

```sh
pm path me.weishu.kernelsu
cp <base>/lib/arm64-v8a/libksud.so /data/local/tmp/ksud
/data/local/tmp/ksud debug extract-binary android16-6.12_kernelsu.ko /data/local/tmp/kernelsu.ko
/data/local/tmp/ko_patch /data/local/tmp/kernelsu.ko /data/local/tmp/hb-manager-patched.ko \
  /data/local/tmp/syms_kernel.txt 0x<boot slide> "$(uname -r)"
```

`ksu_chain.sh` 会用引擎泄漏的 slide 自己执行 `ko_patch`，因此只需暂存
未打补丁的 `hb-manager.ko`、`syms_kernel.txt` 和 `ko_patch`。

冷启动时从持久目录重新暂存：

```sh
# /sdcard/cccodroid/cve53361 存放引擎、harness、profile 与管理器文件
CVE53361_MANAGER_PKG=me.weishu.kernelsu \
  sh /sdcard/cccodroid/cve53361/stage_and_run.sh
```

已暂存时直接运行：

```sh
HB53361_ENGINE=/data/local/tmp/cve53361/cve53361 \
CVE53361_KSUD=/data/local/tmp/ksud-cleanroom \
CVE53361_MANAGER_PKG=me.weishu.kernelsu \
sh /data/local/tmp/ksu_chain.sh
```

`CVE53361_MANAGER_PKG` 启用可选的 late-load 管理器注册步骤；它不影响
`su` 结果，不设置时 post 会输出 `HB53361_LATELOAD=skipped`。

### 预期输出

已验证冷启动的关键里程碑：

```text
[chain2] safe gate S=0xffffff8871b44f00 carriers=512 armed=512 seen=512 inpage=32 confirmed=true
[credchild-proof] uid=0 setuid_rc=0 unshare_rc=0 mount_rc=0 file_ok=true
HB53361_LOADKO=rc=0
HB53361_KS_INSTALL=0
HB53361_LATELOAD=ok
HB53361_DONE=1 rc=0 enforce=1
```

运行结束后，`su -c id` 返回 `uid=0(root)` 与 `context=u:r:ksu:s0`，
`/proc/modules` 列出 `kernelsu`，`/sys/fs/selinux/enforce` 为 `1`。

## 内核适配

`profiles/` 保存每个内核的链接期符号地址、`struct cred` 偏移和 UHID/Wacom
锚点偏移。本仓库只随附已验证的 YLP-W00 profile
`profiles/cve53361-g142ddad31e60.profile`。引擎按精确 `uname -r` 选择，
其它 build 一律拒绝，且不会跨 release 复用偏移。新的内核 build 需要基于
匹配的 `vmlinux` 与 BTF 生成自己的 profile。

## KernelSU 引导

post 复用管理器自带的用户态，不把二进制打进仓库：

1. 用 `ksud debug extract-binary` 提取 KMI 模块，并把 `libksud.so` 复制为
   `ksud`；
2. 用 `ko_patch` 为当前 boot 打补丁（226 个导入符号全部解析，vermagic
   改写为 `uname -r`）；
3. `finit_module(..., "allow_shell=1", 0)` 加载模块；
4. 执行 `ksud install`、下发配置的 KSU feature，并通过 `ksud late-load`
   注册管理器包名；
5. 把 `/sys/fs/selinux/enforce` 恢复为 1。

已验证运行加载 `kernelsu`（221184 字节），最终返回
`HB53361_ENFORCE=1`。管理器 LKM、`ksud` 与符号表均为外部输入，不随本
仓库分发。

## trace 状态

厂商 tracing 默认保持约 90 个事件开启、`tracing_on=1`，每个 CPU 的环形
缓冲区为 15–18 MB，所以“读到空”的排水循环永远不会结束。gate 在布防
`skb:kfree_skb` 前通过可写的 `trace` 文件重置所有 per-CPU 环形缓冲区，
只留下重置后产生的记录，足以落在 arm 的读取上限内。凭据子进程 exec 前
也会做同样的重置，避免 cred 分配记录被陈旧的厂商记录淹没。

## 缓解措施（本 build）

| 缓解 | 状态 |
|---|---|
| KASLR | 开启 — slide 经 UHID/Wacom serial-enforce OOB 读取泄漏 |
| PAN | 开启 — `ARM64_PAN` 与 `ARM64_SW_TTBR0_PAN` |
| KCFI（`CFI_CLANG`） | 开启 — 链路不做间接调用劫持，只做数据写入 |
| SELinux | 静态为 Enforcing；阶段 1 清除 `selinux_state.enforcing`，post 恢复为 1 |
| 堆加固 | `INIT_ON_ALLOC_DEFAULT_ON`、`SLAB_FREELIST_RANDOM`、`SLAB_FREELIST_HARDENED` |
| STATIC_USERMODEHELPER | `""` — usermodehelper 为 no-op，链路不使用 |

## 限制

- 利用是概率性的。已验证冷启动的 SELinux safegate 用了 300 次中的 281
  次；包装脚本最多重试三轮。凭据 gate 通常更快。
- 链路要求精确的 g142 profile、可写的 tracefs 环境与外部管理器文件；
  任一输入缺失都会 fail-closed。
- 链路会改写内核凭据、在加载模块时清除 SELinux enforcing，回收失败时
  可能导致 panic 或重启。
- root 是临时的：重启会清除 LKM、permissive 窗口与内核凭据状态；不会
  修改分区或创建持久化 root。
- 管理器 UI 注册未检查；`ksud late-load` 返回 rc=0 且
  `runtime_mode: late-load`，但用户可见的管理器状态未验证。

## 仓库布局

```text
.
├── Makefile                  # NDK 交叉构建、push 与 run 目标
├── README.md
├── README.zh-CN.md           # 中文版本
├── LICENSE                   # GPL-2.0-only
├── LICENSE-MPL               # MPL-2.0（上游文件）
├── NOTICE                    # 混合许可与第三方声明
├── Cargo.toml / Cargo.lock
├── profiles/                 # 精确 release 的 g142 profile
├── harness/                  # 冷启动暂存、post 与 KSU 链
├── src/                      # Rust 引擎与链模块
├── docs/                     # 本地分析笔记（不随仓库分发）
├── logs/                     # 运行日志（git 忽略）
└── target/                   # 构建输出（git 忽略）
```

## 免责声明

仅供获授权的安全研究与教育使用。不要在未拥有或未获明确授权的设备上
测试。内核摘录与第三方组件仍受其各自许可证约束。

## 许可

本仓库整体按 GPL-2.0-only 分发（见 `LICENSE`）；`src/`、`harness/`、
`profiles/` 下的文件及 `Cargo.toml` / `Cargo.lock` 来自上游项目
<https://github.com/Aoki-Shinshi/CVE-2026-53361>，继续按 MPL-2.0 授权
（见 `LICENSE-MPL`）。被修改的上游文件在头部标注 `Modified`。组合作品
整体按 GPLv2 分发。

MPL-2.0 文件的源码即本仓库。第三方组件不随仓库分发：KernelSU 管理器
LKM 与 `ksud`（GPL-3.0）、配套研究分支的 `ko_patch` 源码（GPL-2.0）、
Google kernelCTF 提交（Apache-2.0）均为外部输入或引用。文件清单与
第三方归属见 `NOTICE`。
