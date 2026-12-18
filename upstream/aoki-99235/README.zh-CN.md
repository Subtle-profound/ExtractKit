<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 Aoki-Shinshi -->

# CVE-2026-99235 — tracefs hist field-var UAF 到 tracepoint 写（Android 提权）

[English](README.md) | 简体中文

CVE-2026-99235 的净室 Rust harness。tracefs hist field-variable 的
use-after-free 被 AF_UNIX skb 重占，每次触发得到一个受控的 8 字节写。链用五笔
写交换任务凭据、恢复 SELinux 状态，并用 `finit_module()` 加载管理器 LKO。
链与内核 build 绑定，只使用匹配当前内核的 profile。

## 状态

| 项目 | 值 |
|---|---|
| CVE | CVE-2026-99235 |
| 类型 | 提权，tracefs hist `field_var_hist` use-after-free（CWE-416） |
| 组件 | tracefs hist / tracepoint static call |
| 目标 | Android arm64 |
| 已验证内核 | `6.12.58-android16-6-g142ddad31e60-abogki576095858-4k` |
| 起点 | uid 2000 shell，不使用 `su` |
| 闸门 | `del_h2` 前用进程内 99163 读取器回读伪造槽 |
| 结果 | uid 0 凭据 + 对 patched 管理器 LKO 执行 `finit_module()` |
| 写原语 | 每次触发经 `__static_call_update()` 写 8 字节 |
| Profile | 经 `CVE99235_PROFILE` 加载精确 release profile；保留 g142 默认值 |
| 验证 | 2026-12-04，五笔写链；`finit_module` rc=0 |

## 漏洞原理

harness 创建两个 hist trigger：

- `H1` —— `power/suspend_resume` 上的命名 hist。
- `H2` —— `kmem/rss_stat` 上的 hist，带
  `onmatch(power.suspend_resume).cc_99235(val)`。

删除 `H1` 会释放其 `hist_trigger_data`（kmalloc-2048）。`H2` 仍持有指向
`H1` 的 `event_file` 的 `field_var_hist` 项。删除 `H2` 时进入
`unregister_field_var_hists()`，解引用悬垂的 `event_file` 指针。

被释放的 2024 字节槽用 AF_UNIX `SOCK_DGRAM` skb data 重占（1600 字节载荷 →
kmalloc-2048）。载荷伪造 `trace_event_file`、`trace_event_call`（其
`class->reg` 指向真实的、CFI 兼容的 `trace_event_reg()`）以及伪
`tracepoint`。随后 `tracepoint_probe_unregister()` →
`tracepoint_update_call()` → `__static_call_update()` 执行一次受控 8 字节写：
`*(u64 *)tp->static_call_key = tp->iterator`。

在任何触发之前，harness 用进程内的 99163 synth-string 读取器回读被释放槽；
只有伪造字节确认到位才执行 `del_h2`。

## 链路

同一原语上的五笔写：

| # | 目标 | 值 |
|---|---|---|
| A | `ok_to_free_tracepoints` | 0（停放 payload） |
| E | `selinux_state.enforcing` | 0 |
| B | `task->real_cred` | fake cred |
| C | `task->cred` | fake cred（uid 0、全 capability） |
| R | `selinux_state.enforcing` | 1（`finit_module` 后恢复） |

载荷中的 fake cred 复制 shell cred 的 `security`、`user`、`user_ns`、
`ucounts`、`group_info`，再设置 uid/gid 0 与完整 capability。
`finit_module()` 使用预先打开的 fd。

## 闸门路线

### AVC node —— `CVE99235_MODE=avcpatch`

找到 `(init, system, module_load)` 的 AVC deny 节点，执行两笔 8 字节写：
`node+8`（`allowed`，默认 `0xffffffff00000004`）与 `node+0x10`
（`auditdeny`，默认 `0xffffffff00000000`）。写入前 fail-closed 校验节点
（`q=0x0000005600000056`、`tclass=4`）。

```sh
CVE99235_MODE=avcpatch CVE99235_AVC_NODE=0x<node> \
  ./target/release/cve99235 <slide_hex>
```

`CVE99235_AVC_V1` / `CVE99235_AVC_V2` 可覆盖数值。`CVE99235_MODE=avcaddr`
配合 `CVE99235_AVC_HEAD` 只打印派生目标，不写。

### Ebitmap —— 经 `w8` 原语

99235 没有专用的 fake ebitmap 构造器。通用单笔 8 字节写模式可以更新
`policydb.permissive_map`：用 `CVE99235_MODE=w8` 配合
`CVE99235_W8_T` / `CVE99235_W8_V`（可选 `CVE99235_W8_OFF`）写 map 的
node 指针或 highbit。完整的 permissive-map 路线需要外部准备好的 fake
ebitmap 节点和两笔写（node + highbit）；专用构造器见 99233 `perm` 与
99490 `P3_EBITMAP` 路线。

## 构建

```sh
make            # cargo build --release
make test
make push       # adb 推送引擎到 /data/local/tmp
```

二进制位于 `target/release/cve99235`，无外部 crate。

## 运行

```sh
/data/local/tmp/cve99235 <slide_hex> [maxwalk]

CVE99235_KO=/data/local/tmp/cve99235-manager-patched.ko \
  /data/local/tmp/cve99235 <slide_hex> [maxwalk]
```

退出码：成功 64；`finit_module` 失败为 64+errno；KO 缺失为 70（在任何内核写
之前拒绝）。

## 内核适配

harness 加载精确的 per-release profile（`CVE99235_PROFILE`）。profile 提供
trace 调用点与七个链接地址；缺字段或 release 不符会在任何内核写之前失败。
未提供 profile 时保留历史 g142 默认值。

6.6 profile 必须声明 `trace_layout=66` 以及全部四个 task_struct 偏移
（`ts_off_tasks`、`ts_off_pid`、`ts_off_real_cred`、`ts_off_cred`）。
`6.6.139-android15-8-g160d27909d27-abogki586174352-4k` 使用
0x550/0x618/0x818/0x820（离线静态适配，尚未真机验证）；缺少布局或
task 字段会在任何内核写之前 fail-closed。

## KernelSU 引导

链用 `finit_module()` 写入按当前 boot patch 的管理器 LKO。管理器 LKO、
`ksud`、内核符号表与预编译产物不随仓库分发；`CVE99235_KO` 指向使用者提供的
patched 模块。

## trace 状态

harness 只创建需要的 hist trigger，用进程内 99163 读取器验证重占槽，并在成功
和失败路径都删除 trigger。

## 缓解措施

面向启用 KASLR、SELinux enforcing、CFI 与 `panic_on_oops=1` 的内核；不修改
分区、不创建持久化 root。

## 限制

- 与内核 build 绑定：必须提供当前 release 的精确 profile。
- 输掉竞态或目标错误可能导致设备 panic。
- 管理器 LKO、`ksud`、符号表与预编译产物不随仓库分发。

## 仓库结构

```
src/        链引擎与进程内 99163 读取器
```

## 免责声明

仅限授权测试。链会改写内核凭据、修改 SELinux 状态、加载未签名模块，可能导致
panic 或重启。请只在本人的设备或获得明确书面授权的设备上使用。

## 许可

MPL-2.0。见 `LICENSE`、`LICENSES/` 与 `THIRD-PARTY-NOTICES.md`。
