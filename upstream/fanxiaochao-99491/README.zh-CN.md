# CVE-2026-99491 — wacom HID 兄弟 `touch_input` UAF

[English](README.md) | 简体中文

## CVE 信息

| 项目 | 值 |
| --- | --- |
| CVE | CVE-2026-99491 |
| 组件 | drivers/hid/wacom_wac.c（厂商 6.12.58） |
| 类型 / 原语 | use-after-free → 受控内核写 |
| 影响 | shell 域 → uid 0（临时 root）；可加载 KernelSU |
| 攻击面 | /dev/uhid + wacom HID，shell 可用 |
| 修复 | 上游 ef32877368a7；6.12 回移 1178927ffa54（6.12.117+ 已修） |
| 目标状态 | 未修复 |
| 验证设备 | YLP-W00（MagicOS 11.0.0.117 SP4） |
| 验证内核 | 6.12.58-android16-6-g142ddad31e60-abogki576095858-4k |

## 构建

依赖：Android NDK r29

```bash
make                # exp（默认）
make build-all      # poc + exp + 98499 leak harness
make profile-check  # 校验 data/profile.json
make help
```

## 运行

Host wrapper（部署二进制、profile 与精确 release 的 ko-syms 表）：

```bash
scripts/run_adb.sh                                  # real_cred
scripts/run_adb.sh --ksu                            # real_cred + KernelSU
scripts/run_adb.sh --mode=tracefs --ksu             # 非主线
scripts/run_adb.sh --mode=no-tracefs --ksu          # 非主线
scripts/run_adb.sh --reboot --cpu 0 --spread 4096 300
```

设备上直接运行：

```bash
adb shell /data/local/tmp/cve99491/exp --mode=real_cred \
    --profile /data/local/tmp/cve99491/profile.json
```

主要参数：

| 参数 | 含义 |
|---|---|
| `--mode=real_cred\|tracefs\|no-tracefs` | 利用路径（默认 `real_cred`） |
| `--ksu` | 按模式加载 KernelSU |
| `--cache` | 只提取/缓存 `ksud` + `kernelsu.ko` |
| `--pm-backend=auto\|pm\|binder` | 管理器发现；`binder` 需显式选择 |
| `--profile PATH` / `--workdir PATH` | JSON profile / 运行目录 |
| `--spray N`、`--spread N MS`、`--cpu N` | 回收 burst 几何 |
| `--force-fire` | 绕过同 boot 单次 fire 守卫（PARKED 仍拒绝） |

每次运行都会真实触发 UAF。出现 `PARKED` 标记后必须重启才能再次尝试；root 与
holder 都是临时的。

### 预期输出（`real_cred`）

成功时会打印这些里程碑（地址与顺序随 mode 略有差异）：

```text
[+] oracle hit: target slot reclaimed by our skb (depth 64)
[+] self cell 0xffffff...
[+] uinput trigger armed (grab=0xffffff...)
[+] task pointer verified through comm
[+] SELinux permissive (policy live)
[+] forged cred 0xffffff... (usage 0x70000000)
[*] swap 1: uid=0 gid=0
[+] ksu ready
```

## 三种模式

| 模式 | 定位 | 终态 |
|---|---|---|
| `real_cred` | 主线，    已验证 | 伪造 cred → `setcon` shell → 内联 KSU |
| `tracefs` | 非主线，已验证 | tracefs cred 泄漏 → 直接 cred/caps 写 + uinput 载体 |
| `no-tracefs` | 非主线，已验证 | 只 swap `task->cred` 的 `real_cred` 变体；fork/exec 交付 |

默认/推荐路径是 `real_cred`。

- **`real_cred`**：anchor 读（CVE-2026-98499）→ oracle 验证的 pad 回收 →
  uinput 承载的 fake chain → 用 `init_cred` 伪造 cred → 修复 `real_cred` →
  `setcon` 到 profile 的 shell 域；`--ksu` 内联加载 KernelSU。
- **`tracefs`**：kmem tracepoint 泄漏 exec 后 child 的 `cred`；同一套
  bootstrap/uinput 载体把 uid/gid、`cap_bset`/`cap_permitted` 与 SELinux 状态
  直接写到该 cred。不使用伪造 cred 或 `setcon`。`--ksu` 在 child 内跑内联
  loader。
- **`no-tracefs`**：`real_cred` 的读/伪造路径，但只 swap `task->cred`；shell
  与 KSU 通过 fork/exec 交付。首次 bootstrap 回收是盲的，这是残余风险；
  uinput 载体 armed 后所有访问只走 uinput，miss 会 PARK。

## 已知失败模式

利用是概率性的。以下结果都有明确归因，不是构建或环境错误；先按日志归类，
再决定重跑还是重启。

| 现象 | 触发条件 | 性质 | 处理 |
|---|---|---|---|
| qspinlock UBSAN panic（`queued_spin_lock_slowpath`） | 盲 bootstrap 或 oracle 不可用时 spray 未命中，pad report 落到无关对象 | 概率性 DoS；UAF 已触发，但 fake `input_dev` 不归我们所有 | 内核状态已不可信，重启后重跑 |
| cred swap panic | `pchain_re` 的 respray 未覆盖目标槽（旧问题） | 已由首轮全 CPU 4096 burst 缓解，验证块未再出现 | 若复现，保留 dmesg 并重启 |
| `oracle miss` / `close ev=0` | trace capture 假阴性，无法确认槽位归属 | 预期；不会盲触发 | 自动跑 verified fallback；仍未确认则打印 `PARKED` |
| `PARKED` | bootstrap 或 armed 写验证失败；`no-tracefs` 下 uinput 不可用或重试 4 次仍失败 | 保护性终止，不是崩溃 | 本 boot 不再尝试；重启后重跑 |

`PARKED` 会阻止同一 boot 的后续运行；`--force-fire` 只绕过 boot-id 检查，
不能绕过 `PARKED`。

## JSON profile

`data/profile.json` 是内核符号、结构偏移、链布局、spray 默认值与设备/管理器
字符串的唯一来源。

```bash
make profile RELEASE_DIR=/path/to/vmlinux-dir   # 重新生成 + 校验
make profile-check                              # 校验已入库 profile
python3 scripts/adapt.py --explain               # 查看每个键的含义
```

## 限制

- 仅临时 root；holder 持有 armed 描述符直到重启。
- 不写分区、不持久化/自启；permissive 窗口会恢复。
- 仓库只提供已验证 release 的 profile；其他 release 需自行生成。

## 仓库结构

```text
.
├── src/                    # exp.c（三种模式）、poc.c、ksu_boot.c、
│                           # ko_patch.c、profile.h
├── data/                   # profile.json、精确 release 的 ko-syms 表
├── scripts/                # adapt.py、run_adb.sh、ksu_matrix.sh、leak/
├── Makefile                # 构建 / push / run / profile 入口
├── README.md / README.zh-CN.md
├── LICENSE
├── .editorconfig / .gitignore
└── build/ logs/ dump/      # 运行时生成物
```

## 许可证

GPL-2.0-only

## 免责声明

本项目仅用于授权的安全研究、防御分析与教育用途。请仅在您拥有或已获得明确
书面测试授权的设备上使用。利用会真实触发 UAF，可能导致 panic/重启；root 为
临时状态，不提供持久化。作者不对误用、损坏或法律后果负责。

## 打赏

如果这个项目帮到了你，可以请作者喝杯奶茶：

<img src="assets/donate.jpg" width="320" alt="打赏码">
