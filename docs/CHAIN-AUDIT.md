> 路径说明：9.723/9.724 已删除 `payload/m6`、`M6Runner.kt` 与 99490 全部资产；下文旧路径仅作历史取证记录。当前 98260 为 `payload/ek98260` + `Ek98260Runner.kt`。

# ExtractKit 提权链路人工审计记录（进行中）

> 本文件只记录已由源码或反汇编核实的事实。未完成逐行审计的链路不得视为通过。

## 验收边界

每条链必须在装载任何管理器模块之前，由同一漏洞利用进程达到 `uid=0`，并确认 SELinux 处于 Permissive；此后只允许所选装载器对应的唯一 finalizer 注册管理器并恢复 enforce。

## EK-99490：硬阻塞

### 已核实事实

- 随包可执行文件：`app/src/main/assets/payload/m6/bin/cve99490`，1,062,536 B，仓库内没有可编译的完整源码。
- `credload` 的提权原语只把自身 cred 的 `+0x30` 起 16 B 写成 `0xff`，然后读取 `/proc/self/status` 的 `CapEff` 并仅验证 bit16 `CAP_SYS_MODULE`。代码中没有写 `uid/euid/fsuid` 的路径。
- 能力命中后，`0x2737f4` 直接执行 `finit_module`（syscall 273），装载 `manager.ko`（参数 `allow_shell=1`）；之后继续装载 `ksuhook.ko` 并落地 `/data/adb/ksud`。
- 现有程序中的 root 身份由已装载的 kernelsu 模块及其 ksud 客户端请求提供，并非漏洞进程在装载前已经达到 `uid=0`。
- 应用层当前仍在 `M6Runner` 中把 EK99490 交给 `payload/m6/scripts/route99490.sh`；`M6Runner` 只拒绝了 `lateload`，`kopatch` 仍进入上述旧流程。

### 为什么不能只改外层脚本

1. 在 `finit_module` 前停下时，进程只有新增的能力集合，没有 `uid=0`，也没有被验证的 Permissive 窗口。
2. 若把窗口检查与注册放到模块装载之后，判据顺序违反验收边界，且无法证明管理员注册发生在提权之后。
3. 要满足边界，必须重写 99490 的提权后段：在同一进程内用已获得的能力先完成 `setresgid(0)`、`setresuid(0)`，再写 `/sys/fs/selinux/enforce` 为 0 并复验，最后才交 finalizer。当前只有二进制与静态逆向材料，没有可直接修改并重编的完整源码。

### 证据位置

- `analysis/m6forge-20261220/re/escal-99490.md`：cred 写偏移、CapEff 单点验证、finit_module 装载、ksud 落地。
- `analysis/m6forge-20261220/re/tmp-escal-99490/credload.txt`：`credload` 与 `P3LOAD finit_module rc=` 现场反汇编。
- `app/src/main/kotlin/com/extractkit/app/M6Runner.kt:109-110`：仅拒绝 lateload。
- `app/src/main/assets/payload/m6/scripts/route99490.sh`：旧 credload/crown 流程。

### 解除条件

- 提供 99490 可编译完整源码，并实现装载前的 uid0 + Permissive 复验；或
- 明确把 99490 降级为非独立提权装载组件，并从“先提权后装载”的六链验收范围中移除。

### 9.720 临时处置

- `M6Runner.run` 在推文件与进入路由之前对 `EK99490` 返回 `EK99490_PRELOAD_ROOT_UNPROVEN`；不写 armed，不再暴露旧 crown 成功判据。
- 随包历史二进制与 profile 暂留以兼容既有标定数据和测试；在源码重建与装载前提权完成前不得重新启用。

## 其余链路

53361、99235、99491、143204、98260 的逐行人工审计尚未在本文件中完成，均不标记为通过。

### 9.721 真机日志修正（用户 m01344）

- 最终成功只认实时 /proc/modules 中存在管理器模块，或本轮命中 "[+] ksu ready" 标记；链的严格收据不再覆盖这两个正向证据。
- 修复 99235 等链已提权且管理器可用、但新版 ksud 静默 rc=0 不打印 appid 导致日志误报 ksu not ready 的问题。
- register-only 增加内核参数严格等值回读（package_name / manager_package_name / manager_appid），不再对已绑定目标管理器的模块重复无效 late-load；明确输出另一个 appid 时仍拒绝。
