# engine/ —— 99235 利用引擎

这是 ExtractKit 中 CVE-2026-99235 链路的**用户态引擎**：一段 Rust 程序，负责在目标内核上完成 tracefs hist UAF → AF_UNIX skb 重占 → static_call 八字节写 → 换 cred，最后进入管理器装载阶段。

引擎的核心思路参考 [Aoki-Shinshi/CVE-2026-99235](https://github.com/Aoki-Shinshi/CVE-2026-99235)（MPL-2.0），ExtractKit 在其上做了 6.6.139 适配、多模式分发与 per-release profile 校验。源码顶部的上游 SPDX 与版权头逐字保留。

- [CHAIN-PRINCIPLES.md](CHAIN-PRINCIPLES.md)：漏洞链分步原理（UAF → 重占 → 闸门 → 8 字节写 → 五笔写 → 装 ko）。
- [ADAPTATIONS.md](ADAPTATIONS.md)：相对上游逐条改动与优化（内核适配 / slide 获取 / 运行模式 / 安全闸门 / App 编排；写原语未改）。

## 文件结构

```
engine/
  src/main.rs       主引擎：建 UAF、重占、闸门回读、五笔写、多模式分发
  src/profile.rs    profile 解析与严格校验
  profiles/         per-release `.conf`（6.6.139 等）
  harness/          设备侧脚本：check_device / run_device / kernelsu_load / sukisu_load
  tools/            BTF 偏移 JSON、符号表、leak_slide.c
  Cargo.toml / Cargo.lock
  LICENSE / LICENSES/MPL-2.0.txt / NOTICE / README.md
```

## 构建

需要 Android NDK（r25+）与 Rust 的 `aarch64-linux-android` target：

```bash
export NDK=/path/to/android-ndk
export CC_aarch64_linux_android=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang
cargo build --release --target aarch64-linux-android
```

Windows 下可直接跑 `build-android.ps1`（按本机 NDK 路径改环境变量）。产物是单文件 PIE，push 到设备上加执行位即可。

## 七个内核链接键

99235 不猜结构偏移里的地址——profile 里 7 个键全是 kallsyms 绝对符号：

```
trace_event_reg          global_trace        named_triggers
trigger_hist_cmd         init_task           ok_to_free_tracepoints
selinux_state
```

按 `uname -r` 的 build token（`g<12hex>`）精确匹配。结构偏移（hist_trigger_data 2024B、event_file +0xE0、tracepoint 的 static_call_key +0x18 / iterator +0x28 / funcs +0x48）在 6.6 与 6.12 上一致；`task_struct` 的 `real_cred`/`cred` 按 BTF 取对应 KMI 值。

## profile 校验

```bash
./cve99235 --profile profiles/6.6.139-android15-8-g160d27909d27.conf --check
```

release 串不匹配会直接拒跑（避免用错内核的符号地址）。KASLR slide 默认走本项目自建的 `kaslrleak`（UHID 堆/文本指针泄漏，随包 KASLR 定位引擎提供该子命令，原理见 [KASLRLEAK.md](KASLRLEAK.md)），也可用 `CVE99235_SLIDE` 手动覆盖。

## 多模式

`root` / `shell` / `w8` / `avcpatch` / `avcaddr` / `pagecache` / `cmd` 七种分发模式，通过 `CVE99235_MODE` 或命令行选择；`cmd` 模式用 `CVE99235_CMD` 开一个 uid0 shell 窗口。设备侧 `harness/` 脚本封装了常用组合。

## 许可

MPL-2.0；上游版权与致谢见 [NOTICE](../NOTICE)、[THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md)、[ACKNOWLEDGEMENTS.md](../ACKNOWLEDGEMENTS.md)。
