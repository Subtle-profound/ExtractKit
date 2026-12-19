# ek143204 载荷源码（vendored）

来源：https://github.com/AwesomeHyper/CVE-2026-143204 ，GPL-2.0（LICENSE 见该仓库）。
只取编译 `uar` 必需的五个文件；`tools/`、`device/`、`evidence/` 未随包。

| 文件 | 上游字节 | 本地改动 |
|---|---|---|
| `uar.c` | 67,625 | 见下（2 处） |
| `profile.c` / `profile.h` | 18,343 / 5,538 | 未改 |
| `stageb.inc` | 29,923 | 未改 |
| `lateload.inc` | 20,055 | 未改 |

## 本地改动

1. **vivo `module_sect_read` / hooks_defend 门改为运行期开关。** 上游在拿到 uid0 后无条件张望 `phle_kobj_delta`（vivo 6.12.58 的 `module_sect_read` 桩地址差），再对 `module_notify_list` 做 4 个字写。OPPO 系内核没有这个语义，照跑会破坏 `module_notify_list+0x40` 的头。改法：`const int gate_on = g_prof.phle_kobj_delta != 0;` 并给四处使用点加守卫；profile 里 `phle_kobj_delta=0` 即整段跳过。
2. **sys_exit tracepoint 只读探针的守卫** 从「`sym_tracepoint_sys_exit` 非零」改成「`phle_kobj_delta` 非零」。该探针只服务 vivo 诊断，但地址在部分镜像上解析不全，会以 `VERIFY_FAIL tp funcs read` 卡死。

## 重编（字节可复现）

```
D:/dsh tool/android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe \
  --target=aarch64-linux-android33 -O2 -s -static -Wall -Wextra \
  -Wno-unused-parameter -pthread -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -o uar uar.c profile.c
```

产物应为 350,168 B 的静态 ET_EXEC / e_machine=183；sha256 与 `assets/payload/ek143204/uar` 一致（指令见 `payload/PROVENANCE.md` §1）。