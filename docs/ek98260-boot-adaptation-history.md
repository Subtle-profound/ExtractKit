> 历史记录：以下为 99490/静态 98260 尚在时的旧设计，9.724 已删除白名单/静态路由/99490，当前实现见 README 与 CHAIN-AUDIT。

# 98260 / 99490 全 boot 适配与装载器可换性逆向报告

> 子任务：用户需求第 4 条。基线：9.701 之前两链内置表只显示 6.1.157 的 g84 / g7db / geea 三个内核。本文记录逐 boot 逆向证据、源码改动、装载器结论与验证结果。

## 1. 探查方法

- 只读枚举 `D:/boot/` 根目录与 `D:/boot/firmware_boot/` 下全部镜像；用 `C:/Python315/python.exe tools/find-kallsyms.py <boot.img> -o _ks_probe.txt` 逐个解出 kallsyms 与 `relative_base`。
- 批量脚本 `tools/_probe_all_boots.py` 汇总：统计 98260 所需 5 符号（selinux_state/root_user/init_user_ns/init_groups/init_ucounts）与 3 组 BL 锚点（do_timer_create/prepare_creds/copy_process + kmem_cache_alloc 族），以及 99490 所需 8 个导出型符号（uhid_hid_driver/uhid_hid_start/uhid_raw_request/hid_open_report/selinux_state/wacom_udev_list_lock/wacom_driver/uhid_device_add_worker）。结果见 `_probe_all_out.txt`（37 行）。
- 所有 OK 行 `miss98260=0()`、`miss99490=0()`、`alloc=1~2`，表明两链生成器所需符号齐全。临时探针脚本与原始输出在汇总入本报告后已清理。

## 2. 逐 boot 适配结论

### 2.1 可生成 profile（kallsyms 完备）

| 家族 | release / build | 98260 | 99490 | 证据 |
|---|---|---|---|---|
| 5.15 | 5.15.194-android13-8-gd1cdcc28f0f7（含 --dup2）、5.15.197-g6cd3806ca286-dirty | ✓（算法与布局无关，探针符号齐全，已纳入家族门） | ○ 暂不放行 | nsym≈19万，miss98260=0；99490 的 hid_req/data_req/wacomReq 依 KernelLayout，5.15 布局不同，需真机验证 |
| 6.1.128 | g52c266270871、gdb3dc12cc397 | ✓ | ✓ | miss=0，alloc=2 |
| 6.1.157 | g08de1e2b38ba、g17aaa32c57d4、g2646292297b1（含 --84de5b00）、g3306a328b7be、g8ad5c88ab453、gaaa383620ebf、gce4c681b9fb2、gce4e205aeafb、maybe-dirty | ✓（9 个 build） | ✓ | 同上；均为 6.1 android14 GKI |
| 6.1.157 | geea2a15bc40e | ✗ 漏洞已修（禁火） | ✓（随包 99490-geea profile） | supported98260=✗；profileFor(EK98260)=null |
| 6.6.118 | g0908354dac1b-ab16143355、ga812a1946391-abogki576098434、gf17133276a57-abogki518694926 | ✓ | ✓ | base=0xffffffc080000000，miss=0，alloc=2 |
| 6.6.139 | g160d27909d27-abogki586174352 | ✓ | ✓ | 同上 |
| 6.6.30 | g1717db422626-abogki388572729 | ✓ | ✓ | 同上 |
| 6.6.89 | g082e5a98dac1-abogki463734347 | ✓ | ✓ | 同上 |
| 6.12.58 | g142ddad31e60-abogki576095858、firmware_boot 内 g42fcf008ff5c-abogki504518581（×2） | ✓ | ✓ | base=0xffffffc080000000，miss=0，alloc=2 |
| 6.12.81 | g890797cbdad4-abogki586174351 | ✓ | ✓ | 同上 |

去重后 **23 个 kallsyms 完备内核**（5.15 ×2、6.1.x 12、6.6.x 6、6.12.x 3；含 geea）：98260 可覆盖 22 个（除 geea 漏洞已修，含 5.15 ×2）；99490 可覆盖 21 个（6.x 全部，5.15 ×2 因布局常数未放行）。按镜像文件计，探测脚本 32 行 OK：98260 放行 31 行（geea 1 行禁火），99490 放行 29 行（剔除 5.15 的 3 行）。所有生成均来自本机 kallsyms + BL 返址现算，未塞假数据。

### 2.2 不能适配

| 镜像 | 原因 |
|---|---|
| 6.12.58-gdf8d34cadbf7-abogki584560711-4k | kallsyms 解析失败：`没有 markers 特征，可能不是 BASE_RELATIVE 布局`（raw/非常规封装或压缩内核），无法取得符号与 BL 锚点 |
| 6.12.69-g5fd39602326e-ab16372235-4k | 同上 |
| 6.6.118-g893e848657cc-4k | 同上 |
| 6.6.30-ge59d9bc7b81b-4k | 同上 |
| firmware_boot/6.6.118-g554929766a0d-abogki544555896-4k--lz4 | 同上（lz4 压缩内核） |
| firmware_boot/5.4.295-qgki-g0fb2656b2b50（×2） | MANIFEST 标注无 BTF/无偏移，kallsyms 不可用；且 5.4 不在 KernelLayout 家族内 |
| 6.1.157-geea2a15bc40e（仅 98260） | 该 build 漏洞已修复，supported98260=✗，开火会被内核拦截 |

## 3. 源码改动（widening family 识别）

- `app/src/main/kotlin/com/extractkit/app/M6Calib.kt:88-104`：新增 `is98260Fixed(release)`、`adaptableKernel(release)`（6.1/6.6/6.12 + 5.15，因 98260 算法只依赖符号+BL）与 `adaptable99490(release)`（仅 6.x，布局常数依赖 KernelLayout）；`supported98260` 改为三态（✗已修复 / △可动态生成 / ○需标定）。
- `app/src/main/kotlin/com/extractkit/app/M6Runner.kt:47-83`：`profileFor` 由“只认随包 3 套”改为“bundled 优先 + 家族放行”：对两链按家族返回通用模板名（99490 额外过 `adaptable99490`）；新增链守卫修掉 EK53361 误放行；98260 固定 build 返回 null。
- `app/src/main/kotlin/com/extractkit/app/M6Runner.kt:120-144`：`run()` 在 M6ProfileStore 无 profile 但 EkSymsStore 本机符号表在时，现生成并保存 profile（自愈）。原 `save(ctx,kind,kernel,generatedProfile!!)` 传 ByteArray 的编译错误改为传 `gen.first!!`（String）。
- `app/src/test/kotlin/com/extractkit/app/M6RunnerTest.kt:22-30`：99490 的 6.6.118 / 6.12.58 从 assertNull 改为 assertEquals("99490.profile")；新增 98260 5.15 放行 / 99490 5.15 仍拒；5.4.295-qgki 保持 assertNull。
- `app/src/test/kotlin/com/extractkit/app/M6BootAdaptTest.kt`（新增）：覆盖 11 条 6.x release + 5.15 的家族识别、两链 profileFor 分家族返回、98260 仅 geea 锁死、两链 route 脚本装载器开关证据。

## 4. 装载器可换性逆向结论（逐链）

### 99490：不可更换（维持 kopatch 硬门）

- `app/src/main/assets/payload/m6/scripts/route99490.sh`：`LMODE=${EXTRACTKIT_LOADER:-kopatch}`，`if [ "$LMODE" != "kopatch" ]; then fail lateload_unsupported`；主 KO 的装载与漏洞写原语耦合在 `credload`（caps race → 2 个 AVC node → `finit_module`/`init_module` 装入主 KO + ksuhook + ksud），不能拆成 ksud late-load。第 6 步的 `DYN_LATE_LOAD=1` 发生在主 KO 已装入之后，不能替代装机。
- `SIG_ENFORCE_LINK=0xffffffc00a5a01a0` 为 g84 固定值，profile 无该键，跨内核需重算（另案）。
- `M6Runner.run()` 有 `EK_M6_LATELOAD_COUPLED` 硬门。
- **解锁条件**：上游把 credload 拆出独立 `finit_module` 装载步骤，或提供 rootd/dynload 式分离路径。在此之前不应放开 99490 的 lateload UI。

### 98260：可更换（两条路径均已实现）

- `route98260.sh`：`LMODE=${EXTRACTKIT_LOADER:-kopatch}`；kopatch 分支经 `dynload`/rootd 装载 patched KO；lateload 分支写 `rootfin.sh` 调 `ek_finalize.sh`（ksud late-load，成功只看 mod_live kernelsu）。两条分支并存。
- `route98260-dyn.sh`：上游 `cve98260.c` 读 `CVE98260_PROFILE` 现算 slide，链内 `ko_patch_cli` + `finit_module` + `ksu_su_cmd` + `root_stage` 完成装载。
- EXP 按 release 选 `exploit-98260-g7db`（g7db56fb8f741）或 `exploit-98260`；geea2a15bc40e 明确 `kernel_fixed` 禁火。
- **解锁条件**：UI 放开 loaderMode，并确保 `ksu_stage.sh` / `ek_finalize.sh` 下发（ManagerAudit.deploy 已下发）。

## 5. 验证

- `:app:testDebugUnitTest`（offline，detached spawn）：472 tests，1 failed，15 skipped。唯一失败 `FindSurfaceMorphTest.kt:85`（lead 并发改动文件，非本任务范围）：断言 `targetValue = if (reveal && visible && !exiting) 1f else 0f`，而 KitTabs.kt:540 现为 `... && !exiting && !collapse) 1f else 0f`。已通知 lead 同步测试字符串。
- 本任务测试全绿：`M6BootAdaptTest` 4/4、`M6RunnerTest` 2/2、`M6CalibTest` 全过；`compileDebugKotlin` 通过。
- 未提交 git、未出 APK、未改 versionCode；未改 KitTabs.kt / GlassMainActivity.kt / CalibrationModel.kt。
