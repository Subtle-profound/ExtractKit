# 更新记录

## 9.741
- 标定页：导入 boot 后五条链统一显示 `√该链路可跑` / `×该链路不可跑`（不再带圆点或展示内部成败前缀）；移除下方旧的“可提权 / 可以直接跑”结论。
- 标定页新增 `是否内核强制签名`：解析导入 boot 的完整符号表后按精确符号 `sig_enforce` 是否存在显示 `是` / `否`（不加 √ / ×），未解析显示 `未标定`；原始成败细节仍完整写入解析日志。

## 9.740
- 非 53361 链彻底移除 `EK-53361` 资产/推送/调用：各引擎在自身 uid=0 + Permissive 窗口用原生写原语清 `sig_enforce` 并回读；99235 加入自有 UHID KASLR 泄漏与原生 sigclear，143204/98260/99491 不再依赖外部引擎。
- `ek-loader sigclear --syms` 仅核符号并尝试 sysfs，不再 fork 任意引擎；唯一 finalizer 的 kopatch 提取改用独立 `ek-extractko`（`payload/src/extractko`，三份 Rust 资产均双次离线重建一致）。
- 指纹扩展到六项（新增 loader、extractor），审计/覆盖/溯源/资产手册同步到 9.740；真机未验，98260 一次写前邻字节仍如实登记。

## 9.738
- 去除 APK 内重复的完整符号表：53361 旧 `full-*.ksg` 下发分支删除，独立 gzip 对账基准迁到 `app/src/test/resources/kallsyms`；随包只保留 31 份 `.ksyms`，功能与覆盖不变。

## 9.737
- 31 个内核 token 的共用 `.ksyms` 与对账 `.ksg` 全部更新为完整 kallsyms；装载器 `sigclear` 与 `EK-53361 sigclear` 不再依赖链路 profile；删除无官方 boot 的 g5489049a8442 表项和资产。

## 9.734
- 98260 官方 timer 接入 6.1.157-android14-11-g01d7b7f7ad74（23 个 release）；按 D:/boot 官方 boot 的 BTF 提取偏移重建。
- 清理产品、测试、文档及标定工具中的历史残留与死代码。

## 9.731
- README 增补「标定」「找包」操作说明：输入镜像格式、五链结论含义、产物位置、索引匹配规则与下载失败处理
- 完整还原原版 Kotlin Compose + glass 玻璃界面、底栏与底部面板动效及首次启动免责声明；移除底部 toast 浮层，Rust 实验场景不参与生产界面
- 五链统一为：推所选链文件 → 漏洞提权到 uid=0 且 SELinux Permissive → 唯一 ek_finalize.sh 按所选装载器注册管理器并恢复 enforcing；移除旧后端的注册流程
- EK-98260 使用官方 timer 载荷 ek98260 + ek98260_chain.sh；找包页下载选中后单按钮居中；内置内核表标题跟随所选链路；标签栏入场阴影不再被离屏层裁切
- 成功判据为 /proc/modules 存在管理器模块或本轮命中 ksu ready；资产、文档、审计与 symtool 同步；补充 MIT 许可说明、第三方许可清单与上游致谢

## 9.61
- `fam/*` payload 统一为同一支（含 5.10 的 `req@+16 / alloc@+20` 嗅探修正、`[slab] task_struct objsize` 诊断、pipe 页级 reclaim 覆盖零写阶段）
- payload 自报的 `target:` 行改为按 `device.cfg` 实际值打印（不再硬编码机型名）
- `[lay]` 日志里的 `events/kmem//format` 双斜杠修正
- 9.59：`run98937` 先下发 `device.cfg`，标定器不再用编译期默认锚点；新增 `boot_id` 守卫（同一次开机只成功一次）
- 9.60：标定器日志前缀 `[calib]` → `[98937]`
- 9.52–9.58：彻底移除第三方 98937 后端（`assets/be/`、`assets/poc98937`、`assets/cve98937/profiles/`、`Cve98937Tables.kt`），APK 从 15.2 MB 降到 5.9 MB
- 9.58：标定器 arm 顺序修正 —— `enable_event:kmem:<name>` 必须写 `rss_stat/trigger`，`rss_stat/enable` 只接受数字（此前 `host=0 (EINVAL)` 导致标定一直空转）

## 9.26
- 修 `PayloadCatalog` 与 `assets` 的 sha 不一致（9.25 里 fam/6.1 残留旧值，装机即 `DEPLOY` 中止）
- `[cred]` 选择不再要求 `bytes_req == bytes_alloc`（SLUB 里这两者天生差一次对齐），改为尺寸区间 + 精确尺寸优先
- `task_struct` 偏移不被 cfg 命中时，按 `/proc/slabinfo` 实测 objsize 再扫一遍
- 新增 `PayloadCatalogTest`：catalog ↔ assets ↔ SHA256SUMS 三方一致的编译期校验

## 9.22–9.25
- `enable_events()` 改为扫描 `/events/kmem/` 目录（不同分支的事件名不同，`*_noprof`/`_node` 变体自动命中）
- `[cred] site-hit` 诊断：打印期望站点的总条数与子进程条数
- 6.1 / 5.10 / 5.15 各一支 payload（分支专用，跑错分支会 `[guard] refusing to run`）

## 9.20
- payload 精简为 4 支：`android` / `uid0`（6.6 字面版）/ `fam` 5.10 / `fam` 5.15
- 去掉包内第三方服务的痕迹

## 9.00
- 回到「字面常量 + 页事件等待」的原始链路，6.6.118 上 2 秒拿到 `uid=0`
