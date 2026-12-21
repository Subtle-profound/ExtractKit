# ExtractKit

Android 端「点按即用」的内核提权工具集：环境探测 → 选链 → 部署 payload → 内核适配校验 → 执行 → 结果判定 → 日志落盘。支持多条独立 CVE 提权链、设备端标定、管理器动态注册与玻璃风格 UI。

| 项 | 值 |
| --- | --- |
| 应用 / 包名 | ExtractKit / `com.extractkit.app` |
| minSdk / targetSdk | 31 (Android 12) / 35 |
| ABI | arm64-v8a |
| 当前版本 | 9.696 (versionCode 885) |
| 交付 APK | `D:/deepseek work/ExtractKit-9.696.apk` |
| 源码 / 台账 | `D:/deepseek work/extract-kit` / `D:/deepseek work/EXTRACTKIT-STATE.md` |

> 本项目为本地安全研究与固件鲁棒性评估用途。提权链依赖具体内核 build 的标定常量；未适配内核需先标定（见第 5 节）。

---

## 1. 软件界面

界面为 Compose 玻璃风格（`GlassMainActivity.kt`），无 XML 布局。入口 `com.extractkit.app/.GlassMainActivity`；标定页 `GlassCalibrationActivity`。

**分辨率自适应（9.617+）**：`AdaptiveLayout.kt` 的 `AdaptiveScreen` 读取当前窗口物理像素，以 1264×2800、密度 3.5 为竖屏设计基准（横屏交换宽高），用 `min(宽/基准宽, 高/基准高)` 统一缩放根部 `LocalDensity`，并保留系统 `fontScale`。主页、标定、找包、致谢、免责声明、弹层、toast 的 dp/sp/圆角/描边/动画均按比例计算；容器继续用 `fillMaxWidth`、`weight`、滚动与真实 insets 响应布局。背景装饰性高斯模糊不参与布局尺寸。单测见 `AdaptiveLayoutTest.kt`。

**主页（`GlassMainActivity.kt`，`GlassHome`）**：
- 状态横幅：未就绪 / 进行中 / 已提权 / 失败四态，颜色区分；点横幅走 Shizuku 授权或重连；失败原因常驻，不被刷新覆盖。环境受限（未授权 / 没装 Shizuku）时横幅前多一个三角警示动画（9.688，`WarnGlyph`：三角 wobble 2.8s + 感叹号自上落入回弹，减弱动态时取静态相位）。
- 设备信息卡：设备 / 内核 release / 当前漏洞后端 / 内核适配档（EXACT/FAMILY/UNKNOWN）；点「内核适配」列出全部内置档 + 本机/导入 profile，当前命中打 ★。
- 后端选择（`GlassSheets.kt` `BackendSheet`）：53361 / 99235 / 99491 / 143204 四条链（98260 已于 9.688 下架），标签取 `RunModel.backendOf()`；每条卡片都经 `ChainGate` 判本机可用性，缺 profile 时直接说明去哪补。
- 更换装载器（9.694）：首页「更换装载器」一行显示当前模式（`kopatch → finit_module` / `ksud late-load`），点开 `AlertDialog` 二选一，写入 SharedPreferences `backend.loaderMode`；53361 链在 `post.sh` 里读 `"__LOADER_MODE__"`：`kopatch` 先用 `ek-loader anchor/patch` 修补管理器抽出的 ko 再 `ek-loader load`（finit_module），`lateload` 跳过 ko 修补与直接装载、直接走管理器 `ksud late-load` 阶梯。其余三条链目前只有 late-load。
- 根管理器选择（`ManagerSheet`）：自动识别 KernelSU / SukiSU / KernelSU Next / KowSU，识别不到时只列用户自己装的应用手动指定，结果存 `manager/pkg`。
- 安全模式开关（`SafeToggle`）：开启态小字「加载前临时禁用已有模块并清空 /data/local/tmp」；仅当开启时提权结束才清空**整个** `/data/local/tmp`（含隐藏文件、不只本软件推送的文件；见 `RunModel.cleanupTmpAfterRoot`）。
- 主按钮（`GlassMorphButton`，9.675 恢复 9.671 的按授权互换形态）：每次进入 App、以及从后台回前台都会重探一次 Shizuku —— **没授权时**「开始提权」缩成 56dp 圆钮（图标是小闪电），「日志」摊成图标 + 文字的长胶囊；**已授权时**反过来，左边是「开始提权」长胶囊、右边是日志圆钮。两颗钮互相转换，宽度走带回弹的弹簧（`GlassMotion.swap()`），不会突然换样。**没授权点圆钮不再只抖一下**（9.688，用户 m11905）：直接跳 Shizuku（`getLaunchIntentForPackage`）；没装 Shizuku 退 `market://details?id=`，商店也没有再退 `https://shizuku.rikka.app/`；不会推文件、不会起链。授权回来（`ON_RESUME` 重新 `model.refresh()`）自动换成长胶囊。成功后不再自动拉起管理器（9.673 起，等管理器自己弹或点状态栏）。日志钮打开日志面板（`LogSheet`），面板内「导出日志」给的是落盘全量日志（带时间戳），不是屏幕上过滤后的那几行。
- 长 release 名设备可滚动：主 Column 加 `.verticalScroll(rememberScrollState())` + navigationBars insets（9.556 修）。

**主题与动画**：`EkTheme.kt` 提供 DAY/NIGHT 两套 `EkPalette`，右上角太阳/月亮开关（`ThemeSwitch`），`mix`/`mixCoarse` 逐帧细档，切换为右上角揭示圆铺开。日间背景（`drawVividBackdrop`）为冷色渐变 + 12 秒轮转 + 逐帧飘雪，雪花预烘焙为 72×72 六瓣位图（`snowFlake`），`drawSnow` 每帧 64 次 `drawImage`。夜色层、星空（`NightStars`）、玻璃面/开关（`glassSheet`/`glassKnob`）见 `GlassMainActivity.kt` 与 `GlassMotion.kt`。

**动效与交互要点**：
- 执行中水滴（`MergeDrops.kt`）：深色主题纯白、浅色主题纯黑墨迹，`ang=t*1.3`、`d=24+10*sin(t*2.1)`，离屏 Canvas + `BlurMaskFilter` + `ColorMatrixColorFilter`；系统关闭动画时静态合成 + 2.4s 温和透明度脉冲。
- 分层动效（`GlassMotion.kt`）：按压 140ms、透明 .93，松开用 damping .78 / stiffness 380 弹簧；通用进入 320ms、退出 240ms（ease-out .23,1,.32,1）；状态色 300ms。卡片按索引延迟 56ms、上移 16dp，damping .86 / stiffness 280 弹簧落位；底部按钮组延迟 210ms、从左右 118dp 相向撞入（damping .52 / stiffness 620 欠阻尼弹簧）+ 180ms 快速显形。
- 弹层与引导：底部面板 scrim 淡入 320ms、首帧即 280ms 线性淡出；面板进入 420ms `cubic-bezier(.32,.72,0,1)` + 300ms 淡入，退出 280ms + 240ms 淡出；toast 240ms 弹簧进入 / 200ms 退出。减弱动态模式下只短淡入淡出或直接到位，不位移、不缩放。
- Gooey 标签栏（`glassBar`）：高斯模糊 5dp、饱和度 1.8，外框 0.5dp；滑动胶囊去 1dp 边框与高光，选中格变化时左右缘用不同曲线的前缘/追赶弹簧（280ms / 80ms+500ms），向右/向左反向。
- 统一按压反馈：`Modifier.glassClickable`（`GlassPress.kt`）由状态横幅、设备卡、主按钮、开关、候选行、致谢链接、页签复用，替代 ripple/system indication；`enabled=false` 时不洗灰正文，只有实际按下的表面缩放/变暗。
- 动画期阴影不硬裁：`ShadowSafeLayer.kt` 的 `shadowSafeLayer(48dp)` 按内容四边扩出离屏层，测量仍报告原占位并偏移放回子项；层只在动画/按压期间存在。toast 用紧凑投影并预留在标签栏之上。
- 找包页 `FindMorphSurface` 用一个常驻玻璃节点承载入口与结果卡（标准 `Layout` + pill + result 双子项），避免 `SubcomposeLayout` 捕获首帧动画值导致残影叠字；`shapeMorph()` 620ms、`shapeRadius()` 500ms（25dp→15dp），宽高限制 0..1。

> 动画契约由 `GlassMotionContractTest` 与 JVM release 单测覆盖，release APK 构建通过。当前无在线 Android 设备或模拟器，未在安装包内做真机逐帧目视与帧率测量；已有网页版本的 Edge 像素与交互截图证据。

---

## 2. 提权链路

四条独立链（99235 为例外，是控制流改写链；98260 已于 9.688 下架）。按 `RunModel` 选择后端后由 `ExtractEngine` 执行；143204 先拿 uid0 再把装载交给 `ksu_stage.sh`。

| 后端 | 入口 | 漏洞 / 手法 | 流程内诊断（不是最终成功认证） |
| --- | --- | --- | --- |
| CVE-2026-53361 | `Ek53361.kt` | AF_UNIX GC OOB，__skb_unlink 满宽写 | ko 从已装管理器 `.so` 现场抽（引擎 `extractko`，9.680 起不随包任何 ko，vermagic 主.次 不符即 R10）；bindko / loadko / 动态管理器注册；uid0 + 模块 live + 管理器显示工作 |
| CVE-2026-99235 | `Ek99235.kt` | tracefs hist field_var UAF，写 __static_call_update + prepare_creds → KSU | KSU_LOADED（唯一带 CFI 绕过） |
| CVE-2026-99491 | `WacomBuiltin` + payload | Wacom / ksu_stage 装载 | tracefs 分支判定 |
| CVE-2026-143204 | `Ek143204.kt` | TCP out-of-order-queue UAF（sock 角色转换后浅拷贝 OOO 队列，purge 释放父仍持指针的 skb）→ 32 位减法写改 cred | per-build profile：随包 29 条（2 条上游发布 vivo 6.12.58 `pd2618` / 一加 6.18.21 `pyb110` + 27 条按 `D:/boot` 镜像现场推出的 5.15/6.1/6.6/6.12）；上游 `strcmp` 整串比对 `uname -r`，不做前缀/KMI 放宽，表内没有的内核去「标定」页生成 `files/ek143204/p-<hash>.json`（优先取用）；uar 拿到 uid0 + 满 caps 后交 `ksu_stage.sh` 装模块；uid0 + 模块 live。本机 6.6.118 实测不可行（m11507：637 条过滤器即 `ENOMEM`，Stage A 1/384 usable） |

**统一成功判据（9.651+，9.693 补一条例外）**：所有运行链路的最终判据是 `/proc/modules` 中出现 `kernelsu`/`ksu`/`ksud`。`RunModel.kt` 的 `ksudModuleIsSuccess()` 只在 `LOADED` 时为真；`settleOnModule()` 是各运行分支的共同收尾，无论引擎自报成功或失败都会重读。**9.693（用户 m13945）**：读得到模块列表就一律以它为准（`ABSENT` 仍然算没注册）；**读不到**（`UNKNOWN`，真机上最常见的原因是运行中途 Shizuku binder 掉线，之后每条 exec 都 `rc=-1`）而链自己已经打回 `[+] ksu ready` 时，按链的结论判成功并在日志里注明「模块这次读不到，不等于没注册」。四条链在 ksu 就绪时都打同一串 `[+] ksu ready`（99235/53361/143204 的脚本 + 99491 的载荷），App 侧裁决行也用这一串。

**99235 包装脚本（9.651+）**：`ek99235_chain.sh` 的 `module_live()` 直接检查 `/proc/modules` 的同组模块名；预装模块在 KASLR、harness 之前即可返回 `EK99235_RESULT=OK module_live=1 via=proc_modules already_live=1`。执行后只按模块在否输出 OK/FAIL。

**近期修复轨迹**：
- **9.693**（用户 m13906「增加个成功判定 ksu ready」+ m13945/m13964 两张真机反馈）：① **成功判定** —— 四条链在 ksu 就绪时统一打 `[+] ksu ready`（`ek99235_chain.sh`、`ek53361_chain.sh`、`ek143204_run.sh` 各在 OK 分支加一行；99491 载荷本来就有），App 裁决行同串；`settleOnModule()` 新增 `sawKsuReady()`：`/proc/modules` 读得到时一律以模块列表为准，**读不到**（`UNKNOWN`）而链已报 ready 时按链判成功（真机 99491 日志：`late-load: ksu ready -> rooted`、`late_load=true`，随后 `Shizuku binder went down`，三条 `cat /proc/modules` 全 `rc=-1`，旧逻辑把它写成「无法读取 /proc/modules」的失败）。② **现场崩溃的 99235** —— `mkdir -p $DIR/ksyms && chmod -R 777 $DIR` 会撞上别人 owned 的 `slide` 文件（`chmod: Operation not permitted` ⇒ 整条 rc=1 ⇒ 早退 `EK99235_NO_DIR`，一个字节没推），改成非递归 `chmod 0777 $DIR $DIR/ksyms` + 清理自己那几个文件 + 显式 `test -w` 两目录并打 `EK99235_DIR_OK=1`/`EK99235_DIR_BLOCKED=slide`，探活通过后才推 43 KB 的 `ksu_stage.sh`。③ **导出日志 0 B** —— 日志面板自己 `remember { LogStore(ctx) }` 另起了一个实例，stamp 是「打开面板那一刻」，指向尚未创建的文件，边跑边导就是空文件（只有大退重开走历史文件才有内容）；`LogStore` 改成进程内单例 `LogStore.get(ctx)`，运行与面板共用同一份，导出正文移到 IO 线程读、读空时退回内存/屏幕那几行。读数：`456 tests / 0 failed / 15 skipped`。**三处脚本改动与两处 UI 改动均无真机验证**。
- **9.692**（用户 m13323「依次修复」）：全链路审计（`D:/deepseek work/analysis/ek-chain-audit-20261220/FINAL.md`，四条链「推送 → 执行提权 → 注册管理器」逐步核对）里的 P0/关键 P1 分五批修完。**批 A 参数与引用** —— 99235 的内核号 env 名改成脚本真正读的 `CVE99235_RELEASE`（过渡期两个都发；此前 App 传 `EK99235_RELEASE`，`ek99235_chain.sh:27` 没人读 ⇒ procfs 受限机型恒 `no_kernel_release`）；`ksu_stage.sh` 的 `RUNTO=timeout 4` 真正套到 late-load 阶梯本体（此前只有 REGISTER_ONLY 支用）；143204 的 `crowned` 判据改成只认 `[ksu] manager registered(: | by re-load: )` / `late-load ladder ok=1 winner=[…--package-name` 三条成功标记（原 `grep appid` 会命中失败输出）；`module_live()` 五名口径搬进 `ek143204_run.sh`；三处注释/文档引用的行号、尺寸、已删文件（`ek-core-uid0.c`、`tools/check-env-plumbing.py`、`tools/test-resolve.sh`）全部校正。**批 B 注册真因** —— `ek143204_post.sh` 把 ksu_stage 的 rc 与 why 写进 `POST_DONE=… rc=… why=…`，`run.sh` 读回来（此前一律显示成 timeout）；`ksu_stage.sh` 在「模块在但管理器没重新注册」时 `leave 7` 而不是假成功 `exit 0`；99491 驻留载荷改读该 Mode 的 `persists`（原写死 false ⇒ 满 600 s 被判超时后 TERMINATE 打死持页进程）；`Shell.connect()` 的重连守卫正则从 `pgrep -f 'extract-kit/ek'` 改成四条链实际 cmdline（原正则永不命中，重连时会把所有 live shell 一起 `kill -9`）。**批 C 推送缓存** —— `Shell.probeFiles/ensureFiles` 一条命令拿下目标目录全部文件的 size+sha256+可执行位，只推不一致的；53361/99235/143204 三链的 `rm -rf $DIR` 改成幂等 `mkdir -p`，命中时 1 次往返 0 字节（原先每轮全量重推 1.13 MB / 1.08 MB / 400 KB，9.673 曾主动删掉 sha256 比对）；53361 的符号表目录只保留名字带本 build token 的文件，避免换内核后旧 `.ksyms` 被 post.sh 合并绑错地址。**批 D 143204 注册链** —— `ek143204_post.sh` 以 uid0 现场从 `pm path` 的 `lib/arm64` 里按内容打分挑出 ksud 并 `dumpsys package` 取管理 uid，经 `EXTRACTKIT_KSUD_PATH` / `EXTRACTKIT_MGR_UID` 传给 `ksu_stage.sh`（此前 `ksu.cli` 与 `EXTRACTKIT_KSUD_PATH` 全仓零生产者 ⇒ 打穿后仍卡在找不到 ksud）；`run.sh` 导出 `UAR_MANAGER`（uar 启动即 resolve，缺它必打 `manager resolve failed`）；`ksu_stage.sh` 的 `su -c` 兜底加 `timeout 3`。**批 E 53361 permissive** —— chain.sh 自己设不了 enforcing（uid2000），改在 EXIT trap 里检查「本轮是否把 `ENF` 从非 0 关成 0」并打 `EK53361_ENFORCE_LEFT_PERMISSIVE=1` + 人工修法，App 侧见标记就试一次 `su -c setenforce 1` 并把结果写进结论；另修审计 a53361-P0-2（`post_is_this_run()`，POST_START 的 ts 必须 ≥ 本轮 TS0，否则旧 post.log 会被当成本轮结论）与 P0-3（`post.sh` 里唯一无上限的兜底 `chain2 --attempts 300` 包 `/system/bin/timeout 180`）。读数：`454 tests / 0 failed / 15 skipped`（新增 `permissiveLeftBehindIsReportedAndRecovered`、`postLogIdentityIsBoundToThisRun` 两条）。**脚本改动无真机验证**。
- **9.691**（用户 m12980）：① 143204 卡片说明改成它自己的原理、一行写完 —— 「purge 释放父仍持指针的 skb · 32 位减法写 cred」，不再复用 99235 的「selinux+cred 五写 / 需 tracefs」尾巴（两条链的机制本来不同：99235 是 hist field_var UAF + selinux/cred 五写，143204 是 OOO 队列 purge 后对 cred 的 32 位减法写）；② 「环境受限」横幅的警示三角收窄到不超过标题字高：`WarnGlyph` 的盒子 36×33 dp → 27×23 dp，连描边约 18.9 dp，压在 22.sp 汉字墨迹（约 19–20 dp）之下；wobble / 落入回弹 / 压扁 / 相位 0.70 静态帧不变。
- **9.690**（用户 m12731）：① 143204 卡片说明改成与其他三条同句式的原理一句话（`GlassSheets.kt`），不再写「上游原样 / 仅表内 2 个 release / uid0 后交 ksu_stage」这类实现细节；② 结合 5.x 上游扩适配 —— HAN-Root（`Origins-Eternity/HAN-Root`，Apache-2.0）的 `kernel_params_194.h` 给 5.15.194 写的 `KP_SELINUX_STATE`/`KP_ANON_PIPE_BUF_OPS` 与我们 5.15.194 profile 的 `sym_selinux_state`/`sym_anon_pipe_buf_ops` 逐位相同，且它注明 5.15.180 与 5.15.194 结构布局一致 ⇒ 5.15 族的偏移与 6.x 一样可由镜像现场推：`EkProfileForge.supports143204()` 白名单由 6.6/6.12/6.18 扩到 5.15/6.1/6.6/6.12/6.18；③ 内置表恢复全内核 —— 从 `d34af56` 取回 28 份本机生成 profile，删掉与上游 `pd2618` 同一 release 的那份（避免同内核两份不同 `phle_kobj_delta`），`Ek143204Table` 29 条（`upstreamCount()=2` / `generatedCount()=27`），`tested` 全 false；`Ek143204Test` 的份数/来源/phle/资产总量四处旧断言随之改写。
- **9.688**（用户 m11708 / m11905）：① 整条 98260 链下架 —— 删 `payload/ek98260`(496,336 B)、`payload/src/ek-core-uid0.c`、`payload/src/ek98260-6.12/`、`docs/98260-flow.md`、`ChainKind.UID0`、`ExtractEngine.deploy()`，`PayloadCatalog` 只剩 `Payloads.WACOM`（6.1/6.6/6.12 同一份 131,776 B）；② 143204 还原上游参数 —— `uar` 换回上游 67,625 B 源码编出的 350,104 B（仅保留 `lateload.inc` 的 `UAR_POST_SH` 集成），9.683–9.687 的门禁取证/辅助对/热过滤器插桩全撤，profile 只留上游 2 条（28 份本机镜像 profile 删除）；③ 标定解析器适配四条链 —— `EkProfileForge.structure143204()/geometry143204()/forge143204()` 按 BTF + kallsyms 现场生成 42 键 JSON，存 `Ek143204Store`（`files/ek143204/p-<hash16>.json`），标定页新增「链路可用性」四行卡逐链报 ✓/缺什么，配置解析器不再被 98260 遗产的 call site 当硬门槛；④ 找包页双胶囊（左「下载全量包」`HonorOtaDownloader.fetchFull` + `FullOtaRunner`，右「下载 boot.img」）；⑤ 未授权点「开始提权」直接跳 Shizuku（退商店再退官网）；⑥ 环境受限横幅加三角警示动画（`WarnGlyph`）。
- 143204（9.687）：22:11 真机读数推翻了 9.686 的两处前提：optmem 上限档自身就 `ENOMEM`（第二道检查是 `sk_omem_alloc + fsize >= optmem_max`，严格小于 ⇒ 2549 而非 2550），候选表第三项误写 2/2 导致 1/2 档从未被尝试；更要紧的是 850 条（6.8 KB）也 ENOMEM ⇒ 真天花板是 `RLIMIT_MEMLOCK`（64 KiB 软硬）下 **每轮两个** prog 的计费。改为 `probe_pair()` 成对挂载探测、冷却 1500 ms 重试、命中后再冷却再进横扫；`build_hot_filter` 拒绝与全灭都显式打日志。判定与时序未改。
- 143204（9.686）：9.685 的自适应选长仍只挑到 512 条 —— 阶梯里每个失败档都会先向 `RLIMIT_MEMLOCK` 计入再经 RCU 释放，把后面的探测挤死。反查 `__sk_attach_prog` 确认真闸是 `net.core.optmem_max`（`fsize = len*8 + 80`，本机 20480 ⇒ 上限 2550 条，与「2048 成 / 2560 败」逐位吻合，4096 永远挂不上）。改为 `probe_env()` 按 `optmem_max` 算上限只探一次（`filter_cap=`）、`pick_hot_insns()` 只从上限派生候选并留 RCU 冷却；新增 `[*] leak schedule:` 与 `usable=` 计数。判定与时序未改。
- 143204（9.685）：Stage A 的热过滤器原来写死 4096 条，真机 4K 条 attach `ENOMEM(12)`（`memlock` 软上限 64 KiB，2K 条可挂）。改成 `build_hot_filter(total)` 参数化 + `pick_hot_insns()` 用真实指令形态逐档试（4096→512，`UAR_FILTER_INSNS` 可强制），全失败打 `FILTER_FAIL` 早收尾；`probe_env()` 先抬 `RLIMIT_MEMLOCK` 到硬上限、阶梯扩到 9 档、`read_long_file()` 改 `long`、补 cgroup v1 `/dev/memcg` 用量。判定与时序未改。
- 143204（9.684）：Stage A 在 6.6.118 上 384 组全部停在建连（`leak aux pair: Out of memory`）。uar 加 `probe_env()` 自检（`[*] probe af_inet=/filter1=/filter4096=`、`[*] filter ladder: 64= 512= 2048= 4096=`、limits / cgroup 内存）与逐调用 step 标签，辅助对连续 16 次失败即结束横扫；`run.sh` 把这类失败标成 `why=aux_pair_unavailable`。仍不改任何判定与时序。
- 143204（9.683）：uar 加门禁取证与横扫摘要（`[!] gate …` / `leak sweep exhausted`），run.sh 边跑边转 `[uar] ` 日志并在见到 `LEAK_FAIL`/`WRITE_FAIL` 等永久失败标记时立刻收尾（`why=leak_fail`），不再空等 1740s。
- 143204（9.682）：新增第五条链。profile 由 `D:/boot` 36 份镜像离线生成（28 支持 / 2 张 5.4.295-qgki 无 BTF 不支持），全部 `verified=0`；uar 只负责拿到 uid0，KSU 装载交 `ksu_stage.sh`（`UAR_POST_SH` 钩子）。**9.688 收口**：28 份本机生成 profile 与全部插桩下架，随包只留上游 2 条，`uar` 还原成上游字节。
- 99235：补齐 Android uname 回退并显式传 kernel release（9.660，2026-12-17）；改为运行时 profile 驱动 57 个结构偏移，不再把 6.12 g142 布局套到其它内核。
- 98260 g142：补齐 init_cred 映射（9.659）、残留未解析符号定位（9.658）、6.12.58 内置符号表校正（9.657）、迁出 6.12 族字节与模块落盘权限修复（9.655）。**9.688 已整体下架**。
- 98260 adaptive：扩展配置头解析修复（9.656）。**9.688 已整体下架**。
- 全链内核自适应与失效封闭（9.653）；四链可靠性与开箱判据（9.644）；跨链复核（9.650）。

> 逐步原理见 `docs/提权流程.md` 与各 `docs/chain-*.md`。历史链 CVE-2026-99490 / 98937 / 99491 tracefs raw 已删除（2026-12-18）；全符号表改为 `assets/symlib/kallsyms/` 一份共用；每条链的上游源码在 `upstream/` 里逐文件对照。

---

## 3. GitHub 部分

**发布仓（本项目维护）**：`Subtle-profound/CVE-2026-99235` 为 99235 独立发布仓，三段式（engine / payload / docs），含 `CHAIN-PRINCIPLES.md` 与 `ADAPTATIONS.md`；本地工作副本 `D:/deepseek work/_cve99235_publish`，PAT 只存本地 `.git/config`。

**上游参考源码（仓内就有）**：`upstream/` 是五棵上游仓库的原样快照，2026-12-18 取用，169 个文件约 2.5 MB，
逐文件由 `upstream/VENDOR.sha256` 钉住（`python tools/gen-upstream-sums.py` 校验）。
索引与「我们的文件 ← 上游文件」逐条映射见 `upstream/README.md`，每棵树的来源 / 许可 / 指纹见 `upstream/<tree>/VENDOR.md`。

| 仓内快照 | 上游 | 许可 |
|---|---|---|
| `upstream/woshigenm-53361/` | woshigenm · CVE-2026-53361 | MPL-2.0 |
| `upstream/aoki-53361/` | Aoki-Shinshi · CVE-2026-53361（harness 壳的来源） | GPL-2.0-only |
| `upstream/aoki-99235/` | Aoki-Shinshi · CVE-2026-99235 | MPL-2.0 |
| `upstream/woshigenm-98260/` | woshigenm · CVE-2026-98260（MIT，HEAD `8c0a63f`）—— 9.688 下架对应链，仅留血统 | MIT |
| `upstream/fanxiaochao-99491/` | FANXIAOCHAO · CVE-2026-99491 | GPL-2.0 |

盘上还有几份**入不了仓**的副本（体积大或与随包二进制不同代，只作排查用）：`D:/deepseek work/refdata/`、
`D:/deepseek work/CVE-2026-53361-g142-root-kit/`、`D:/deepseek work/CVE-2026-99491-5.15.194-adapt/`（另一代，不能当审计源码）。
图标引擎：`TuDouPn/LiquidGlass-Vue`（MIT，源自 bilalgursen/liquid）。

> PAT / token 与 remote 只存本地 `.git/config`，不写入 README。外网访问需本机代理 `http://127.0.0.1:7897`。

---

## 4. 标定

目的：给未收录内核算出各自 payload 需要的符号地址与结构偏移，使其可跑；一次导入同时为四条链（53361 / 99235 / 99491 / 143204）算参数，并逐条报告这台内核到底能用哪条。

**App 内标定页（`CalibrationModel.kt` / `GlassCalibrationScreen`）**：导入 boot.img → `BootImage.kt` 切出 kernel Image（支持 v0~v4，内置 BTF 抽取）→ `Lz4.kt`/`ZstdChunks.kt` 解压缩段 → `KallsymsFinder.kt` 还原 kallsyms → `Btf.kt` 读结构偏移 → `EkProfileForge.kt` 四条链各自的生成器（99235 `structure99235` / 53361 `dynAnchors` / 99491 `buildWacomProfile` / 143204 `structure143204` + `geometry143204` + `forge143204`）。页面底部「链路可用性」卡逐行给出 ●/○ 与结论，四条都没拿到参数才算标定失败。

**bootstrap：首次怎么从 boot 得到可用常量**：取同机型同版本固件的 boot.img；App 标定页导入后自动解析 kallsyms + BTF。call site 这类代码布局常量（形如 `_RET_IP_ & 0x1fffff`）BTF/kallsyms 拿不到，靠反汇编 `bl kmem_cache_alloc*` 的返址低 21 位推算 —— 9.688 起这条链只服务历史 device.cfg，找不到调用点不再阻断其它四链的标定。

**profile 格式**：① 本机 profile 为 `key=value` 行，存 `files/profiles/<release>.profile`（约 1 KB），可分享给同内核设备，格式见 `ProfileStore.kt`；② 143204 用上游 JSON（42 键 = 4 字符串 + 5 个 `sym_*` + 31 个布局/几何数值），标定页现场生成的存 `files/ek143204/p-<sha256(release) 前 16>.json`，`Ek143204Store` 读回时要求 `release` 字段与 `uname -r` 全串相等，运行期优先于随包的上游两条；③ 运行时 cfg 为 "EXKCFG01" | u32 count | 38×u64 | 5×u32(ev id)（小端），由 `ConfigGen.emitCfgBlob()` 生成 —— 这份只服务已下架的 98260 链，9.688 起不再作为任何链的门槛。

**已知边界**：5.15（PGT-AN10）这类内核结构不匹配，不支持；压缩内核（legacy lz4 / gzip / zstd 分块）走 `Lz4.kt`/`ZstdChunks.kt`；sparse boot（`0xED26FF3A`）已内置展开，直接导入即可；init_boot 无 kernel 段会明确提示改用 boot.img。

---

## 5. 环境自检

**Shizuku 链路**：客户端三件套在 `AndroidManifest.xml`（`moe.shizuku.manager.permission.API_V23` + `ShizukuProvider` + UserService）。首次使用需启动 Shizuku 并授权；App 在 shell(uid 2000, `u:r:shell:s0`) 上下文里执行 payload。

**自检入口**：`ManagerAudit.kt` 对每个已装管理器跑 `ksu_stage.sh` 的解析分支（`EXTRACTKIT_DRYRUN=1`，只解析不落盘），提前暴露会用哪个 ksud、是否借用别家。曾经的 `EnvProbe.kt` 一键环境自检（slab / profile / tracefs 报告）已随入口按钮删除而整组移除（2026-12-18，无调用方）。

**构建**：
```powershell
cd "D:/deepseek work/extract-kit"
.\gradlew.bat assembleRelease --no-daemon
# APK: app/build/outputs/apk/release/ → 复制为 D:/deepseek work/ExtractKit-<ver>.apk
```
- 版本写在 `app/build.gradle.kts`（UTF-8，含中文注释）：`versionCode` / `versionName`。
- 打包前若改了 `assets/payload/**`，必须同时更新两份清单 `assets/SHA256SUMS.txt` 与 `assets/payload/SHA256SUMS.txt`（`tools/gen-sums.py` 默认校验，`--write` 才重写）。
- Kotlin 源多为 CRLF；整块编辑失配时逐行改。

**设备**：adb 在 `C:/Users/Admin/Documents/deepseek-harness/default-workspace/fish-apk/dl/platform-tools/adb.exe`；本机 HONOR PPG-AN00，内核 `6.6.118-android15-8-g554929766a0d-...4k`，`kptr_restrict=2`。

---

## 6. 目录结构（精简）

```
extract-kit/
├── app/src/main/
│   ├── kotlin/com/extractkit/app/
│   │   ├── GlassMainActivity.kt / GlassSheets.kt / GlassCalibration.kt / EkTheme.kt   # UI
│   │   ├── RunModel.kt / ExtractEngine.kt / Shell.kt / ExtractUserService.kt         # 执行引擎
│   │   ├── Ek53361.kt / Ek143204.kt / Ek99235.kt / EkCalib.kt / KallsymsFinder.kt      # 链
│   │   ├── BootImage.kt / Ek143204Table.kt / Ek53361Table.kt                          # 解析与内置表
│   │   ├── CalibrationModel.kt / ConfigGen.kt / EkProfileForge.kt / EkSymsStore.kt   # 标定
│   │   └── Manager*.kt / Verdict.kt / *Table.kt / PayloadCatalog.kt                # 自检/判定/清单
│   ├── assets/payload/        # ek53361 / ek143204 / ek99235 / ek99491tracefs / SHA256SUMS
│   ├── assets/symlib/         # 全内核 kallsyms（各链共用）+ linux_kernel_index.tsv
│   ├── assets/stage/          # ksu_stage.sh（唯一源，payload/src/ksu_stage.h 由它生成）
│   ├── res/drawable-nodpi/    # ic_ek_background.png / ic_ek_foreground.png（图标）
│   └── AndroidManifest.xml    # Shizuku provider/service + FileProvider
├── app/src/test/              # JVM 单测（kotlin/ 为有效源码，java/ 为历史残留）
├── docs/                      # 提权流程.md + chain-*.md + screens/
├── payload/                   # C 源码与工具脚本（src/、tools/）
├── ui-rust/                   # Rust UI 桥接 JNI 库
├── glass/                     # 玻璃组件模块
├── upstream/                  # 五棵上游源码快照（只读，映射表见 upstream/README.md）
├── tools/                     # 编译/标定/一致性检查脚本（gen-sums / gen-upstream-sums / gen-ksu-stage / check-artifacts / build-payload）
└── app/build.gradle.kts       # 版本与依赖配置（UTF-8）
```

完整版本轨迹与逐版改动见 `D:/deepseek work/EXTRACTKIT-STATE.md`（权威台账）与 `EXTRACTKIT-sec<ver>.md`。

## 9.696 (versionCode 885)

- 99491 引擎改为「payload 只做到 uid=0 + permissive 窗口」，通过 `EK_FINALIZE_SH` 调用统一的 `ek_finalize.sh`：装载器选择（`kopatch` → `ek-loader patch --no-enforce` + `finit_module`；`lateload` → `ksud late-load`）对 53361 / 99235 / 143204 / 99491 四条链全部生效，最后注册管理器并回写 `enforce=1`。
- 99491 引擎源码入仓 `payload/src/ek99491/`（取自 fanxiaochao/CVE-2026-99491，GPL-2.0；仅新增 `EK_FINALIZE_SH` 交接分支），用 NDK r30 clang 重新编译、strip 后 129,176 B。
- 98260 / 99490 的 M6Forge 逆向报告见 `D:/deepseek work/analysis/m6forge-20261220/re/`（`escal-98260.md`、`escal-99490.md`、`CHAIN-DIFF-5.md`）；App 内接入尚未完成。
- 删除主源码与脚本中 270 条旧版本号前缀注释。
