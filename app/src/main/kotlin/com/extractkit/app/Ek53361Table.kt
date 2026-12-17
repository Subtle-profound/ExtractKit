package com.extractkit.app

/**
 * EK-53361 的内置内核表。
 *
 * 53361 是「按内核编出来的一串绝对地址」链：CFI worker 入口、selinux_state、prepare_creds
 * 的调用点、core_pattern 后面的目标槽、sk_buff/cred 的字段偏移……换一颗内核就全废，
 * 所以只能一个内核一条 profile，按 uname -r 里的 build token 精确匹配。
 *
 * 9.498（用户 m16189「把我导入了 boot 的内核加入内置表 就行了 跑不通的去掉」）：
 * - 只留 ko 所在 KMI（6.6）的条目。管理器 .so 里抽出来的 ko 是 6.6.127 编的，
 *   装进 6.1/6.12 缺 3～15 个导入符号（finit_module 直接 ENOENT），属「跑不通」，
 *   这次全部删掉（6.1 五条 + 6.12 六条），连同它们的 profile/ksyms 资产。
 * - 新加两条由 boot 镜像的 kallsyms 按公式生成、bindko 271/271 全绑得上的：
 *   [m16189] g0908354dac1b（6.6.118，D:/…/boot (3).img）与
 *   g082e5a98dac1（6.6.89，D:/fw135/boot.img）。
 *   公式（在 6.6.118-g5549 与 6.1.157-g19a49 两颗上逐字段验过偏移一致）：
 *   worker_cfi_link = kallsyms[uhid_device_add_worker] + w（6.6 系 w=0）
 *   selinux_link    = kallsyms[selinux_state]
 *   cred_alloc_link = kallsyms[prepare_creds] + 0x20
 *   skbdata_link    = kallsyms[sock_alloc_send_pskb] + 0x78
 *   target_link     = kallsyms[core_pattern] + 0xf4
 *   结构偏移按 6.6.118 家族继承（同 KMI），*_site_low21 沿用 wildcard=0。
 *   这两条**尚未真机验证**（手上没有对应机型），但 bindko 这一关是实测过的。
 *
 * 9.501（用户 m16427「试一下 最好5.15 6.1 6.6 6.12都完善」）：
 * - 当时随包带 per-KMI ko（{6.1,6.6,6.12}.ko，从 SukiSU Nova 35102 的 so 里抽），按 uname -r 的 KMI 优先用同 KMI 那颗。
 *   9.511（用户 m18569）已整包删除：KMI 只看主.次（6.6.118 与 6.6.127 同属 6.6），GKI 同 KMI 内 ABI 稳定，
 *   直接用管理器 .so 里那颗；留着随包 ko 只会把内核完整版本冻结在旧 commit。
 * - 恢复 6.1 一条 g19a495a97bff（profile 与上游 cve53361-g19a495a97bff 逐字段一致，
 *   结构偏移用上游 6.1 值），新增 6.12 一条 gdf8d34cadbf7（vivo V2505A，结构偏移用上游
 *   6.12 默认 profile 的 g142 值；worker 的 w 未知 ⇒ 主值 +0x288、alt 存 +0，链内再试 ±0xb30）。
 * - 两条都用各自 KMI 的 ko 的未定义导入表复核：6.1 → 261/261 miss=0；6.12 → 259/259 miss=0。
 * 5.15 仍不在表内：Nova 的 5.15.202 ko 缺 __ubsan_handle_cfi_check_fail_abort 的别名，
 *   且 5.15.194 的 cred 站点解不出（credSiteLow21=0），profile 立不起来。
 *
 * 9.503（用户 m16888「跑不通的从表里删掉 有机会跑通的尽量优化跑通」/ m16901「再确认标定过的都能跑 53361」）：
 * - 删 g893e848657cc / gf17133276a57：这两条既没有随包 ksyms、也没有全量 .ksg，ko 的 259 个
 *   未定义导入一个都绑不上 → bindko 不进场 → loadko 直接 ENOENT，纯占位。
 * - worker_cfi_link 的上游 +0x288 是错的：本机字节核过三颗镜像的 uhid_device_add_worker 入口
 *   都是 paciasp+stp 序言，+0x288 落在函数体中间（6.12.58 0xffffffc080e997d0、6.1.157
 *   0xffffffc008e9d154），故 w=0、alt 归零；ga812a 的两个 wildcard（cred/skb）收敛成实测值。
 * - 精简表按随包 ko 的 UND 精确重生成（6.6 → 259 名，原 271 名是 9.498 继承来的冗余）。
 * - 表外内核不再一刀切拒跑：只要本机标定过（EkSymsStore 有表）且 KMI 有随包模板，
 *   就由 [Ek53361Gen] 用本机符号表现场生成 profile（6.1/6.6/6.12 三套结构偏移）。
 *
 * 9.504（用户 m17398 给了 `Downloads\boot (5).img` 与 `Downloads\boot_a`）：
 * - 两颗内核都已在表内，本次核对为同一份内核，不是新 build：
 *   boot (5).img 的 kernel 段 sha256 1073400e04a4… 与 9.498 收录的 boot (3).img 逐字节相同
 *   （release 同为 6.6.118-android15-8-g0908354dac1b-ab16143355-4k）；
 *   boot_a 的 kernel 段 sha256 d12938d9ccb5… 正是 6.1.157-android14-11-g19a495a97bff
 *   （ConfigGen 里 MTN-AN00 那条 Known 的摘要就是它）。
 * - 逐地址核过：两条 profile 的 worker_cfi_link 落点都是 paciasp+stp 序言
 *   （6.6 → 0xffffffc080c2ffc8、6.1 → 0xffffffc008e9d154），selinux/cred/skb/target 均在
 *   image_size 之外的数据段，与 kallsyms 地址一致。
 * - 仅修 g0908354dac1b 的 release 串补回 `-ab16143355-4k`（此前缺后缀，面板显示短了）。
 *
 * 9.507（用户 m17744「1 2 4一并修复」的 4）：收录 6.1.157-android14-11-g8ad5c88ab453
 * （来源 `Downloads\boot (4).img`，kernel 段 39,578,112 B、sha256 9652854d1caa7f9b…）。
 * - 这颗内核 backport 了 `kallsyms_seqs_of_names`（3 字节 × num_syms 夹在 markers 与 token 表之间），
 *   [tools/find-kallsyms.py] 原来按「markers 后 8 对齐就是 token 表」解析会整体错位（解出 msspa/trspa
 *   这种乱名）。已改成：markers 后先试 3*k 跳过 seqs 表，token 表基址用 token_index 反解，offsets/
 *   relative_base 支持双布局。解出 markers@0x1492f90 / tokens@0x14e19a0 / index@0x14e1d28 /
 *   offsets@0x12bf460 / names@0x1327920、num_syms=106796、relative_base=0xffffffc008000000，
 *   地址单调 106795/106795、名称异常 0。
 * - 五个链接按公式取值并经字节复核：worker 0xffffffc008e9dfb0（paciasp+stp 序言，前一条 b86001b6）、
 *   selinux 0xffffffc00a6fde40、cred_alloc 0xffffffc00808de68（prepare_creds+0x20，落在 bl 的返址
 *   mov x19,x0 上）、skbdata 0xffffffc00812cb20（sock_alloc_send_pskb+0x78，mov x21,x0）、
 *   target 0xffffffc00a4932a4（coredump_sysctls+0x6c）。
 * - 结构偏移用 BTF 复核（新工具 tools/btf-members.py）：cred 0xb0 → uid 0x4/euid 0x14/fsuid 0x1c/
 *   cap_effective 0x38/security 0x78；sk_buff 0xf8 → head 0xd8/data 0xe0/users 0xec；
 *   uhid_device 0x2430 → waitq 0x1170（profile 记 +8 的 list_head）worker 0x2400。
 *   与随包 wacom json `6.1.157-…-g8ad5c88ab453.json` 的 sym_uhid_worker / sym_selinux_state 逐字一致。
 * - 随包 6.1.ko 的 261 个 UND 在本表 261/261 全命中（名集合与 g19a495a97bff 那条完全相同），
 *   故 bindMiss=0；仍无对应机型，tested 保持 false。
 *
 * 9.509（用户 m18302「然后有没有可以并入的内核版本」）：
 * - 并入 6.1 两条 g12ec16899c1d / gaaa383620ebf（来源 LingRoot 2.4.0-beta.12 的
 *   assets/53361/cve53361-*.profile）。判据是「同布局」而不是「同机型」：
 *   g12ec 的五处链接（worker/selinux/cred/skb/target）与我们 g8ad5c88ab453 逐字节全等，
 *   它随包的 348 名符号表与我们那 261 名 **261/261 地址相同**（_cmp_syms.py 输出
 *   common 261 / same 261 / only-ours 0）⇒ 同一份内核布局，直接复用 g8ad5 的 ksyms 与
 *   BTF 结构偏移（cred 0xb0：uid 0x4/fsuid 0x1c/caps 0x38；sk_buff 0xf8；uhid 0x2430）。
 *   gaaa 只是 worker 主值不同（0xe9e768，另一颗镜像 0xe9dce0 作 alt），其余四个链接同 g8ad5。
 * - 这两条 profile 额外带 sig_enforce_link=0xffffffc00a45dc60（LingRoot 给 6.1 四条
 *   全部同一值）；只有带锚点的条目，post.sh 才会在 sig_enforce=1 且参数只读时用
 *   EK-53361-SIG（LingRoot 的 exp53361）把变量清零。g19a495a97bff 也补上了该锚点。
 *   6.6/6.12 不加：LingRoot 给 g554929766a0d 的同一数值明显是从 6.1 抄的（6.6 基址是
 *   0xffffffc080000000，落在 0xffffffc00a45dc60 的变量根本不存在），锚错会写到别的变量上。
 * - 没并 g08de1e2b38ba：它只有 profile（地址与上面几条全不同），LingRoot 没带它的符号表，
 *   我们的 ko 261 个导入一个都绑不上（bindko 不进场 → loadko ENOENT），属"跑不通"不收录。
 *   5.10.226-g66fdac87ba52 同理：没有 profile、没有符号表，结构性不适用。
 *
 * 与 98260/99491 的 [ConfigGen.BUILTIN_PROFILES]（device.cfg）无关。
 */
internal object Ek53361Table {

    data class Entry(
        val token: String,
        val release: String,
        val file: String,
        /** 真机跑通过（只有本机那一条）；true 才代表已真机验证，false 仅为离线标定/随包 profile。 */
        val tested: Boolean = false,
        /**
         * bindko 实测缺口：管理器 .so 里抽出的 ko 有 259 个未定义导入（早期 271 含冗余），这颗内核的
         * kallsyms 命中之后还差几个。0 = 全部能绑成绝对地址（BINDKO=ok missing=0）；
         * >0 = 装不进去（finit_module 报 Unknown symbol … err -2）；null = 手上没有
         * 这颗内核的 kallsyms，没测。
         */
        val bindMiss: Int? = null,
    )

    /** assets 下的目录：每个 profile 一个文件，内容就是引擎 --profile 读的那种 key=value。 */
    private const val DIR = "payload/ek53361/profiles"

    /** 本机实测跑通的那条（9.481–9.484 全绿：BINDKO ok / LOADKO rc=0 / mgrreg 认管理器） */
    const val TESTED = "g554929766a0d"

    /** 现场生成的候选 profile 状态：未真机验证，结构偏移继承模板，不计为已支持。 */
    const val CANDIDATE_STATUS = "未真机验证候选"

    /** 日志/命名统一用这个标签：tested=false 的随包 profile 不得被称作已真机验证。 */
    fun statusLabel(e: Entry): String =
        if (e.tested) "本机实测通过（tested=true）"
        else "离线标定·未真机验证（tested=false，随包 profile）"

    val ENTRIES: List<Entry> = listOf(
        Entry("g554929766a0d", "6.6.118-android15-8-g554929766a0d-abogki544555896-4k", "ek53361-g554929766a0d.profile", tested = true, bindMiss = 0),
        Entry("ga812a1946391", "6.6.118-android15-8-ga812a1946391-abogki576098434-4k", "ek53361-ga812a1946391.profile", tested = false, bindMiss = 0),
        Entry("g0908354dac1b", "6.6.118-android15-8-g0908354dac1b-ab16143355-4k", "ek53361-g0908354dac1b.profile", tested = false, bindMiss = 0),
        Entry("g082e5a98dac1", "6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k", "ek53361-g082e5a98dac1.profile", tested = false, bindMiss = 0),
        Entry("g19a495a97bff", "6.1.157-android14-11-g19a495a97bff", "ek53361-g19a495a97bff.profile", tested = false, bindMiss = 0),
        Entry("g8ad5c88ab453", "6.1.157-android14-11-g8ad5c88ab453", "ek53361-g8ad5c88ab453.profile", tested = false, bindMiss = 0),
        Entry("gdf8d34cadbf7", "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k", "ek53361-gdf8d34cadbf7.profile", tested = false, bindMiss = 0),
        Entry("g12ec16899c1d", "6.1.157-android14-11-g12ec16899c1d", "ek53361-g12ec16899c1d.profile", tested = false, bindMiss = 0),
        Entry("gaaa383620ebf", "6.1.157-android14-11-gaaa383620ebf", "ek53361-gaaa383620ebf.profile", tested = false, bindMiss = 0),
        // 9.513（用户 m18997）：AAK-AN00_11.0.0.125_6.6.139_boot.img（v4 头，kernel 段 37,263,872 B
        // sha256 3f2de73fb1269464…，raw arm64 Image，uname 6.6.139-android15-8-g160d27909d27-abogki586174352-4k）。
        // kallsyms 111,618 符号 / base 0xffffffc080000000；五条链接按公式取得；管理器 ko 的 259 个导入名
        // 全部命中（miss=0）；结构偏移用镜像自带 .BTF 复核，与 6.6.118 逐项一致。
        Entry("g160d27909d27", "6.6.139-android15-8-g160d27909d27-abogki586174352-4k", "ek53361-g160d27909d27.profile", tested = false, bindMiss = 0),
        // 9.514（用户 m19178）：boot (6).img（100,663,296 B，sha256 fa9bd27a497c9e6a…，v4 头，
        // kernel_size 39,885,312，raw arm64 Image，uname 6.1.128-android14-11-gdb3dc12cc397）。
        // 该镜像的 kallsyms 是第三种布局：offsets/relative_base/num_syms 在 names 之前（0x132e690），
        // markers 之后紧跟 seqs_of_names，且 token_table[0] 是空串。112,863 条解出后地址单调，
        // 落点 byte 全为 paciasp。管理器 6.1.166 ko 的 261 个导入名全部命中（miss=0）；
        // 结构偏移用镜像自带 .BTF 复核（cred 176 / sk_buff 248 / uhid_device 9264）。
        Entry("gdb3dc12cc397", "6.1.128-android14-11-gdb3dc12cc397", "ek53361-gdb3dc12cc397.profile", tested = false, bindMiss = 0),
        // 9.522（用户 m20377）：boot_a_20261128_203158.img（100,663,296 B，v4 头 header_size 1584，
        // kernel 段 36,559,360 B sha256 4bac33ecab6b52cd…，raw arm64 Image，release
        // 6.6.30-android15-8-g1717db422626-abogki388572729-4k，kallsyms 107,469 条，base 0xffffffc080000000）。
        Entry("g1717db422626", "6.6.30-android15-8-g1717db422626-abogki388572729-4k", "ek53361-g1717db422626.profile", tested = false, bindMiss = 0),
    // 9.523（用户 m20582）：boot荣耀gt 112sp3.img（sha256 76afb729…，v4 头、kernel 段 39,578,112 B
    // sha256 c10ef0de…）。该镜像自带 106,789 个 kallsyms 符号与 137,342 个 BTF 类型，四份资产全部
    // 离线解出：cred_alloc_link=prepare_creds+0x1c 处 bl 的返址即 +0x20、skbdata_link=sock_alloc_send_pskb+0x74 处 bl 返址即 +0x78
    // 处 bl 的返址、worker=uhid_device_add_worker 入口、target=core_pattern+0xf4。9.509 曾因「无符号表」
    // 未收这个 build，现在收下；仍无真机，tested=false。
    Entry("g08de1e2b38ba", "6.1.157-android14-11-g08de1e2b38ba", "ek53361-g08de1e2b38ba.profile", tested = false, bindMiss = 0),
    // 9.587: boot_v970887.img 的 g17aaa32c57d4；kallsyms 261/261、结构与同支 6.1 模板同构，无真机 tested=false。
    Entry("g17aaa32c57d4", "6.1.157-android14-11-g17aaa32c57d4", "ek53361-g17aaa32c57d4.profile", tested = false, bindMiss = 0),
    // 9.525（用户 m20926 给的 stock_boot_b.img）：6.1.157-android14-11-g2646292297b1（v4 头，
    // kernel 段 39,574,016 B sha256 84de5b000c4e…，raw arm64 Image）。kallsyms 106,609 条、base
    // 0xffffffc008000000，BTF cred 176（uid 4/fsuid 0x1c/caps 0x38）/ sk_buff 248 / uhid_device 9264，
    // 与表内 6.1 模板同构；五处链接按公式取值（target 与 g19a495a97bff 同为 core_pattern+0xf4）。
    // 管理器 6.1.166 ko 的 261 个导入名在该镜像 kallsyms 全命中（miss=0）；无真机，tested=false。
    Entry("g2646292297b1", "6.1.157-android14-11-g2646292297b1", "ek53361-g2646292297b1.profile", tested = false, bindMiss = 0),
    // 9.530（用户 m23444）：C:\Users\Admin\Downloads\boot (7).img（100,663,296 B，v4 头 header_size 1584，
    // kernel 段 39,578,112 B sha256 d5c608710272fc75…，raw arm64 Image，release 6.1.157-android14-11-g3306a328b7be）。
    // kallsyms 106,790 条 / base 0xffffffc008000000，BTF 137,342 类型。五条链接先用 boot (4).img 反证公式
    // 全对，再按公式取值：worker=uhid_device_add_worker+0（0xffffffc008e9d314）、selinux=selinux_state、
    // cred=prepare_creds+0x20（bl 返址 mov x19,x0）、skb=sock_alloc_send_pskb+0x78（mov x21,x0）、
    // target=core_pattern+0xf4（ctl_table[3] 每项 0x40，字节核过 == coredump_sysctls+0x6c）。
    // BTF cred 0xb0（uid 4/fsuid 0x1c/caps 0x38）与 g8ad5 同族，故模板取 g8ad5 而非 g19a（0x24 族）。
    // 管理器 6.1.166 ko 的 261 个导入名全命中（miss=0）；无真机，tested=false。
    Entry("g3306a328b7be", "6.1.157-android14-11-g3306a328b7be", "ek53361-g3306a328b7be.profile", tested = false, bindMiss = 0),
    // 9.534（用户 m25143 给的 boot (8).img）：67,108,864 B sha256 97e1c1ce2eebf89d…，v4 头 header_size 1584，
    // kernel 段 35,854,848 B sha256 84bacb4f45fd9711…，raw arm64 Image。release 是
    // 6.1.157-android14-11-maybe-dirty —— **banner 里没有 g<12hex> build token**（cp@ubuntu165 自编），
    // 所以 token 是自拟的 sha256(release)[:12] = g3cb4124251e1，forKernel 走「无 token 时按 release 全串回落」。
    // kallsyms 自解 103,136 条、base 0xffffffc008000000（本镜像为第五种布局，KallsymsFinder 加了 D 分支）；
    // 五条链接 worker=uhid_device_add_worker(paciasp)、selinux=selinux_state、
    // cred=prepare_creds+0x20（bl kmem_cache_alloc，+0x24 mov x19,x0）、skb=sock_alloc_send_pskb+0x78、
    // target=core_pattern+0xf4（core_pattern 条目之后零填充区）。BTF 复核 cred 0xb0（uid 4/fsuid 0x1c/caps 0x38）
    // 与 g8ad5 同族，模板取 g8ad5。本镜像无 sig_enforce 符号 ⇒ profile 不写 sig_enforce_link。
    // 管理器 6.1.166 ko 的 261 个导入名全命中（miss=0）；无真机，tested=false。
    Entry("g3cb4124251e1", "6.1.157-android14-11-maybe-dirty", "ek53361-g3cb4124251e1.profile", tested = false, bindMiss = 0),
    // 9.571（用户 m02322）：g893e848657cc（6.6.118-android15-8-g893e848657cc-4k）。
    // 为 99235 链的 kaslrleak 提供 worker_cfi_link；五链接按公式从 boot.img kallsyms 取值，
    // worker=uhid_device_add_worker 落点字节 d503233f(paciasp)+a9be7bfd(stp) 已核实 w=0/alt=0。
    // 结构偏移继承同 KMI 同小版本的 g554929766a0d；本条仅服务 99235 的 kaslrleak，
    // 未做 ko bindko 真机验证，故 bindMiss=null。
    Entry("g893e848657cc", "6.6.118-android15-8-g893e848657cc-4k", "ek53361-g893e848657cc.profile", tested = false),
        // 9.651：5.15.194 / 5.15.197 独立 BTF + kallsyms；uid/fsuid/caps=4/0x1c/0x38，sk_buff 随版本不同。
        // prepare_creds+0x20 为 CFI 存根内 bl 的返址契约，credSiteLow21=0 表示载荷须走结构布局降级。
        // 管理器 5.15 模块的导入/dot 重定位未在本轮实测，bindMiss=null，tested 保持 false。
        Entry("gd1cdcc28f0f7", "5.15.194-android13-8-gd1cdcc28f0f7", "ek53361-gd1cdcc28f0f7.profile", tested = false),
        Entry("g6cd3806ca286", "5.15.197-g6cd3806ca286-dirty", "ek53361-g6cd3806ca286.profile", tested = false),
        // 9.652：g142ddad31e60（6.12.58-android16-6-abogki576095858-4k）。五条链接按本镜像反汇编取值：
        // worker 入口 paciasp+stp；cred_alloc 是 prepare_creds+0x28 处 BL 的返址 +0x2c；
        // skbdata 是 sock_alloc_send_pskb+0x68 处 BL 的返址 +0x6c；target=core_pattern+0xf4。
        // 结构与引擎写目标采用上游 g142 默认值；未绑 6.12 管理器 ko、未真机，tested=false，bindMiss 保持 null。
        // 9.7xx：g142 原先没有任何符号表资产（引擎只能回退 /proc/kallsyms）。
        // 现随包 ksyms/full/ek53361-full-g142ddad31e60.ksg（124,508 条，取自本机 boot 镜像的
        // kallsyms，格式与 g19a/gdf8d34 两张全量表一致），KoBind 直接吃全量表，不再需要精简表。
        Entry("g142ddad31e60", "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k", "ek53361-g142ddad31e60.profile", tested = false),
    )

    /** release 的前两段 KMI，例如 6.6.118-android15-… -> 6.6 */
    fun kmiOf(release: String): String =
        release.split("-").firstOrNull().orEmpty().split(".").take(2).joinToString(".")

    /** uname -r 里的 build token，例如 6.6.118-android15-8-g554929766a0d-abogki… -> g554929766a0d */
    fun tokenOf(kernel: String?): String? =
        Regex("g[0-9a-f]{12}").find(kernel.orEmpty())?.value

    fun forKernel(kernel: String?): Entry? {
        if (kernel.isNullOrEmpty()) return null
        // 9.534：有 build token 时按 token 精确匹配（老口径不变）。
        tokenOf(kernel)?.let { t ->
            return ENTRIES.firstOrNull { it.token == t }
        }
        // 9.534：自编内核的 banner 里可能根本没有 g<12hex>（例如 6.1.157-android14-11-maybe-dirty），
        // 这时 token 是自拟的，只能按 release 全串回落 —— 不猜、不按 KMI 放宽，否则偏移会错。
        return ENTRIES.firstOrNull { RelMatch.same(it.release, kernel) }
    }

    fun assetPath(e: Entry): String = "$DIR/${e.file}"

    /** 表里显示用的短 release：去掉 -abogki… 尾巴。 */
    fun pretty(e: Entry): String {
        val cut = e.release.indexOf("-abogki")
        return if (cut > 0) e.release.substring(0, cut) else e.release
    }

    /** 9.499：面板标题只报条数，bindko/实测这些过程判据不进界面（用户 m16299）。 */
    fun summary(): String = "内置 ${ENTRIES.size} 条 per-build profile"
}
