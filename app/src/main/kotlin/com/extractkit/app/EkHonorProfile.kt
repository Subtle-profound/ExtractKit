package com.extractkit.app

/**
 * Honor 6.6.139 g160 的源生 C 引擎只接受它自己的 75 键扁平档案；
 * 这份档案由官方源与目标 build 绑定，不是本地 forge 能重新推导的通用布局。
 * 这里镜像 payload/src/ek143204-honor/profile.c 的词法与几何门，
 * 让标定页、运行前门禁和实际引擎对同一份文件给出同一个结论。
 */
internal object EkHonorProfile {
    const val RELEASE = "6.6.139-android15-8-g160d27909d27-abogki586174352-4k"
    const val ASSET = "payload/ek143204/profiles/ek143204-160d27909d27.json"
    const val CHAIN = "umh-61821"
    const val KEY_COUNT = 111

    private val TEXT_KEYS = setOf("cve", "release", "arch", "label", "chain")
    private val HEX_KEYS = setOf(
        "slide_align", "slide_min", "slide_max",
        "sym_anon_pipe_buf_ops", "sym_user_page_pipe_buf_ops", "sym_sock_ofree",
        "sym_sock_rmem_free", "sym_sock_wfree", "sym_sock_def_wakeup",
        "sym_aio_poll_wake", "sym_call_usermodehelper_exec_work", "sym_selinux_state",
        "sym_module_notify_list", "sym_tracepoint_sys_exit",
        "heap_va_min", "heap_va_max", "vmemmap_start", "vmemmap_end", "page_offset",
        "honor_sym_getuid", "honor_sym_init_task",
    )
    private val INT_KEYS = setOf(
        "format", "verified", "page_size",
        "cred_uid_off", "cred_euid_off", "cred_securebits_off", "cred_cap_effective_off", "cred_cap_bset_off",
        "selinux_enforcing_off", "sk_omem_alloc_off", "tcp_ooo_queue_off", "tracepoint_funcs_off",
        "module_notify_head_off", "phle_kobj_delta", "txopt_size", "skb_sk_off", "skb_destructor_off",
        "skb_fclone_byte_off", "skb_truesize_off", "skb_users_off", "skb_refdst_off", "skb_nfct_off",
        "skb_active_extensions_off", "skb_head_off", "fclones_skb2_off", "fclones_ref_off",
        "binder_pid_off", "binder_cred_off", "binder_self_off", "binder_obj_align",
        "pipe_buffer_size", "pipe_buffer_ops_off", "leak_use_vmsplice", "struct_page_size",
        "sk_rmem_alloc_off", "sk_wmem_alloc_off", "sk_flags_off", "sk_wq_off", "sk_write_space_off",
        "socket_wq_head_off", "wait_func_off", "wait_entry_off", "poll_work_sched_back", "poll_work_delta",
        "work_func_off", "sub_complete_off", "sub_path_off", "sub_argv_off", "sub_envp_off",
        "sub_wait_off", "completion_task_list_off",
        "honor_tcp6_inet6_off", "honor_ipv6_fl_list_off", "honor_ipv6_opt_off", "honor_ipv6_pktoptions_off",
        "honor_ipv6_rxpmtu_off", "honor_inet_pinet6_off", "honor_tcpv6_stride", "honor_tcpv6_objs_per_slab",
        "honor_tcpv6_pages_per_slab", "honor_k2_obj_size", "honor_k2_objs_per_slab", "honor_spray_optlen",
        "honor_cred_gid_off", "honor_cred_suid_off", "honor_cred_sgid_off", "honor_cred_egid_off",
        "honor_cred_fsuid_off", "honor_cred_fsgid_off", "honor_cred_cap_perm_off",
        "honor_task_cred_off", "honor_task_tasks_off", "honor_task_pid_off", "honor_task_comm_off",
        "honor_task_seccomp_off", "honor_tif_seccomp", "honor_fake_wq_off", "honor_fake_wait_off",
        "honor_fake_compl_off", "honor_fake_path_off", "honor_fake_argv_off", "honor_fake_envp_off",
        "honor_fake_envstr_off", "honor_fake_arg1_off", "honor_fake_sock_off",
    )

    fun isHonor(kernel: String): Boolean = kernel == RELEASE

    /** 返回解析后的数值；任何未知/缺失/重复键、错类型、错 build 或几何矛盾都返回 null。 */
    fun parse(bytes: ByteArray, kernel: String): Map<String, Long>? {
        if (!isHonor(kernel) || bytes.isEmpty() || bytes.size > 65536) return null
        val text = String(bytes, Charsets.UTF_8)
        if (!text.toByteArray(Charsets.UTF_8).contentEquals(bytes)) return null
        val lines = text.trim().lines()
        if (lines.size < 3 || lines.first().trim() != "{" || lines.last().trim() != "}") return null
        val strings = HashMap<String, String>(TEXT_KEYS.size)
        val values = HashMap<String, Long>(KEY_COUNT)
        val data = lines.subList(1, lines.lastIndex)
        for ((index, rawLine) in data.withIndex()) {
            val raw = rawLine.trim()
            if (!raw.startsWith("\"")) return null
            val closeKey = raw.indexOf('\"', 1)
            if (closeKey < 2) return null
            val key = raw.substring(1, closeKey)
            if (!key.all { it in 'a'..'z' || it in '0'..'9' || it == '_' }) return null
            val rest = raw.substring(closeKey + 1).trimStart()
            if (!rest.startsWith(":")) return null
            var token = rest.substring(1).trim()
            if (index < data.size - 1) {
                if (!token.endsWith(",")) return null
                token = token.dropLast(1).trimEnd()
            } else if (token.endsWith(",")) return null
            when (key) {
                in TEXT_KEYS -> {
                    if (token.length < 3 || !token.startsWith("\"") || !token.endsWith("\"")) return null
                    val s = token.substring(1, token.length - 1)
                    if (s.isEmpty() || s.length >= 512 || s.any { it == '\"' || it == '\\' || it.code < 0x20 }) return null
                    if (strings.put(key, s) != null) return null
                }
                in HEX_KEYS -> {
                    if (!token.startsWith("\"0x") || !token.endsWith("\"")) return null
                    val hex = token.substring(3, token.length - 1)
                    if (hex.isEmpty() || hex.length > 16 || !hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
                    val v = hex.toULongOrNull(16) ?: return null
                    if (values.put(key, v.toLong()) != null) return null
                }
                in INT_KEYS -> {
                    if (token.isEmpty() || token.length > 10 || !token.all { it in '0'..'9' }) return null
                    val n = token.toULongOrNull() ?: return null
                    if (n > 0xffffffffuL) return null
                    if (values.put(key, n.toLong()) != null) return null
                }
                else -> return null
            }
        }
        if (strings.keys != TEXT_KEYS || values.size != KEY_COUNT - TEXT_KEYS.size) return null
        if (strings["cve"] != "CVE-2026-143204" || strings["release"] != RELEASE ||
            strings["arch"] !in setOf("arm64", "aarch64") || strings["chain"] != CHAIN ||
            strings["label"].isNullOrBlank()) return null
        fun n(key: String): Long = values.getValue(key)
        fun a(key: String): ULong = values.getValue(key).toULong()
        if (n("format") != 1L || n("verified") !in 0L..1L || n("page_size") != 4096L) return null
        val align = a("slide_align")
        if (align == 0uL || (align and (align - 1uL)) != 0uL ||
            a("slide_min") >= a("slide_max") || a("slide_min") and (align - 1uL) != 0uL ||
            a("slide_max") and (align - 1uL) != 0uL) return null
        if (a("heap_va_min") >= a("heap_va_max") || a("vmemmap_start") >= a("vmemmap_end")) return null
        if (n("skb_users_off") != n("skb_truesize_off") + 4L) return null
        if (n("fclones_skb2_off") < n("txopt_size") || n("fclones_ref_off") < n("txopt_size")) return null
        val binder = a("binder_obj_align")
        if (binder == 0uL || (binder and (binder - 1uL)) != 0uL) return null
        if (n("pipe_buffer_size") == 0L || n("pipe_buffer_ops_off") + 8L > n("pipe_buffer_size")) return null
        if (n("leak_use_vmsplice") == 0L || n("struct_page_size") < 32L ||
            (n("struct_page_size") and (n("struct_page_size") - 1L)) != 0L || a("page_offset") == 0uL) return null
        for (k in listOf("sym_user_page_pipe_buf_ops", "sym_sock_rmem_free", "sym_sock_wfree",
            "sym_sock_def_wakeup", "sym_aio_poll_wake", "sym_call_usermodehelper_exec_work")) {
            if (a(k) == 0uL) return null
        }
        if (n("sk_rmem_alloc_off") >= n("sk_write_space_off") + 8L ||
            n("sk_wq_off") >= n("sk_write_space_off") + 8L ||
            n("skb_users_off") + 4L > 248L || n("skb_active_extensions_off") >= 248L ||
            n("poll_work_delta") + n("sub_wait_off") + 4L > n("page_size") ||
            n("wait_entry_off") + 16L > n("poll_work_delta") ||
            n("completion_task_list_off") + 16L > n("page_size") ||
            n("sub_complete_off") + 8L > n("sub_wait_off") ||
            n("sub_wait_off") + 8L > n("page_size")) return null
        if (a("honor_sym_getuid") == 0uL || a("honor_sym_init_task") == 0uL ||
            n("honor_spray_optlen") !in 512L..4096L || n("honor_tcpv6_objs_per_slab") !in 1L..64L ||
            n("honor_tcpv6_pages_per_slab") !in 1L..16L || n("honor_tcpv6_stride") !in 256L..8192L ||
            n("honor_k2_obj_size") !in 256L..4096L || n("honor_k2_objs_per_slab") !in 1L..64L ||
            n("honor_task_cred_off") <= 0L || n("honor_task_cred_off") + 8L > 65536L ||
            n("honor_fake_wq_off") >= n("honor_fake_wait_off") || n("honor_fake_wait_off") >= n("honor_fake_compl_off") ||
            n("honor_fake_compl_off") >= n("honor_fake_path_off") || n("honor_fake_path_off") >= n("honor_fake_argv_off") ||
            n("honor_fake_argv_off") >= n("honor_fake_envp_off") || n("honor_fake_envp_off") >= n("honor_fake_envstr_off") ||
            n("honor_fake_envstr_off") >= n("honor_fake_arg1_off") || n("honor_fake_arg1_off") >= n("honor_fake_sock_off") ||
            n("honor_fake_sock_off") + n("sk_write_space_off") + 8L > n("page_size") ||
            n("honor_cred_cap_perm_off") + 8L > 256L || n("honor_cred_fsgid_off") + 4L > 256L ||
            n("honor_tif_seccomp") == 0L || n("honor_tcp6_inet6_off") >= 4096L || n("honor_inet_pinet6_off") >= 4096L) return null
        return values
    }
}
