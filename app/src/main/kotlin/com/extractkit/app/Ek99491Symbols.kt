package com.extractkit.app

import android.content.Context

/**
 * 9.620: the official ek99491_kernel.ko relocates these 243 undefined symbols plus
 * init_cred. This list is a build-time snapshot, never an address table. TracefsRawNativeAssetsTest
 * re-reads the bundled ELF and rejects drift between the KO and this list.
 */
internal object Ek99491Symbols {
    const val CALIBRATED_RELEASE = "6.1.157-android14-11-geea2a15bc40e"
    val REQUIRED: List<String> = listOf(
        "___ratelimit",
        "__alloc_pages",
        "__arch_copy_from_user",
        "__arch_copy_to_user",
        "__arm64_sys_close",
        "__arm64_sys_setns",
        "__arm64_sys_unshare",
        "__check_object_size",
        "__copy_overflow",
        "__cpu_online_mask",
        "__free_pages",
        "__get_task_comm",
        "__hashtab_insert",
        "__init_waitqueue_head",
        "__kmalloc",
        "__list_add_valid",
        "__list_del_entry_valid",
        "__mutex_init",
        "__num_online_cpus",
        "__put_cred",
        "__put_task_struct",
        "__rcu_read_lock",
        "__rcu_read_unlock",
        "__set_fixmap",
        "__stack_chk_fail",
        "__task_pid_nr_ns",
        "__tracepoint_sys_enter",
        "__wake_up",
        "_copy_to_iter",
        "_find_first_bit",
        "_find_next_bit",
        "_printk",
        "_raw_read_lock",
        "_raw_read_unlock",
        "_raw_spin_lock",
        "_raw_spin_lock_irq",
        "_raw_spin_lock_irqsave",
        "_raw_spin_unlock",
        "_raw_spin_unlock_irq",
        "_raw_spin_unlock_irqrestore",
        "_raw_write_lock_irq",
        "_raw_write_unlock_irq",
        "abort_creds",
        "alloc_uid",
        "alt_cb_patch_nops",
        "anon_inode_getfd",
        "anon_inode_getfile",
        "anon_inode_getfile_secure",
        "arm64_use_ng_mappings",
        "audit_log_end",
        "audit_log_format",
        "audit_log_start",
        "avc_has_perm",
        "avc_ss_reset",
        "avtab_alloc",
        "avtab_destroy",
        "avtab_insert_nonunique",
        "avtab_search_node",
        "avtab_search_node_next",
        "bcmp",
        "bin2hex",
        "bpf_get_btf_vmlinux",
        "bsearch",
        "btf_find_by_name_kind",
        "btf_name_by_offset",
        "btf_type_by_id",
        "btf_type_skip_modifiers",
        "caches_clean_inval_pou",
        "change_pid",
        "commit_creds",
        "cond_compute_av",
        "copy_from_kernel_nofault",
        "copy_from_user_nofault",
        "copy_to_kernel_nofault",
        "copy_to_user_nofault",
        "cpu_hwcaps",
        "crypto_alloc_shash",
        "crypto_destroy_tfm",
        "crypto_shash_digest",
        "current_is_single_threaded",
        "d_path",
        "dcache_clean_inval_poc",
        "dentry_open",
        "down_read",
        "down_write",
        "ebitmap_cmp",
        "ebitmap_contains",
        "ebitmap_destroy",
        "ebitmap_get_bit",
        "ebitmap_set_bit",
        "ext4_unregister_sysfs",
        "fd_install",
        "fget",
        "filp_close",
        "filp_open",
        "find_pid_ns",
        "find_task_by_vpid",
        "find_vpid",
        "finish_wait",
        "fortify_panic",
        "fput",
        "free_uid",
        "fsnotify_add_mark",
        "fsnotify_alloc_group",
        "fsnotify_destroy_group",
        "fsnotify_destroy_mark",
        "fsnotify_init_mark",
        "fsnotify_put_mark",
        "generic_file_llseek",
        "get_pid_task",
        "get_task_cred",
        "get_unused_fd_flags",
        "gic_nonsecure_priorities",
        "groups_alloc",
        "groups_free",
        "groups_sort",
        "ihold",
        "init_cred",
        "init_mm",
        "init_pid_ns",
        "init_task",
        "init_user_ns",
        "init_wait_entry",
        "inode_owner_or_capable",
        "iput",
        "iterate_dir",
        "kallsyms_lookup",
        "kallsyms_lookup_name",
        "kallsyms_lookup_size_offset",
        "kallsyms_on_each_symbol",
        "kasan_flag_enabled",
        "kasprintf",
        "kern_path",
        "kernel_read",
        "kernel_write",
        "kfree",
        "kick_all_cpus_sync",
        "kmalloc_caches",
        "kmalloc_trace",
        "kmemdup",
        "kmemdup_nul",
        "kobject_del",
        "krealloc",
        "kstrdup",
        "kstrtouint",
        "kstrtoull",
        "ktime_get",
        "kvfree",
        "kvfree_call_rcu",
        "kvmalloc_node",
        "kvrealloc",
        "memchr",
        "memcpy",
        "memset",
        "memstart_addr",
        "mls_compute_context_len",
        "mls_context_to_sid",
        "mls_sid_to_context",
        "mntns_operations",
        "module_put",
        "mutex_lock",
        "mutex_lock_interruptible",
        "mutex_trylock",
        "mutex_unlock",
        "noop_llseek",
        "ns_get_path",
        "override_creds",
        "param_ops_bool",
        "path_get",
        "path_mount",
        "path_put",
        "path_umount",
        "policydb_context_isvalid",
        "policydb_destroy",
        "policydb_filenametr_search",
        "policydb_load_isids",
        "policydb_read",
        "policydb_write",
        "prepare_creds",
        "prepare_to_wait_event",
        "put_unused_fd",
        "queue_work_on",
        "refcount_warn_saturate",
        "register_kprobe",
        "register_kretprobe",
        "revert_creds",
        "schedule",
        "scnprintf",
        "seccomp_filter_release",
        "security_bounded_transition",
        "security_release_secctx",
        "security_secctx_to_secid",
        "security_secid_to_secctx",
        "selinux_blob_sizes",
        "selinux_state",
        "selinux_status_update_policyload",
        "selnl_notify_policyload",
        "set_cred_ucounts",
        "set_fs_pwd",
        "set_groups",
        "shmem_file_setup",
        "sidtab_context_to_sid",
        "sidtab_destroy",
        "sidtab_search_entry",
        "sidtab_sid2str_get",
        "sidtab_sid2str_put",
        "snprintf",
        "sort",
        "sprintf",
        "sscanf",
        "static_key_count",
        "static_key_disable",
        "static_key_enable",
        "stop_machine",
        "strchr",
        "strchrnul",
        "strcmp",
        "strlen",
        "strncmp",
        "strncpy_from_user",
        "strncpy_from_user_nofault",
        "strndup_user",
        "strnlen",
        "strrchr",
        "strscpy",
        "strscpy_pad",
        "strsep",
        "strstr",
        "symtab_insert",
        "symtab_search",
        "synchronize_rcu",
        "synchronize_srcu",
        "system_wq",
        "task_work_add",
        "tasklist_lock",
        "tracepoint_probe_register_prio",
        "tracepoint_probe_unregister",
        "tracepoint_srcu",
        "try_module_get",
        "unregister_kprobe",
        "unregister_kretprobe",
        "up_read",
        "up_write",
        "vmalloc",
    )

    data class Forged(val text: String?, val missing: List<String>, val ambiguous: List<String>, val invalid: Boolean = false)

    /** Select link-time addresses for the bundled KO only; never accepts an arbitrary symbol dump. */
    fun forgeFromCalibration(source: String, ambiguousEvidence: Set<String>): Forged {
        val wanted = REQUIRED.toHashSet()
        val found = HashMap<String, MutableList<Long>>()
        var invalid = false
        for (raw in source.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val t = line.split(Regex("\\s+"))
            if (t.size != 2 || t[0] !in wanted) { invalid = true; continue }
            val h = t[1].removePrefix("0x")
            val addr = try {
                if (!Regex("^[0-9a-fA-F]{1,16}$").matches(h)) null else java.lang.Long.parseUnsignedLong(h, 16)
            } catch (_: NumberFormatException) { null }
            if (addr == null || addr == 0L) { invalid = true; continue }
            found.getOrPut(t[0]) { ArrayList(1) }.add(addr)
        }
        val missing = REQUIRED.filter { it !in found }
        val ambiguous = found.filter { it.value.size > 1 || it.key in ambiguousEvidence }.keys.sorted()
        if (invalid || missing.isNotEmpty() || ambiguous.isNotEmpty()) return Forged(null, missing, ambiguous, invalid)
        val text = buildString(REQUIRED.size * 26) {
            for (name in REQUIRED) {
                val addr = found.getValue(name)[0]
                append(name).append(" 0x").append(java.lang.Long.toUnsignedString(addr, 16).padStart(16, '0')).append('\n')
            }
        }
        return Forged(text, emptyList(), emptyList())
    }

    const val REASON_STRUCTURALLY_UNSUPPORTED = "structurally_unsupported"

    /** Fail-closed: no built-in release and no imported/calibrated syms may produce a stageable plan. */
    fun planFor(rawRelease: String): RawSymbolPlan.Unavailable =
        RawSymbolPlan.Unavailable(rawRelease.trim(), REASON_STRUCTURALLY_UNSUPPORTED)

    @Suppress("UNUSED_PARAMETER")
    fun plan(ctx: Context, rawRelease: String): RawSymbolPlan = planFor(rawRelease)

    fun label(plan: RawSymbolPlan): String = when (plan) {
        is RawSymbolPlan.Unavailable -> when (plan.reason) {
            REASON_STRUCTURALLY_UNSUPPORTED -> "结构上不支持（raw 链已禁用：无匹配内核源码 / 自适应 ELF）"
            "calibration_missing" -> "需导入本机 boot/Image 完成标定"
            "symbols_missing" -> "本机标定缺 " + plan.missing + " 个符号"
            "symbols_ambiguous" -> "本机标定有 " + plan.ambiguous + " 个同名歧义，需复核"
            else -> "本机标定含无效条目，需重新标定"
        }
    }
}

internal sealed class RawSymbolPlan {
    abstract val release: String
    /** The only plan variant: raw has no built-in or calibrated path that can reach staging. */
    data class Unavailable(override val release: String, val reason: String, val missing: Int = 0, val ambiguous: Int = 0) : RawSymbolPlan()
}
