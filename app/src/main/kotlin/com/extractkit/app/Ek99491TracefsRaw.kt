package com.extractkit.app

import android.content.Context

/**
 * CVE-2026-99491 tracefs raw. 9.624: fail-closed.
 *
 * The raw native stage was built for nine hard-coded 6.1 releases, has no matching kernel
 * source tree and no adaptive ELF loader, and a calibrated/imported symbol table cannot make
 * the stage compatible with an arbitrary release. The chain is therefore disabled before
 * any staging: no Shell command, no asset push, no launcher. Ordinary profile-driven
 * tracefs chains are unaffected.
 */
internal object Ek99491TracefsRaw {
    const val STRUCTURALLY_UNSUPPORTED = "TRAW_STRUCTURALLY_UNSUPPORTED"
    const val REASON = "structurally_unsupported"
    const val DIAGNOSTIC =
        "99491 tracefs raw 链结构上不支持：仅有旧的 6.1 写死内核表，无匹配内核源码、无自适应 ELF；" +
            "任何 release 或导入的符号表都不能进入 stage。已禁用，未部署文件、未写内核、未启动 launcher。"

    /** Formerly advertised built-in releases. Kept empty so no UI or planner can claim support. */
    val ENTRIES: List<String> = emptyList()

    fun forKernel(@Suppress("UNUSED_PARAMETER") r: String): String? = null
    fun supports(@Suppress("UNUSED_PARAMETER") r: String): Boolean = false

    /** Asset names retained only as an inventory; nothing in this object deploys them. */
    internal fun fileList(): List<Triple<String, String, Boolean>> = listOf(
        Triple("ek99491_launcher.sh", "/data/local/tmp/ek99491_launcher.sh", true),
        Triple("ek99491_stage1.bin", "/data/local/tmp/ek99491_stage1", true),
        Triple("ek99491_stage2.bin", "/data/local/tmp/ek99491_stage2", true),
        Triple("ek_patch", "/data/local/tmp/ek_patch", true),
        Triple("ksud", "/data/local/tmp/ksud", true),
        Triple("ek_root.sh", "/data/local/tmp/ek_root.sh", true),
        Triple("ko/ek99491_kernel.ko", "/data/local/tmp/ek99491_kernel.ko", false),
    )

    /** Always refuses before touching the device; no input can produce a success Outcome. */
    @Suppress("UNUSED_PARAMETER")
    suspend fun run(app: Context?, log: (String) -> Unit, stage: (String) -> Unit): Outcome {
        stage("检查 raw 链支持状态")
        log("raw tracefs: " + DIAGNOSTIC)
        return Outcome(false, STRUCTURALLY_UNSUPPORTED, DIAGNOSTIC)
    }
}
