package com.extractkit.app

import java.io.File

/**
 * 本机导入/自建的 profile 存取。
 *
 * 格式是行式的 `key=value`（不用 JSON：手写解析更稳、diff 友好、单元测试不依赖 org.json）。
 *
 * ```
 * # ExtractKit profile v1
 * name=MTN-AN80 / 6.1.157
 * prefix=6.1.157-android14-11-g19a495a97bff
 * release=6.1.157-android14-11-g19a495a97bff
 * sym.do_timer_create=0xffffffc0083be82c
 * off.itimerSize=0x108
 * meas.timerSiteOffset=0x5c
 * ev=269,272,273,275,277
 * ```
 *
 * 用途：标定页选一次 boot.img → 保存为 profile；同内核的其他设备导入后直接"已适配"，
 * 连 boot.img 都不用。
 */
object ProfileStore {

    private const val MAGIC = "# ExtractKit profile v1"

    fun dir(ctx: android.content.Context): File =
        File(ctx.filesDir, "profiles").apply { mkdirs() }

    fun listFiles(ctx: android.content.Context): List<File> =
        dir(ctx).listFiles { f -> f.isFile && f.name.endsWith(".profile") }?.sortedBy { it.name }
            ?: emptyList()

    fun loadAll(ctx: android.content.Context): List<ConfigGen.Profile> =
        listFiles(ctx).mapNotNull { runCatching { parse(it.readText()) }.getOrNull() }

    /** 精确 release 或同一构建哈希（RelMatch.same）才算命中；宽松 startsWith 会把别的构建当命中。 */
    fun match(ctx: android.content.Context, release: String?): ConfigGen.Profile? {
        if (release.isNullOrBlank()) return null
        return loadAll(ctx).firstOrNull { RelMatch.same(it.release, release) || RelMatch.same(it.prefix, release) }
    }

    fun save(ctx: android.content.Context, p: ConfigGen.Profile): File {
        val safe = p.prefix.replace(Regex("[^A-Za-z0-9._-]"), "_").take(64)
        val f = File(dir(ctx), "$safe.profile")
        f.writeText(serialize(p))
        return f
    }

    fun serialize(p: ConfigGen.Profile): String = buildString {
        appendLine(MAGIC)
        appendLine("name=${p.name}")
        appendLine("prefix=${p.prefix}")
        appendLine("release=${p.release}")
        if (p.timerLink != 0L) appendLine("link.timer=" + hex(p.timerLink))
        if (p.credLink != 0L) appendLine("link.cred=" + hex(p.credLink))
        for ((k, v) in p.symbols) appendLine("sym.$k=${hex(v)}")
        val o = p.offsets
        appendLine("off.itimerSize=${hex(o.itimerSize.toLong())}")
        appendLine("off.itimerNode=${hex(o.itimerNode.toLong())}")
        appendLine("off.itimerHead=${hex(o.itimerHead.toLong())}")
        appendLine("off.itimerElist=${hex(o.itimerElist.toLong())}")
        appendLine("off.itimerFiring=${hex(o.itimerFiring.toLong())}")
        appendLine("off.itimerHandling=${hex(o.itimerHandling.toLong())}")
        appendLine("off.taskCred=${hex(o.taskCred.toLong())}")
        appendLine("off.taskComm=${hex(o.taskComm.toLong())}")
        appendLine("off.credSize=${hex(o.credSize.toLong())}")
        appendLine("off.credUid=${hex(o.credUid.toLong())}")
        appendLine("off.credSecurity=${hex(o.credSecurity.toLong())}")
        appendLine("off.credUser=${hex(o.credUser.toLong())}")
        appendLine("off.credUserNs=${hex(o.credUserNs.toLong())}")
        appendLine("off.credUcounts=${hex(o.credUcounts.toLong())}")
        appendLine("off.credGroups=${hex(o.credGroups.toLong())}")
        val m = p.measured
        appendLine("meas.timerSiteOffset=${hex(m.timerSiteOffset.toLong())}")
        appendLine("meas.credSiteLow21=${hex(m.credSiteLow21.toLong())}")
        appendLine("meas.taskAllocLow21=${hex(m.taskAllocLow21.toLong())}")
        appendLine("meas.taskAllocBytes=${hex(m.taskAllocBytes.toLong())}")
        appendLine("meas.credReq=${hex(m.credReq.toLong())}")
        appendLine("meas.credAlloc=${hex(m.credAlloc.toLong())}")
        appendLine("meas.ntimers=${m.ntimers}")
        appendLine("meas.victimIdx=${m.victimIdx}")
        appendLine("meas.objectsPerSlab=${m.objectsPerSlab}")
        appendLine("meas.paddingSlabs=${m.paddingSlabs}")
        appendLine("meas.lockers=${m.lockers}")
        appendLine("meas.vmaCount=${m.vmaCount}")
        appendLine("meas.selinuxBlobOff=${hex(m.selinuxBlobOff.toLong())}")
        appendLine("meas.selinuxSidKernel=${m.selinuxSidKernel}")
        appendLine("meas.ext.credBlobOff=${hex(m.credBlobOff.toLong())}")
        appendLine("meas.ext.credCapInheritableOff=${hex(m.credCapInheritableOff.toLong())}")
        appendLine("meas.ext.credCapEffectiveOff=${hex(m.credCapEffectiveOff.toLong())}")
        appendLine("meas.ext.credCapStride=${hex(m.credCapStride.toLong())}")
        appendLine("meas.ext.timerRbRightRel=${hex(m.timerRbRightRel.toLong())}")
        appendLine("meas.ext.timerRbLeftRel=${hex(m.timerRbLeftRel.toLong())}")
        appendLine("meas.ext.selinuxOsidOff=${hex(m.selinuxOsidOff.toLong())}")
        appendLine("meas.ext.selinuxSidOff=${hex(m.selinuxSidOff.toLong())}")
        appendLine("meas.ext.selinuxEnforcingBias=${hex(m.selinuxEnforcingBias.toLong())}")
        appendLine("meas.ext.traceKmemSiteOff=${hex(m.traceKmemSiteOff.toLong())}")
        appendLine("meas.ext.traceKmemPtrOff=${hex(m.traceKmemPtrOff.toLong())}")
        appendLine("meas.ext.traceKmemReqOff=${hex(m.traceKmemReqOff.toLong())}")
        appendLine("meas.ext.traceKmemAllocOff=${hex(m.traceKmemAllocOff.toLong())}")
        appendLine("meas.ext.traceKmemRecordMin=${hex(m.traceKmemRecordMin.toLong())}")
        appendLine("meas.ext.tracePagePfnOff=${hex(m.tracePagePfnOff.toLong())}")
        appendLine("meas.ext.tracePageOrderOff=${hex(m.tracePageOrderOff.toLong())}")
        appendLine("meas.ext.tracePageGfpOff=${hex(m.tracePageGfpOff.toLong())}")
        appendLine("meas.ext.tracePageMigratetypeOff=${hex(m.tracePageMigratetypeOff.toLong())}")
        appendLine("meas.ext.timerObjectsPerSlab=${hex(m.timerObjectsPerSlab.toLong())}")
        appendLine("ev=${m.evCacheAlloc},${m.evCacheFree},${m.evPageFree},${m.evPageAlloc},${m.evPcpuDrain}")
    }

    fun parse(text: String): ConfigGen.Profile? {
        val kv = HashMap<String, String>()
        for (line in text.lineSequence()) {
            val t = line.trim()
            if (t.isEmpty() || t.startsWith("#")) continue
            val i = t.indexOf('=')
            if (i <= 0) continue
            kv[t.substring(0, i)] = t.substring(i + 1)
        }
        val prefix = kv["prefix"] ?: return null
        if (prefix.isBlank()) return null
        val release = kv["release"] ?: prefix
        val name = kv["name"] ?: prefix

        var badNum = false
        fun num(key: String, def: Int = 0): Int {
            val raw = kv[key] ?: return def
            val v = parseNum(raw)
            if (v == null || v < Int.MIN_VALUE || v > Int.MAX_VALUE) { badNum = true; return 0 }
            return v.toInt()
        }
        fun lng(key: String, def: Long = 0L): Long {
            val raw = kv[key] ?: return def
            val v = parseNum(raw)
            if (v == null) { badNum = true; return def }   // 坏值不能静默当默认值（link.* / vmaCount）
            return v
        }

        val syms = HashMap<String, Long>()
        for ((k, v) in kv) if (k.startsWith("sym.")) {
            parseNum(v)?.let { syms[k.removePrefix("sym.")] = it }
        }
        // offsets-only profile 只带 4 个 cred 锚点，没有 text 符号 —— 与 emitCfgBlob 的校验保持一致
        if (!ConfigGen.ANCHOR_SYMBOLS.all { it in syms }) return null

        val off = Offsets(
            itimerSize = num("off.itimerSize"),
            itimerNode = num("off.itimerNode"),
            itimerHead = num("off.itimerHead"),
            itimerElist = num("off.itimerElist"),
            itimerFiring = num("off.itimerFiring"),
            itimerHandling = num("off.itimerHandling"),
            taskCred = num("off.taskCred"),
            taskComm = num("off.taskComm"),
            credSize = num("off.credSize"),
            credUid = num("off.credUid", 8),
            credSecurity = num("off.credSecurity"),
            credUser = num("off.credUser"),
            credUserNs = num("off.credUserNs"),
            credUcounts = num("off.credUcounts"),
            credGroups = num("off.credGroups"),
        )
        // 位置有语义：任何一项不是整数就整份拒收。以前 mapNotNull 丢项会把后面的 id 左移错位
        // （ev=269,272,x,275,277 → pageFree 变成 275）。
        val evOrNull = (kv["ev"] ?: "269,272,273,275,277").split(',').map { it.trim().toIntOrNull() }
        if (evOrNull.any { it == null }) return null
        val ev = evOrNull.filterNotNull()
        val dm = ConfigGen.Measured()
        val credBlobOff = num("meas.ext.credBlobOff", dm.credBlobOff)
        val credCapInheritableOff = num("meas.ext.credCapInheritableOff", dm.credCapInheritableOff)
        val credCapEffectiveOff = num("meas.ext.credCapEffectiveOff", dm.credCapEffectiveOff)
        val credCapStride = num("meas.ext.credCapStride", dm.credCapStride)
        val timerRbRightRel = num("meas.ext.timerRbRightRel", dm.timerRbRightRel)
        val timerRbLeftRel = num("meas.ext.timerRbLeftRel", dm.timerRbLeftRel)
        val selinuxOsidOff = num("meas.ext.selinuxOsidOff", dm.selinuxOsidOff)
        val selinuxSidOff = num("meas.ext.selinuxSidOff", dm.selinuxSidOff)
        val selinuxEnforcingBias = num("meas.ext.selinuxEnforcingBias", dm.selinuxEnforcingBias)
        val traceKmemSiteOff = num("meas.ext.traceKmemSiteOff", dm.traceKmemSiteOff)
        val traceKmemPtrOff = num("meas.ext.traceKmemPtrOff", dm.traceKmemPtrOff)
        val traceKmemReqOff = num("meas.ext.traceKmemReqOff", dm.traceKmemReqOff)
        val traceKmemAllocOff = num("meas.ext.traceKmemAllocOff", dm.traceKmemAllocOff)
        val traceKmemRecordMin = num("meas.ext.traceKmemRecordMin", dm.traceKmemRecordMin)
        val tracePagePfnOff = num("meas.ext.tracePagePfnOff", dm.tracePagePfnOff)
        val tracePageOrderOff = num("meas.ext.tracePageOrderOff", dm.tracePageOrderOff)
        val tracePageGfpOff = num("meas.ext.tracePageGfpOff", dm.tracePageGfpOff)
        val tracePageMigratetypeOff = num("meas.ext.tracePageMigratetypeOff", dm.tracePageMigratetypeOff)
        val timerObjectsPerSlab = num("meas.ext.timerObjectsPerSlab", dm.timerObjectsPerSlab)
        val m = ConfigGen.Measured(
            evCacheAlloc = ev.getOrElse(0) { 269 },
            evCacheFree = ev.getOrElse(1) { 272 },
            evPageFree = ev.getOrElse(2) { 273 },
            evPageAlloc = ev.getOrElse(3) { 275 },
            evPcpuDrain = ev.getOrElse(4) { 277 },
            // 缺省回到 Measured 的默认值，而不是 0：手写/旧版 profile 漏写一项，
            // 以前会变成 timerSiteOffset=0 / taskAllocBytes=0 这种静默错标定。显式写 0x0 仍是 0。
            timerSiteOffset = num("meas.timerSiteOffset", dm.timerSiteOffset),
            credSiteLow21 = num("meas.credSiteLow21", dm.credSiteLow21),
            credReq = num("meas.credReq", dm.credReq),
            credAlloc = num("meas.credAlloc", dm.credAlloc),
            taskAllocLow21 = num("meas.taskAllocLow21", dm.taskAllocLow21),
            taskAllocBytes = num("meas.taskAllocBytes", dm.taskAllocBytes),
            objectsPerSlab = num("meas.objectsPerSlab", dm.objectsPerSlab),
            paddingSlabs = num("meas.paddingSlabs", dm.paddingSlabs),
            ntimers = num("meas.ntimers", dm.ntimers),
            victimIdx = num("meas.victimIdx", dm.victimIdx),
            lockers = num("meas.lockers", dm.lockers),
            vmaCount = lng("meas.vmaCount", dm.vmaCount),
            selinuxBlobOff = num("meas.selinuxBlobOff", dm.selinuxBlobOff),
            selinuxSidKernel = num("meas.selinuxSidKernel", dm.selinuxSidKernel),
            credBlobOff = credBlobOff,
            credCapInheritableOff = credCapInheritableOff,
            credCapEffectiveOff = credCapEffectiveOff,
            credCapStride = credCapStride,
            timerRbRightRel = timerRbRightRel,
            timerRbLeftRel = timerRbLeftRel,
            selinuxOsidOff = selinuxOsidOff,
            selinuxSidOff = selinuxSidOff,
            selinuxEnforcingBias = selinuxEnforcingBias,
            traceKmemSiteOff = traceKmemSiteOff,
            traceKmemPtrOff = traceKmemPtrOff,
            traceKmemReqOff = traceKmemReqOff,
            traceKmemAllocOff = traceKmemAllocOff,
            traceKmemRecordMin = traceKmemRecordMin,
            tracePagePfnOff = tracePagePfnOff,
            tracePageOrderOff = tracePageOrderOff,
            tracePageGfpOff = tracePageGfpOff,
            tracePageMigratetypeOff = tracePageMigratetypeOff,
            timerObjectsPerSlab = timerObjectsPerSlab,
        )
        if (badNum) return null
        return ConfigGen.Profile(
            name, prefix, release, syms, off, m,
            timerLink = lng("link.timer"), credLink = lng("link.cred"),
        )
    }

    private fun parseNum(s: String): Long? {
        val t = s.trim()
        return when {
            t.startsWith("0x") || t.startsWith("0X") -> t.substring(2).toULongOrNull(16)?.toLong()
            else -> t.toLongOrNull()
        }
    }

    private fun hex(v: Long) = "0x" + java.lang.Long.toHexString(v)
}
