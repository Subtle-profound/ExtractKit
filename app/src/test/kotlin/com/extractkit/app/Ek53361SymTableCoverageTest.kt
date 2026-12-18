package com.extractkit.app

import java.io.File
import java.util.zip.GZIPInputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.7xx: 符号表对账 —— 精简表必须与它自己的全量表逐条对得上。
 *
 * 由来：v3.3.2 系管理器 ko 多导入了 fsnotify_destroy_group / anon_inode_getfd /
 * mutex_trylock / __warn_printk 等符号，而 16 张精简表都是老 ko 时代 dump 的，一条都没有。
 * 精简表缺条目不报错、只在 KoBind 里变成 unbound，真机表现是 loadko 一句
 * Unknown symbol 就结束 —— 所以这里把「表里有、地址对」钉在编译期：
 *   1) 每张精简表的每个名字都能在同内核的全量表里找到同一个地址（全量表 = 公共 symlib/kallsyms/<token>.ksg）；
 *   2) 有全量表的构建必须带上 6 个新导入；
 *   3) g142 全量表随包（那条链原先一个符号资产都没有，只能回退 /proc/kallsyms）；
 *   4) 头注里的 names=N/N 不能和真实条目数漂移。
 *
 * 没有全量表的 8 个构建（g08de1e2b38ba / g12ec16899c1d / g1717db422626 / g17aaa32c57d4 /
 * g2646292297b1 / g3306a328b7be / g3cb4124251e1 / gaaa383620ebf）补不了：地址是 build 相关
 * 的，凭空合成只会在真机上绑到错位置，那比缺一条更糟。
 */
class Ek53361SymTableCoverageTest {

    /** v3.3.2 管理器 ko 相对老 ko 新增的导入（ksys_unshare/init_cred 是引擎自己追加的）。 */
    private val lateImports = listOf(
        "__warn_printk",
        "ksys_unshare",
        "init_cred",
        "fsnotify_destroy_group",
        "anon_inode_getfd",
        "mutex_trylock",
    )

    private fun assetsRoot(): File =
        listOf("src/main/assets", "app/src/main/assets")
            .map { File(it) }
            .firstOrNull { it.isDirectory }
            ?: error("找不到 assets 目录（cwd=${File(".").absolutePath}）")

    private val ksyms: File get() = File(assetsRoot(), "payload/ek53361/ksyms")

    private data class Row(val name: String, val addr: String)

    private fun norm(addr: String): String = addr.trim().lowercase().removePrefix("0x")

    /** 精简表（名字 0x地址，# 开头为头注）。重复条目会让绑定结果取决于行序，直接判失败。 */
    private fun tableRows(f: File): List<Row> {
        val rows = mutableListOf<Row>()
        f.forEachLine { raw ->
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) return@forEachLine
            val p = line.split(' ', '\t').filter { it.isNotEmpty() }
            require(p.size >= 2) { "${f.name}: 行格式不对: $line" }
            rows += Row(p[0], norm(p[1]))
        }
        return rows
    }

    /**
     * 全量表三种行格式都吃：kallsyms 原生 "地址 类型 名字"，以及 "名字 0x地址" / "地址 名字"。
     * 只留下 wanted 里的名字，避免把 12 万条全塞进堆里。
     */
    private fun dumpScan(gz: File, wanted: Set<String>): Pair<Int, Map<String, String>> {
        var count = 0
        val found = HashMap<String, String>()
        GZIPInputStream(gz.inputStream().buffered(1 shl 16)).bufferedReader().use { br ->
            while (true) {
                val raw = br.readLine() ?: break
                val line = raw.trim()
                if (line.isEmpty()) continue
                count++
                val p = line.split(' ').filter { it.isNotEmpty() }
                when {
                    p.size >= 3 -> if (p[2] in wanted) found.putIfAbsent(p[2], norm(p[0]))
                    p.size == 2 && p[0].startsWith("0x", ignoreCase = true) ->
                        if (p[1] in wanted) found.putIfAbsent(p[1], norm(p[0]))
                    p.size == 2 && p[1].startsWith("0x", ignoreCase = true) ->
                        if (p[0] in wanted) found.putIfAbsent(p[0], norm(p[1]))
                }
            }
        }
        return count to found
    }

    private fun fullDump(tok: String): File = File(assetsRoot(), "symlib/kallsyms/$tok.ksg")

    private fun tokensWithFullDump(): List<String> =
        (ksyms.listFiles() ?: emptyArray())
            .filter { it.name.endsWith(".ksyms") }
            .map { it.name.removePrefix("ek53361-").removeSuffix(".ksyms") }
            .filter { fullDump(it).isFile }
            .sorted()

    @Test
    fun everyTableEntryAgreesWithItsOwnFullDump() {
        val toks = tokensWithFullDump()
        assertTrue("一张带全量表的精简表都没有？找错目录了", toks.size >= 8)
        val failures = mutableListOf<String>()
        for (tok in toks) {
            val rows = tableRows(File(ksyms, "ek53361-$tok.ksyms"))
            assertTrue("$tok 精简表是空的", rows.isNotEmpty())
            val dup = rows.groupBy { it.name }.filterValues { it.size > 1 }
            if (dup.isNotEmpty()) failures += "$tok: 重复条目 ${dup.keys.take(4)}"
            val (count, found) = dumpScan(fullDump(tok), rows.map { it.name }.toSet())
            if (count < 100_000) failures += "$tok: 全量表只有 $count 行（截断了？）"
            for (r in rows) {
                val addr = found[r.name]
                when {
                    addr == null -> failures += "$tok: 表里的 ${r.name} 在全量表里不存在"
                    addr != r.addr -> failures += "$tok: ${r.name} 表=0x${r.addr} 全量=0x$addr"
                }
            }
        }
        assertTrue("精简表与全量表对不上：\n" + failures.joinToString("\n"), failures.isEmpty())
    }

    @Test
    fun everyTableWithAFullDumpCarriesTheLateManagerImports() {
        val failures = mutableListOf<String>()
        for (tok in tokensWithFullDump()) {
            val names = tableRows(File(ksyms, "ek53361-$tok.ksyms")).map { it.name }.toSet()
            for (n in lateImports) {
                if (n !in names) failures += "$tok: 缺 $n"
            }
        }
        assertTrue("缺 6 个新导入（ko 会 Unknown symbol）：\n" + failures.joinToString("\n"), failures.isEmpty())
    }

    @Test
    fun g142ShipsItsOwnFullTableAndCoversTheManagerModuleImports() {
        val gz = fullDump("g142ddad31e60")
        assertTrue("g142 全量表缺失：${gz.path}", gz.isFile)
        val needed = lateImports.toSet() + setOf(
            "prepare_creds",
            "sized_strscpy",
            "mem_alloc_profiling_key",
        )
        val (count, found) = dumpScan(gz, needed)
        assertTrue("g142 全量表只有 $count 行", count >= 120_000)
        val missed = needed.filter { it !in found }
        assertTrue("g142 全量表缺：$missed", missed.isEmpty())
        for ((name, addr) in found) {
            assertEquals("$name 地址应形如 ffffffc0xxxxxxxx", 16, addr.length)
        }
        // 这条链的 profile/表都在 Ek53361Table 里按 token 挂账，缺一就白跑。
        val entry = Ek53361Table.forKernel("6.12.58-android16-6-g142ddad31e60-abogki576095858-4k")
        assertEquals("g142ddad31e60", entry?.token)
        assertTrue(File(assetsRoot(), Ek53361Table.assetPath(entry!!)).isFile)
    }

    @Test
    fun headerNameCountMatchesTheRealBody() {
        val failures = mutableListOf<String>()
        for (t in (ksyms.listFiles() ?: emptyArray()).filter { it.name.endsWith(".ksyms") }) {
            val body = tableRows(t).size
            val declared = Regex("names=(\\d+)/(\\d+)").findAll(t.readText()).toList()
                .lastOrNull() ?: run { failures += "${t.name}: 头注里没有 names= 计数"; null }
            if (declared == null) continue
            val (a, b) = declared.destructured
            if (a.toInt() != body || b.toInt() != body) {
                failures += "${t.name}: 头注 names=$a/$b，实际 $body 条"
            }
        }
        assertTrue("头注计数漂移：\n" + failures.joinToString("\n"), failures.isEmpty())
    }
}
