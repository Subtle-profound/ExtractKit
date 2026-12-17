package com.extractkit.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** g142 实图与 symtool 的现代 Kallsyms / BTF 解析对账，外加坏输入必须拒绝。 */
class G142ParserSyncTest {

    private fun fixture(name: String): File {
        var d: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        repeat(8) {
            val cur = d ?: return@repeat
            val f = File(cur, "analysis/k61258/$name")
            if (f.isFile) return f
            d = cur.parentFile
        }
        throw org.junit.AssumptionViolatedException("fixture absent: analysis/k61258/$name（user.dir=${System.getProperty("user.dir")}）")
    }

    private fun readSymtoolSyms(): Map<String, Long> {
        val expected = HashMap<String, Long>(140000)
        fixture("g142.syms.txt").bufferedReader(Charsets.UTF_8).useLines { lines ->
            lines.forEach { line ->
                val t = line.trim()
                if (t.isEmpty()) return@forEach
                val sp = t.indexOf(' ')
                assertTrue("symtool 行格式：$t", sp > 0)
                expected[t.substring(sp + 1)] = java.lang.Long.parseUnsignedLong(t.substring(0, sp), 16)
            }
        }
        return expected
    }

    private fun assertRejected(image: ByteArray, describe: String) {
        val found = try { KallsymsFinder.find(image) } catch (e: Throwable) {
            throw AssertionError("$describe：拒绝坏镜像时不应抛异常", e)
        }
        assertNull("$describe 应被严格现代解析拒绝", found)
    }

    @Test
    fun realImageMatchesSymtool() {
        val image = fixture("g142.Image").readBytes()
        val result = KallsymsFinder.find(image)
        assertNotNull("g142.Image 应走现代布局解析成功", result)
        result!!
        assertEquals(129139, result.numSyms)
        assertEquals(0x16ebb08, result.markersOffset)
        assertEquals(-0x3f80000000L, result.relativeBase) // 0xffffffc080000000 作为有符号 Long
        assertEquals(124508, result.symbols.size)
        assertEquals(result.relativeBase, result.symbols["_text"])
        assertEquals(result.relativeBase + 0x10000L, result.symbols["_stext"])

        val expected = readSymtoolSyms()
        assertEquals("symtool 唯一名数量", 124508, expected.size)
        val mismatches = ArrayList<String>(8)
        for ((name, addr) in expected) {
            if (result.symbols[name] != addr) {
                if (mismatches.size < 8) mismatches.add("$name: symtool=${java.lang.Long.toHexString(addr)} app=${result.symbols[name]?.let { java.lang.Long.toHexString(it) } ?: "<missing>"}")
            }
        }
        for (name in result.symbols.keys) if (name !in expected && mismatches.size < 8) mismatches.add("$name: app 多出")
        assertTrue("与 g142.syms.txt 不一致（前 ${mismatches.size} 条）：${mismatches.joinToString("; ")}", mismatches.isEmpty())
    }

    @Test
    fun modernRejectsTokenIndexMismatch() {
        // i=1 的起点真实是 4；写成 5 仍严格递增且 < 7，但不再等于 parseTokens 的 starts[1]。
        val image = fixture("g142.Image").readBytes()
        val bad = image.copyOf()
        val ti = 0x16ec688
        bad[ti + 2] = 0x05
        bad[ti + 3] = 0x00
        assertRejected(bad, "token_index 不等长")
    }

    @Test
    fun modernRejectsMissingTextSymbol() {
        // token '_'（index 95，表偏移 306）换成 'Q'：名字仍全是 IDENT、mono 不变，但 _text 消失。
        val image = fixture("g142.Image").readBytes()
        val bad = image.copyOf()
        assertEquals(0x5f.toByte(), bad[0x16ec422])
        bad[0x16ec422] = 0x51
        assertRejected(bad, "缺 _text/_stext")
    }

    @Test
    fun modernRejectsBadIdentifierScore() {
        // token 'z'（index 122，表偏移 361）换成 '/'：bad names 3482，mono 不受影响。
        val image = fixture("g142.Image").readBytes()
        val bad = image.copyOf()
        assertEquals(0x7a.toByte(), bad[0x16ec459])
        bad[0x16ec459] = 0x2f
        assertRejected(bad, "bad names > 0")
    }

    @Test
    fun modernRejectsLowMonotonicScore() {
        // offsets 从 i=1001 起偶数位置 0：相邻地址单调率掉到约 77.16%，_text 仍是 base。
        val image = fixture("g142.Image").readBytes()
        val bad = image.copyOf()
        val buf = ByteBuffer.wrap(bad).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 1001 until 60000 step 2) buf.putInt(0x16ec888 + 4 * i, 0)
        assertRejected(bad, "mono < 90%")
    }

    private fun expectBtfRejected(blob: ByteArray, describe: String) {
        try {
            Btf.parse(blob)
            throw AssertionError("$describe：坏 BTF 被接受")
        } catch (_: IllegalArgumentException) {
            // 期望路径：symtool.parse_btf 同口径的严格拒绝。
        }
    }

    @Test
    fun embeddedBtfMatchesSymtoolFixture() {
        val image = fixture("g142.Image").readBytes()
        val expected = fixture("g142.btf").readBytes()
        val extracted = BootImage.extractBtf(image)
        assertNotNull("g142.Image 应切出内嵌 BTF", extracted)
        assertArrayEquals("extractBtf 应逐字节等于 g142.btf", expected, extracted)
        val parsed = Btf.parse(extracted!!)
        assertTrue("解析出的 BTF 类型数应远超测试哨兵", parsed.types.size > 10000)
    }

    @Test
    fun btfRejectsBadHeaderAndBadRecord() {
        val good = fixture("g142.btf").readBytes()
        val badVer = good.copyOf()
        badVer[2] = 2
        expectBtfRejected(badVer, "ver != 1")

        val badHdrLen = good.copyOf()
        ByteBuffer.wrap(badHdrLen).order(ByteOrder.LITTLE_ENDIAN).putInt(4, 25)
        expectBtfRejected(badHdrLen, "hdr_len != 24")

        val badKind = good.copyOf()
        // header 24B，首个 type 记录 info 在 tbase+4，最高字节为 kind 低 5 位 + kflag。
        badKind[24 + 4 + 3] = 21
        expectBtfRejected(badKind, "unknown kind 21")

        val badTypeLen = good.copyOf()
        val origLen = ByteBuffer.wrap(good).order(ByteOrder.LITTLE_ENDIAN).getInt(12)
        ByteBuffer.wrap(badTypeLen).order(ByteOrder.LITTLE_ENDIAN).putInt(12, origLen - 1)
        expectBtfRejected(badTypeLen, "最后一条 type 记录截断")
    }

    @Test
    fun extractBtfSkipsBadCandidateAndChecksEmbeddedRecords() {
        val image = fixture("g142.Image").readBytes()
        val good = fixture("g142.btf").readBytes()
        // 坏版本候选不能让 extractBtf 直接收下；同图中没有第二个合法候选。
        val btfAt = 0x19ffa24
        val badVerImage = image.copyOf()
        assertEquals(1.toByte(), badVerImage[btfAt + 2])
        badVerImage[btfAt + 2] = 2
        assertNull("image 内嵌 BTF ver!=1 应被拒绝", BootImage.extractBtf(badVerImage))

        // 版本/头长/长度门槛都过，但首条记录 kind=21：逐记录解析必须拒，并继续扫描而非返回半截 blob。
        val badRecordImage = image.copyOf()
        badRecordImage[btfAt + 24 + 4 + 3] = 21
        assertNull("image 内嵌 BTF 坏记录应被拒绝", BootImage.extractBtf(badRecordImage))

        // 一个通过粗粒度头检查、但记录非法的前置候选 + 真正的 BTF：应跳过前者找到后者。
        val typeLen = 10008
        val strLen = 1000
        val fake = ByteArray(24 + typeLen + strLen)
        val fb = ByteBuffer.wrap(fake).order(ByteOrder.LITTLE_ENDIAN)
        fb.putShort(0, 0xEB9F.toShort())
        fake[2] = 1
        fb.putInt(4, 24)
        fb.putInt(8, 0)
        fb.putInt(12, typeLen)
        fb.putInt(16, typeLen)
        fb.putInt(20, strLen)
        fake[24 + 4 + 3] = 21
        val combined = fake + good
        val found = BootImage.extractBtf(combined)
        assertNotNull("应跳过坏候选找到后面的真 BTF", found)
        assertArrayEquals(good, found)
    }
}