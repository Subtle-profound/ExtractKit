package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/**
 * 9.755：WacomCalib 委托上游 tracefs 105 键生成器；真实 g554 镜像的 BTF/kallsyms
 * 派生全部字段。9.766：legacy 直接调用 kmem_cache_alloc 的真实返回地址也写入档案。
 */
class WacomCalibTest {
    private val k = "6.6.118-android15-8-g554929766a0d-abogki544555896-4k"
    private val imgPath = "D:/deepseek work/refdata/boot_new_unknown.kernel"

    private class Real(
        val image: ByteArray,
        val syms: Map<String, Long>,
        val base: Long,
        val btf: Btf,
    )

    private fun template(): String {
        val f = File("src/main/assets/payload/ek99491tracefs/ek99491tracefs-profile-6.6.json")
        assertTrue("模板不见了: " + f.absolutePath, f.isFile)
        return f.readText()
    }

    private fun real(): Real? {
        val f = File(imgPath)
        if (!f.isFile) return null
        val image = f.readBytes()
        val found = KallsymsFinder.find(image) { _ -> } ?: return null
        val blob = BootImage.extractBtf(image) ?: return null
        return Real(image, found.symbols, found.relativeBase, Btf.parse(blob))
    }

    private fun build(r: Real?, release: String = k, override: Int = 0): WacomCalib.Built {
        requireNotNull(r)
        return WacomCalib.build(
            template = template(),
            release = release,
            pageSize = 4096,
            image = r.image,
            relativeBase = r.base,
            symbols = r.syms,
            btf = r.btf,
            credSiteOverride = override,
        )
    }

    @Test
    fun derivesEveryKeyThePayloadNeeds() {
        val r = real()
        assumeTrue("没有 " + imgPath + "，跳过真镜像用例", r != null)
        val b = build(r)
        assertEquals("problems: " + b.problems.joinToString(" | "), 0, b.problems.size)
        val json = b.json
        // 符号地址来自 kallsyms，必须原样写进去（大写/无前缀都不行）
        assertTrue(json.contains("0xffffffc080eaf028"))
        assertTrue(json.contains("0xffffffc08214a140"))
        // cap 位图来自镜像里的 cap_last_cap 变量
        assertTrue(json.contains("2199023255551"))
        // 6.6 没有 input_handle_events_default：未用槽由真实 input_inject_event 回退填充。
        assertTrue(json.contains("\"sym_ihe_default\": \"0xffffffc0803125d8\""))
        // 上游新引擎的 KCFI oracle 只在真正有 handle_events 的 6.12 路径启用。
        assertTrue(json.contains("\"kcfi_handle_events\": 0"))
        assertTrue("g554 prepare_creds BL kmem_cache_alloc return site", json.contains("\"cred_site_low21\": 230488"))
        assertTrue(json.contains(k))
        assertTrue("derived=" + b.derived, b.derived > 40)
    }

    @Test
    fun overrideWinsOverDisassembly() {
        val r = real()
        assumeTrue("没有 " + imgPath + "，跳过真镜像用例", r != null)
        val b = build(r, override = 123456)
        assertTrue(b.json.contains("123456"))
    }

    @Test
    fun validatorRejectsAWrongCapMask() {
        val r = real()
        assumeTrue("没有 " + imgPath + "，跳过真镜像用例", r != null)
        val bad = build(r).json.replace("2199023255551", "1")
        assertTrue(WacomCalib.validate(bad).any { it.contains("cap_full_mask") })
    }

    @Test
    fun validatorRejectsAMissingSymbol() {
        val r = real()
        assumeTrue("没有 " + imgPath + "，跳过真镜像用例", r != null)
        val bad = build(r).json.replace("0xffffffc0822bf820", "0x0")
        assertTrue(WacomCalib.validate(bad).any { it.contains("sym_input_dev_list") })
    }

    @Test
    fun staleCacheProfileIsRejectedButPinnedG554IsAccepted() {
        val entry = WacomBuiltin.forKernel(k)
        assertTrue("g554 built-in entry missing", entry != null)
        val bytes = File("src/main/assets/" + entry!!.asset).readBytes()
        assertTrue(WacomCalibStore.usableProfile(bytes, k) != null)
        val current = String(bytes, Charsets.UTF_8)
        // 旧 private direct-vals 档案的额外键必须整体拒绝，强迫使用新标定缓存。
        val old = current.trimEnd().dropLast(1) + ", \"input_dev_sw_off\": 448\n}\n"
        assertTrue("stale fixture must carry the retired field", old != current && old.contains("\"input_dev_sw_off\""))
        assertTrue(WacomCalib.validate(old).any { it.contains("unknown profile key: input_dev_sw_off") })
        assertEquals(null, WacomCalibStore.usableProfile(old.toByteArray(Charsets.UTF_8), k))
        assertEquals(null, WacomCalibStore.usableProfile(bytes, k.replace("g554", "g555")))
        assertEquals(null, WacomCalibStore.usableProfile(bytes + " ".repeat(WacomCalib.MAX_PROFILE_BYTES).toByteArray(Charsets.UTF_8), k))
        assertEquals(null, WacomCalibStore.usableProfile(byteArrayOf(0x7b, 0xc3.toByte(), 0x28, 0x7d), k))
    }

    @Test
    fun duplicateKeyAndNonPointerSymbolsAreRejected() {
        val entry = WacomBuiltin.forKernel(k)!!
        val current = File("src/main/assets/" + entry.asset).readText()
        val dup = current.trimEnd().dropLast(1) + ", \"cred_site_low21\": 0\n}\n"
        assertTrue(WacomCalib.validate(dup).any { it.contains("duplicate profile key: cred_site_low21") })
        val badWorker = current.replace("\"sym_uhid_worker\": \"0xffffff", "\"sym_uhid_worker\": \"0x000001")
        assertTrue(WacomCalib.validate(badWorker).any { it.contains("sym_uhid_worker") })
        val badSymbol = current.replace("0xffffffc0803125d8", "0x000001")
        assertTrue(badSymbol != current && WacomCalib.validate(badSymbol).any { it.contains("sym_ihe_default") })
    }

    @Test
    fun validatorMirrorsCBuffersAndCredentialLayoutBounds() {
        val entry = WacomBuiltin.forKernel(k)!!
        val current = File("src/main/assets/" + entry.asset).readText()
        assertTrue(WacomCalib.validate(current).toString(), WacomCalib.validate(current).isEmpty())
        // Credential offsets must fit the allocation width; cred_req and cred_bytes agree.
        val tight = current.replace("\"cred_bytes\": 184", "\"cred_bytes\": 80")
        assertTrue(tight != current && WacomCalib.validate(tight).any { it.contains("cred layout exceeds cred_bytes") })
        val badRcu = current.replace(Regex("\"cred_rcu_off\": \\d+"), "\"cred_rcu_off\": 184")
        assertTrue(badRcu != current && WacomCalib.validate(badRcu).any { it.contains("cred layout exceeds cred_bytes: cred_rcu_off") })
        val longValue = current.replace(Regex("\"label\": \"[^\"]*\""), "\"label\": \"" + "x".repeat(128) + "\"")
        assertTrue(WacomCalib.validate(longValue).any { it.contains("value too long for label") })
        val longKey = current.trimEnd().dropLast(1) + ", \"" + "k".repeat(96) + "\": 0\n}\n"
        assertTrue(WacomCalib.validate(longKey).any { it.contains("key exceeds 95") })
        val escaped = current.replace("\"cve\": \"CVE-2026-99491\"", "\"cve\": \"CVE-2026\\99491\"")
        assertTrue(escaped != current && WacomCalib.validate(escaped).any { it.contains("escape") })
        val float = current.replace(Regex("\"page_size\": [0-9]+"), "\"page_size\": 4096.0")
        assertTrue(WacomCalib.validate(float).any { it.contains("plain decimal/hex") })
    }

    @Test
    fun emptyReleaseIsRejected() {
        val b = WacomCalib.build(template(), "?", 4096, ByteArray(0), 0L, emptyMap(), null)
        assertTrue(!b.ok)
        assertTrue(b.problems.any { it.contains("release") })
    }
}
