package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/** Replays the on-device 97935 calibrator over real raw images and bundled profiles. */
class Ek97935CalibrationReplayTest {
    private val rawDir = File("D:/deepseek work/analysis/boot-adapt-20261221/raw2")
    private val dir = File("src/main/assets/payload/ek97935/profiles")

    private fun check(releaseFile: String, profile: String, pointer: String, numeric: String) {
        val f = File(rawDir, releaseFile)
        assumeTrue("real image not available: ${f.path}", f.isFile)
        val image = f.readBytes()
        val found = KallsymsFinder.find(image) { _ -> } ?: error("no embedded kallsyms")
        val btf = Btf.parse(BootImage.extractBtf(image) ?: error("no embedded BTF"))
        val release = File(dir, profile).readLines().first { it.startsWith("profile.kernel_release=") }.substringAfter('=').trim()
        val p = File(dir, pointer).readText(); val n = File(dir, numeric).readText()
        val built = Ek97935Calibrator.derive(release, image, btf, found.symbols, p, n)
        assertTrue("derive failed: ${built.reason}", built.ok)
        assertTrue("derived profile must pass the save-time validator", Ek97935Profiles.validText(built.profile!!, release))
        val tmpDir = java.nio.file.Files.createTempDirectory("ek97935-profile-test").toFile()
        try {
            assertTrue("derived profile must be writable", Ek97935Profiles.saveTo(tmpDir, release, built.profile!!))
            assertEquals(built.profile, Ek97935Profiles.loadFrom(tmpDir, { null }, release)?.toString(Charsets.UTF_8))
        } finally { tmpDir.deleteRecursively() }
        // Bundled profiles were rendered with the offline label; on-device marks its provenance.
        val actual = built.profile!!.replace("profile.build=on-device-boot-calibration", "profile.build=static-boot-calibration")
        assertTrue(built.profile!!.contains("profile.build=on-device-boot-calibration"))
        fun values(text: String): Map<String,String> = text.lines().filter { it.isNotBlank() && !it.trimStart().startsWith("#") }.associate { it.substringBefore('=').trim() to it.substringAfter('=').trim() }
        val expectedMap = values(File(dir, profile).readText())
        val actualMap = values(actual)
        if (actualMap != expectedMap) {
            val diffs = (expectedMap.keys + actualMap.keys).toSortedSet().filter { expectedMap[it] != actualMap[it] }.joinToString("\n") { "$it: bundled=${expectedMap[it]} built=${actualMap[it]}" }
            error("calibrated profile drift:\n$diffs")
        }
        assertEquals(expectedMap, actualMap)
    }

    @Test fun bundledProfilesPassRuntimeValidationAndLoad() {
        for (f in dir.listFiles { p -> p.name.endsWith(".profile") }!!) {
            val text = f.readText()
            val rel = text.lines().first { it.trimStart().startsWith("profile.kernel_release=") }.substringAfter('=').trim()
            assertTrue(f.name + " must parse", Ek97935Profiles.validText(text, rel))
            assertTrue(f.name + " must load from bundle", Ek97935Profiles.loadFrom(java.io.File("missing-local-dir"), { f.readBytes() }, rel) != null)
            assertTrue(f.name + " numeric typo must be rejected", !Ek97935Profiles.validText(text.replace(Regex("layout\\.cred\\.uid=0x[0-9a-f]+"), "layout.cred.uid=eight"), rel))
            assertTrue(f.name + " duplicate must be rejected", !Ek97935Profiles.validText(text + "tuning.spray_count=1\n", rel))
        }
    }

    @Test fun reproducesSixTwelveBundledProfile() = check("6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k.Image", "ek97935-gdf8d34cadbf7.profile", "ek97935-gdf8d34cadbf7.profile", "ek97935-gdf8d34cadbf7.profile")
    @Test fun reproducesFiveFifteenNumericBundledProfile() = check("5.15.197-g6cd3806ca286-dirty.Image", "ek97935-g6cd3806ca286.profile", "ek97935-gdf8d34cadbf7.profile", "ek97935-g6cd3806ca286.profile")
}
