package com.extractkit.app

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 标定不是“符号表存盘即放行”：五条链都要按真实生成器验证，缺锚点/布局的链单独标不可跑。 */
class CalibrationChainProfilesTest {
    private fun source(rel: String): String =
        listOf("src/main/$rel", "app/src/main/$rel").map(::File).firstOrNull { it.isFile }?.readText()
            ?.replace("\r\n", "\n")
            ?: error("找不到 $rel（cwd=" + File(".").absolutePath + "）")

    @Test fun calibrationRunsBothLocalProfileGenerators() {
        val src = source("kotlin/com/extractkit/app/CalibrationModel.kt")
        val saveAt = src.indexOf("EkSymsStore.save(")
        val p53361At = src.indexOf("Ek53361Gen.build(app, release, Ek53361Table.kmiOf(release), ekSymsBytes)", saveAt)
        val p99235At = src.indexOf("EkProfileForge.forge99235Text(release, ekSymsBytes, ek99235Layout)", saveAt)
        assertTrue("53361 生成器必须在符号表存盘后实际运行", saveAt >= 0 && p53361At > saveAt)
        assertTrue("99235 生成器必须在符号表存盘后实际运行", saveAt >= 0 && p99235At > saveAt)
        assertTrue("53361 生成失败不能标 ✓", src.contains("c53361 = \"缺符号或 KMI 模板（不可跑）\""))
        assertTrue("99235 生成失败不能标 ✓", src.contains("c99235 = if (ek99235Layout == null) \"缺 BTF 字段（不可跑）\" else \"缺符号：需 7 个链接（不可跑）\""))
        assertFalse("存下符号表就直接宣布 53361 ✓", src.contains("c53361 = \"✓ \" + syms.size + \" 个符号\""))
    }

    @Test fun gateRejectsLocalProfileWhenRealGeneratorFails() {
        val src = source("kotlin/com/extractkit/app/ChainGate.kt")
        assertTrue("53361 门禁必须跑完整候选生成", src.contains("Ek53361Gen.build(ctx, kernel, Ek53361Table.kmiOf(kernel), local)"))
        assertTrue("53361 缺锚点单独报缺符号", src.contains("EK-53361 本机标定缺少 profile 所需的五个锚点之一，或 KMI 无精确模板"))
        assertTrue("99235 门禁必须跑完整剖面生成", src.contains("EkProfileForge.forge99235(ctx, kernel, local)"))
        assertTrue("99235 缺链接单独报缺符号", src.contains("EK-99235 本机标定缺少 7 个链接之一"))
        assertFalse("98260 门禁不能再声称仅随包 kbuild", src.contains("仅支持随包 kbuild"))
    }
}