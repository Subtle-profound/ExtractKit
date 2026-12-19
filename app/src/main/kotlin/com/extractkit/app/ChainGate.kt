package com.extractkit.app

import android.content.Context

/**
 * 一轮提权的三段（用户 m01283 第 2 条）：推送文件 → 执行提权 → 检查管理器注册。
 * 界面上只认这三个标签，链内部的细粒度进度挂在后面（「② 执行提权 · run ek98260」）。
 */
enum class RunPhase(val label: String) {
    PREPARE("① 推送文件"),
    EXEC("② 执行提权"),
    CHECK("③ 检查管理器注册"),
}

/**
 * 用户要求（m01283 第 7 条）：一条链能不能在**这颗内核**上跑，只看两件事 ——
 *
 *   1. 这条链的内置表里有当前内核（随包带着对应字节）；
 *   2. 或者这颗内核已经在本机成功标定过（产出过 cfg / profile / 符号表）。
 *
 * 别的都不是「能不能跑」：tracefs 挂没挂上、/proc/modules 读不读得到、su 在不在，
 * 都是执行期的事，应该在跑起来之后按失败原因报，不能在起跑前拿它们挡人。
 *
 * 返回 null = 能跑；非空 = 不能跑的原因（短词 + 长句，见 GateBlock）。
 */
internal enum class ChainKind {
    /** 通用链：9.681 起全内核只有 ek98260 这一份字节，判据是 device.cfg 有没有（内置表命中或已标定）。 */
    UID0,
    EK53361,
    EK99235,
    /** ek99491 tracefs：内置表 / 标定名单 / 本机标定三源任一命中。 */
    EK99491,
    /**
     * EK-143204（第五条链，CVE-2026-143204 TCP OOO-queue UAF）。
     * 与其他链不同，上游 uar 用 strcmp 整串比对 uname -r，所以只认 release 全等：
     * 表里没有就没有 profile，现场也生成不出来（要镜像的 kallsyms + BTF）。
     */
    EK143204,
}

/** 门口拒绝的两串字：title 上状态栏（最短词），detail 只进日志（用户 m02414）。 */
internal data class GateBlock(val title: String, val detail: String)

internal object ChainGate {

    fun block(ctx: Context, kind: ChainKind, kernel: String): GateBlock? {
        val rel = kernel.ifBlank { "未知内核" }
        return when (kind) {
            // 9.681（用户 m09180）：随包只剩一份全内核通用的 ek98260，它的结构偏移全部来自
            // device.cfg —— 所以「有字节」等价于「有 cfg」（内置 profile / 本机标定 / 导入的 cfg）。
            ChainKind.UID0 -> if (ConfigGen.cfgBytesForCurrentKernel(ctx) != null) null
            else GateBlock("缺偏移数据", "内置表里没有 " + rel + "，这颗内核也还没标定成功；先去标定")

            ChainKind.EK53361 -> if (Ek53361Table.forKernel(kernel) != null) null
            else if (EkSymsStore.textFor(ctx, kernel) != null) null
            else GateBlock("无内核匹配", "EK-53361 内置表里没有 " + rel + "，本机也还没生成过符号表；先去标定")

            ChainKind.EK99235 -> if (Ek99235Table.forKernel(kernel) != null) null
            else if (EkSymsStore.textFor(ctx, kernel) != null) null
            else GateBlock("无内核匹配", "EK-99235 内置表里没有 " + rel + "，本机也还没做过一条可用标定")

            ChainKind.EK99491 -> if (WacomBuiltin.forKernel(kernel) != null) null
            else if (CalibMatch.profileFor(kernel, WacomCalibrated.RELEASES) != null) null
            else if (WacomCalibStore.bytesFor(ctx, kernel) != null) null
            else GateBlock("无内核匹配", "EK-99491 内置表里没有 " + rel + "，这颗内核也还没做过 wacom 标定")

            ChainKind.EK143204 -> if (Ek143204Table.forRelease(kernel) != null) null
            else GateBlock(
                "无内核匹配",
                "EK-143204 内置表里有 " + Ek143204Table.ENTRIES.size + " 条 per-build profile（" +
                    Ek143204Table.summary() + "），" + rel +
                    " 不在表内；上游用 strcmp 整串比对 uname -r，差一个字符就拒跑，不做前缀/KMI 放宽",
            )
        }
    }
}