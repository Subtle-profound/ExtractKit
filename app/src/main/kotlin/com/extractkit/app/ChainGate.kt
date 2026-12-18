package com.extractkit.app

import android.content.Context

/**
 * 一轮提权的三段（用户 m01283 第 2 条）：推送文件 → 执行提权 → 检查管理器注册。
 * 界面上只认这三个标签，链内部的细粒度进度挂在后面（「② 执行提权 · run ek98260-6.6」）。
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
    /** 通用链：ek98260 族字节，判据是 device.cfg 有没有（内置表命中或已标定）。 */
    UID0,
    /** 标定链本身：不依赖任何表，它就是产出表的那一步。 */
    CALIB,
    EK53361,
    EK99235,
    /** ek99491 tracefs：内置表 / 标定名单 / 本机标定三源任一命中。 */
    EK99491,
}

/** 门口拒绝的两串字：title 上状态栏（最短词），detail 只进日志（用户 m02414）。 */
internal data class GateBlock(val title: String, val detail: String)

internal object ChainGate {

    fun block(ctx: Context, kind: ChainKind, kernel: String): GateBlock? {
        val rel = kernel.ifBlank { "未知内核" }
        return when (kind) {
            ChainKind.CALIB -> null
            // 两件事算「有字节」：① 有 cfgl（内置 profile / 本机标定 / 导入的 device.cfg）；
            // ② 这颗 release 精确命中族内编死常量的随包字节（6.12 三条白名单），后者不读 cfg。
            // 6.6 族不走 ② —— 它要 payload 自己解析 device.cfg，没 cfg 在引擎里必然 NO_CFG。
            ChainKind.UID0 -> {
                val fam = ReleaseMatrix.familyOf(kernel)
                val bundled = fam != null && fam != "6.6" && Payloads.fam(fam, kernel) != null
                if (ConfigGen.cfgBytesForCurrentKernel(ctx) != null || bundled) null
                else GateBlock("缺偏移数据", "内置表里没有 " + rel + "，这颗内核也还没标定成功；先去标定")
            }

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
        }
    }
}