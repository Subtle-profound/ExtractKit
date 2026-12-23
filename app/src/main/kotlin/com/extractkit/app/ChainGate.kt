package com.extractkit.app

import android.content.Context

/**
 * 一轮提权的三段（用户 m01283 第 2 条）：推送文件 → 执行提权 → 检查管理器注册。
 * 界面上只认这三个标签，链内部的细粒度进度挂在后面（「② 执行提权 · run ek99491tracefs」）。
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
    /** CVE-2026-98260：M6+Forge 原生 POSIX timer / k_itimer 链。 */
    EK98260,
}

/** 门口拒绝的两串字：title 上状态栏（最短词），detail 只进日志（用户 m02414）。 */
internal data class GateBlock(val title: String, val detail: String)

internal object ChainGate {

    fun block(ctx: Context, kind: ChainKind, kernel: String): GateBlock? {
        val rel = kernel.ifBlank { "未知内核" }
        return when (kind) {
            ChainKind.EK53361 -> if (Ek53361Table.forKernel(kernel) != null) null
            else {
                val local = EkSymsStore.textFor(ctx, kernel)
                if (local != null && runCatching { Ek53361Gen.build(ctx, kernel, Ek53361Table.kmiOf(kernel), local) }.getOrNull() != null) null
                else if (local != null) GateBlock("缺符号", "EK-53361 本机标定缺少 profile 所需的五个锚点之一，或 KMI 无精确模板；该链不可跑")
                else GateBlock("无内核匹配", "EK-53361 内置表里没有 " + rel + "，本机也还没生成过符号表；先去标定")
            }

            ChainKind.EK99235 -> if (Ek99235Table.forKernel(kernel) != null) null
            else {
                val local = EkSymsStore.textFor(ctx, kernel)
                if (local != null && runCatching { EkProfileForge.forge99235(ctx, kernel, local) }.getOrNull() != null) null
                else if (local != null) GateBlock("缺符号", "EK-99235 本机标定缺少 7 个链接之一，或 BTF 结构字段不完整；该链不可跑")
                else GateBlock("无内核匹配", "EK-99235 内置表里没有 " + rel + "，本机也还没做过一条可用标定；先去标定")
            }

            ChainKind.EK99491 -> if (WacomBuiltin.forKernel(kernel) != null) null
            else if (CalibMatch.profileFor(kernel, WacomCalibrated.RELEASES) != null) null
            else if (WacomCalibStore.bytesFor(ctx, kernel) != null) null
            else GateBlock("无内核匹配", "EK-99491 内置表里没有 " + rel + "，这颗内核也还没做过 wacom 标定")

            ChainKind.EK143204 -> if (Ek143204Table.forRelease(kernel) != null) null
            // 所以 Ek143204Store 也只看全串相等 —— 近似匹配等于把别的 build 的偏移写进写原语。
            else if (Ek143204Store.bytesFor(ctx, kernel) != null) null
            else GateBlock(
                "无内核匹配",
                "EK-143204：" + Ek143204Table.summary() + "；" + rel +
                    " 不在表内，本机也还没标定出它的 profile；上游用 strcmp 整串比对 uname -r，差一个字符就拒跑，" +
                    "不做前缀/KMI 放宽。去「标定」页导入这颗内核的 boot.img 再生成一份",
            )

            ChainKind.EK98260 -> if (Ek98260Runner.profileFor(kind, kernel, ctx) != null) null
            else GateBlock(
                "无内核匹配",
                "EK-98260：内核 " + rel + " 没有随包 profile，本机也还没标定出可用的 17 项 profile；去「标定」页导入这颗内核的 boot.img 再生成一份",
            )
        }
    }
}
