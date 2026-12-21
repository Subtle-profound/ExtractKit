package com.extractkit.app

import androidx.compose.runtime.Composable

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import top.yukonga.miuix.kmp.blur.LayerBackdrop

/** KernelSU 同源：顶栏毛玻璃带一直延伸到状态栏顶部，全宽无空隙，与标题共用同一个 backdrop。 */
@Composable
internal fun StatusBarFrost(
    backdrop: LayerBackdrop,
    maskColor: Color,
    headerHeight: Dp,
    active: Boolean = true,
) {
    HeaderFrostBand(backdrop, maskColor, headerHeight, active)
}