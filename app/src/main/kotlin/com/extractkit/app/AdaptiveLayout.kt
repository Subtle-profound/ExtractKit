package com.extractkit.app

import android.view.WindowManager
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.Density

/** Reference viewport of the original phone UI: 1264 x 2800 physical pixels at 560 dpi. */
internal const val REFERENCE_DENSITY = 3.5f
internal const val REFERENCE_PORTRAIT_WIDTH_PX = 1264f
internal const val REFERENCE_PORTRAIT_HEIGHT_PX = 2800f

/**
 * Maps the current window resolution onto the reference viewport with one uniform scale.
 * Density contracts use physical pixels here: changing the device DPI alone must not change
 * the rendered pixel proportions. The user font scale is kept for accessibility; all dp/sp
 * values, strokes and animated distances then scale together inside the composition.
 */
internal fun adaptiveScreenDensity(widthPx: Int, heightPx: Int, fontScale: Float): Density {
    if (widthPx <= 0 || heightPx <= 0) return Density(REFERENCE_DENSITY, fontScale)
    val portrait = widthPx <= heightPx
    val referenceWidth = if (portrait) REFERENCE_PORTRAIT_WIDTH_PX else REFERENCE_PORTRAIT_HEIGHT_PX
    val referenceHeight = if (portrait) REFERENCE_PORTRAIT_HEIGHT_PX else REFERENCE_PORTRAIT_WIDTH_PX
    val scale = minOf(widthPx / referenceWidth, heightPx / referenceHeight)
    return Density(REFERENCE_DENSITY * scale, fontScale)
}

/** Provides the resolution-adaptive density to every ExtractKit screen, sheet and overlay. */
@Composable
internal fun AdaptiveScreen(content: @Composable () -> Unit) {
    val view = LocalView.current
    val system = LocalDensity.current
    val configuration = LocalConfiguration.current
    val bounds = remember(view, configuration) {
        runCatching {
            val wm = view.context.getSystemService(WindowManager::class.java)
            wm.currentWindowMetrics.bounds
        }.getOrNull()
    }
    val metrics = view.resources.displayMetrics
    val widthPx = bounds?.width()?.takeIf { it > 0 } ?: metrics.widthPixels
    val heightPx = bounds?.height()?.takeIf { it > 0 } ?: metrics.heightPixels
    val adaptive = remember(widthPx, heightPx, system.fontScale) {
        adaptiveScreenDensity(widthPx, heightPx, system.fontScale)
    }
    CompositionLocalProvider(LocalDensity provides adaptive) { content() }
}
