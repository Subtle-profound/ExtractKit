package com.extractkit.app

import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.junit.Assert.assertEquals
import org.junit.Test

class AdaptiveLayoutTest {
    @Test fun referencePhoneKeepsExactlySamePixelLayout() {
        val adaptive = adaptiveScreenDensity(1264, 2800, fontScale = 1f)
        val original = Density(3.5f, 1f)
        assertEquals(3.5f, adaptive.density, 0.00001f)
        assertEquals(with(original) { 50.dp.toPx() }, with(adaptive) { 50.dp.toPx() }, 0.0001f)
        assertEquals(with(original) { 32.sp.toPx() }, with(adaptive) { 32.sp.toPx() }, 0.0001f)
    }

    @Test fun smallerPhoneScalesEveryDpAndSpByWidth() {
        val adaptive = adaptiveScreenDensity(1080, 2400, fontScale = 1.2f)
        val expectedScale = 1080f / 1264f
        assertEquals(3.5f * expectedScale, adaptive.density, 0.00001f)
        assertEquals(1.2f, adaptive.fontScale, 0.00001f)
        val original = Density(3.5f, 1.2f)
        assertEquals(with(original) { 56.dp.toPx() } * expectedScale, with(adaptive) { 56.dp.toPx() }, 0.001f)
        assertEquals(with(original) { 17.sp.toPx() } * expectedScale, with(adaptive) { 17.sp.toPx() }, 0.001f)
        assertEquals(1080f, with(adaptive) { 1080f.toDp().value } * adaptive.density, 0.01f)
    }

    @Test fun landscapeUsesTheSameReferenceRotated() {
        val adaptive = adaptiveScreenDensity(2800, 1264, fontScale = 1f)
        assertEquals(3.5f, adaptive.density, 0.00001f)
        assertEquals(800f, 2800f / adaptive.density, 0.0001f)
        assertEquals(361.14285f, 1264f / adaptive.density, 0.001f)
    }

    @Test fun lowerResolutionAndTabletScaleUpOrDownWithoutChangingAspectRatio() {
        val small = adaptiveScreenDensity(720, 1600, fontScale = 1f)
        val expectedScale = 720f / 1264f
        assertEquals(3.5f * expectedScale, small.density, 0.00001f)
        assertEquals(361.14285f, 720f / small.density, 0.001f)
        assertEquals(1600f / (3.5f * expectedScale), 1600f / small.density, 0.001f)
        val tablet = adaptiveScreenDensity(1600, 2560, fontScale = 1f)
        assertEquals(3.2f, tablet.density, 0.0001f)
        assertEquals(500f, 1600f / tablet.density, 0.001f)
        assertEquals(800f, 2560f / tablet.density, 0.001f)
    }

    @Test fun zeroSizedTransientWindowFallsBackToReferenceDensity() {
        assertEquals(3.5f, adaptiveScreenDensity(0, 0, fontScale = 1.3f).density, 0.00001f)
        assertEquals(1.3f, adaptiveScreenDensity(0, 0, fontScale = 1.3f).fontScale, 0.00001f)
    }
}
