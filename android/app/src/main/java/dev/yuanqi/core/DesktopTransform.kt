// 元启深空 (yuanqi-shenkong) — Android client: desktop view transform.
//
// Original code written for this project. Pure math, no Android
// imports, so it compiles and unit-tests on a plain JVM.
//
// The remote frame is letterboxed into the view (fitCenter) and
// can then be pinch-zoomed and panned. This class owns that
// mapping both ways:
//
//   view point  = frame point * scale + offset
//   frame point = (view point - offset) / scale
//
// where scale = fitScale * zoom. The old code mapped touches
// with the raw view size and ignored the letterbox, so every
// tap landed offset whenever the aspect ratios differed.

package dev.yuanqi.core

import kotlin.math.max
import kotlin.math.min

class DesktopTransform {
    var viewWidth: Float = 0f
        private set
    var viewHeight: Float = 0f
        private set
    var frameWidth: Int = 0
        private set
    var frameHeight: Int = 0
        private set

    /** User zoom on top of the fit scale; 1 = whole frame visible. */
    var zoom: Float = 1f
        private set

    // Top-left of the frame in view coordinates.
    var offsetX: Float = 0f
        private set
    var offsetY: Float = 0f
        private set

    val fitScale: Float
        get() = if (frameWidth > 0 && frameHeight > 0 && viewWidth > 0 && viewHeight > 0) {
            min(viewWidth / frameWidth, viewHeight / frameHeight)
        } else {
            1f
        }

    val scale: Float get() = fitScale * zoom

    fun setViewSize(w: Float, h: Float) {
        if (w == viewWidth && h == viewHeight) return
        viewWidth = w
        viewHeight = h
        clampOffset()
    }

    /** New frame size (first frame, monitor switch, adaptive scale). */
    fun setFrameSize(w: Int, h: Int) {
        if (w == frameWidth && h == frameHeight) return
        frameWidth = w
        frameHeight = h
        reset()
    }

    fun reset() {
        zoom = 1f
        center()
    }

    private fun center() {
        offsetX = (viewWidth - frameWidth * scale) / 2f
        offsetY = (viewHeight - frameHeight * scale) / 2f
    }

    /**
     * Keep the frame covering the view where it is larger, and
     * centered where it is smaller (letterbox). Panning can
     * never lose the picture off-screen.
     */
    fun clampOffset() {
        if (frameWidth <= 0 || viewWidth <= 0) return
        val w = frameWidth * scale
        val h = frameHeight * scale
        offsetX = if (w <= viewWidth) {
            (viewWidth - w) / 2f
        } else {
            offsetX.coerceIn(viewWidth - w, 0f)
        }
        offsetY = if (h <= viewHeight) {
            (viewHeight - h) / 2f
        } else {
            offsetY.coerceIn(viewHeight - h, 0f)
        }
    }

    /** View point -> frame pixel, or null outside the frame. */
    fun viewToFrame(vx: Float, vy: Float): IntArray? {
        if (frameWidth <= 0) return null
        val fx = (vx - offsetX) / scale
        val fy = (vy - offsetY) / scale
        // Half-pixel tolerance: float fit math can put the
        // picture edge a hair inside the view edge.
        if (fx < -0.5f || fy < -0.5f || fx >= frameWidth || fy >= frameHeight) return null
        return intArrayOf(
            fx.toInt().coerceIn(0, frameWidth - 1),
            fy.toInt().coerceIn(0, frameHeight - 1)
        )
    }

    /** View point -> frame pixel clamped into the frame (drags). */
    fun viewToFrameClamped(vx: Float, vy: Float): IntArray {
        val fx = ((vx - offsetX) / scale).toInt().coerceIn(0, max(0, frameWidth - 1))
        val fy = ((vy - offsetY) / scale).toInt().coerceIn(0, max(0, frameHeight - 1))
        return intArrayOf(fx, fy)
    }

    /** Frame pixel -> view point (cursor overlay). */
    fun frameToView(fx: Float, fy: Float): FloatArray =
        floatArrayOf(fx * scale + offsetX, fy * scale + offsetY)

    /**
     * Pinch: multiply zoom by [factor] keeping the frame point
     * under the pinch focus fixed on screen.
     */
    fun pinch(focusX: Float, focusY: Float, factor: Float) {
        if (frameWidth <= 0 || factor <= 0f) return
        val newZoom = (zoom * factor).coerceIn(1f, MAX_ZOOM)
        if (newZoom == zoom) return
        val ratio = newZoom / zoom
        offsetX = focusX - (focusX - offsetX) * ratio
        offsetY = focusY - (focusY - offsetY) * ratio
        zoom = newZoom
        clampOffset()
    }

    /** Pan by a view-space delta (two-finger drag while zoomed). */
    fun pan(dx: Float, dy: Float) {
        offsetX += dx
        offsetY += dy
        clampOffset()
    }

    companion object {
        const val MAX_ZOOM = 5f
    }
}
