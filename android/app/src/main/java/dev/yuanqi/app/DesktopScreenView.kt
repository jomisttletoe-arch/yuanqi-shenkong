// 元启深空 (yuanqi-shenkong) — Android client: remote desktop view.
//
// Original code written for this project. Draws the latest
// remote frame letterboxed (fitCenter) with pinch zoom + pan
// via DesktopTransform, and the remote cursor as a locally
// drawn arrow (capture excludes the cursor sprite; its
// position arrives on DesktopCursor frames). Touch handling
// lives in DesktopFragment; this view only renders and owns
// the transform.

package dev.yuanqi.app

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.util.AttributeSet
import android.view.View
import dev.yuanqi.core.DesktopTransform

class DesktopScreenView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null
) : View(context, attrs) {

    val transform = DesktopTransform()

    private var bitmap: Bitmap? = null
    private var cursorX = 0
    private var cursorY = 0
    private var cursorVisible = false

    private val bitmapPaint = Paint(Paint.FILTER_BITMAP_FLAG)
    private val cursorFill = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE
        style = Paint.Style.FILL
    }
    private val cursorEdge = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.BLACK
        style = Paint.Style.STROKE
        strokeWidth = 2f
    }
    private val dest = RectF()
    private val cursorPath = Path()

    /** Show the newest frame; stale ones never queue up here. */
    fun showFrame(frame: Bitmap) {
        bitmap = frame
        transform.setFrameSize(frame.width, frame.height)
        invalidate()
    }

    fun showCursor(x: Int, y: Int, visible: Boolean) {
        cursorX = x
        cursorY = y
        cursorVisible = visible
        invalidate()
    }

    fun clearFrame() {
        bitmap = null
        cursorVisible = false
        invalidate()
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        transform.setViewSize(w.toFloat(), h.toFloat())
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val frame = bitmap ?: return
        val t = transform
        if (t.frameWidth <= 0) return
        dest.set(
            t.offsetX,
            t.offsetY,
            t.offsetX + t.frameWidth * t.scale,
            t.offsetY + t.frameHeight * t.scale
        )
        canvas.drawBitmap(frame, null, dest, bitmapPaint)
        if (cursorVisible) {
            val p = t.frameToView(cursorX.toFloat(), cursorY.toFloat())
            // Classic arrow, tip at the pointer position.
            val s = 1.6f
            cursorPath.reset()
            cursorPath.moveTo(p[0], p[1])
            cursorPath.lineTo(p[0], p[1] + 16f * s)
            cursorPath.lineTo(p[0] + 4.5f * s, p[1] + 12f * s)
            cursorPath.lineTo(p[0] + 7f * s, p[1] + 18f * s)
            cursorPath.lineTo(p[0] + 9.5f * s, p[1] + 17f * s)
            cursorPath.lineTo(p[0] + 7f * s, p[1] + 11f * s)
            cursorPath.lineTo(p[0] + 12f * s, p[1] + 11f * s)
            cursorPath.close()
            canvas.drawPath(cursorPath, cursorFill)
            canvas.drawPath(cursorPath, cursorEdge)
        }
    }
}
