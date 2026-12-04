// 元启深空 (yuanqi-shenkong) — Android client: live traffic graph.
//
// Original code written for this project. A small custom Canvas view:
// two rate curves over a bounded ~2-minute window (one sample per
// second), upload in gold, download in cyan — the logo's colours —
// each with a translucent fill under the line, faint grid lines, and
// the current scale labelled by the surrounding card. The view holds
// no history of its own; the activity feeds it a snapshot of the
// bounded ring in SessionState once a second.

package dev.yuanqi.app

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.util.AttributeSet
import android.view.View
import androidx.core.content.ContextCompat

class TrafficGraphView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null
) : View(context, attrs) {

    private var samples: List<TrafficSample> = emptyList()

    private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(46, 167, 163, 199)
        strokeWidth = 1f
        style = Paint.Style.STROKE
    }
    private val upLinePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = ContextCompat.getColor(context, R.color.ys_gold)
        strokeWidth = 3f
        style = Paint.Style.STROKE
        strokeJoin = Paint.Join.ROUND
        strokeCap = Paint.Cap.ROUND
    }
    private val downLinePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = ContextCompat.getColor(context, R.color.ys_cyan)
        strokeWidth = 3f
        style = Paint.Style.STROKE
        strokeJoin = Paint.Join.ROUND
        strokeCap = Paint.Cap.ROUND
    }
    private val upFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(52, 232, 184, 75)
        style = Paint.Style.FILL
    }
    private val downFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(46, 45, 212, 232)
        style = Paint.Style.FILL
    }

    /** Replace the plotted window (oldest first) and redraw. */
    fun setSamples(next: List<TrafficSample>) {
        samples = next
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        // Grid: three horizontal lines.
        for (i in 1..3) {
            val y = h * i / 4f
            canvas.drawLine(0f, y, w, y, gridPaint)
        }
        if (samples.size < 2) return

        // Auto-scale to the window peak, with a floor so an idle line
        // sits at the bottom instead of amplifying noise.
        var peak = MIN_SCALE_BYTES_PER_SEC
        for (s in samples) {
            if (s.upRate > peak) peak = s.upRate
            if (s.downRate > peak) peak = s.downRate
        }
        val capacity = SessionState.MAX_TRAFFIC_SAMPLES
        val stepX = w / (capacity - 1).coerceAtLeast(1)
        // Right-align: the newest sample is always at the right edge.
        val startX = w - stepX * (samples.size - 1)

        drawSeries(canvas, samples.map { it.downRate }, peak, startX, stepX, h, downFillPaint, downLinePaint)
        drawSeries(canvas, samples.map { it.upRate }, peak, startX, stepX, h, upFillPaint, upLinePaint)
    }

    private fun drawSeries(
        canvas: Canvas,
        values: List<Long>,
        peak: Long,
        startX: Float,
        stepX: Float,
        h: Float,
        fillPaint: Paint,
        linePaint: Paint
    ) {
        val line = Path()
        val fill = Path()
        values.forEachIndexed { i, v ->
            val x = startX + stepX * i
            val y = h - (v.toFloat() / peak.toFloat()) * (h - 4f) - 2f
            if (i == 0) {
                line.moveTo(x, y)
                fill.moveTo(x, h)
                fill.lineTo(x, y)
            } else {
                line.lineTo(x, y)
                fill.lineTo(x, y)
            }
        }
        val lastX = startX + stepX * (values.size - 1)
        fill.lineTo(lastX, h)
        fill.close()
        canvas.drawPath(fill, fillPaint)
        canvas.drawPath(line, linePaint)
    }

    companion object {
        /** 1 KiB/s floor for the auto-scale. */
        private const val MIN_SCALE_BYTES_PER_SEC = 1024L
    }
}
