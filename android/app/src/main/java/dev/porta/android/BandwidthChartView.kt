package dev.porta.android

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.Typeface
import android.view.View
import java.util.Locale
import kotlin.math.max

internal class BandwidthChartView(context: Context) : View(context) {
    private val downloadSamples = ArrayDeque<Long>()
    private val uploadSamples = ArrayDeque<Long>()
    private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(46, 148, 163, 184)
        strokeWidth = dp(1f)
        style = Paint.Style.STROKE
        pathEffect = DashPathEffect(floatArrayOf(dp(4f), dp(4f)), 0f)
    }
    private val downloadColor = Color.rgb(110, 231, 183)
    private val uploadColor = Color.rgb(96, 165, 250)
    private val downloadPaint = linePaint(downloadColor)
    private val uploadPaint = linePaint(uploadColor)
    private val downloadFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val uploadFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val dotHaloPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val peakTextPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.rgb(148, 163, 184)
        textSize = dp(10f)
        typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
    }
    private val peakBgPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(190, 8, 17, 31)
        style = Paint.Style.FILL
    }
    private val peakRect = RectF()
    private val gridPath = Path()

    fun addSample(downloadBytesPerSecond: Long, uploadBytesPerSecond: Long) {
        append(downloadSamples, downloadBytesPerSecond)
        append(uploadSamples, uploadBytesPerSecond)
        invalidate()
    }

    fun reset() {
        downloadSamples.clear()
        uploadSamples.clear()
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val chartWidth = width.toFloat()
        val chartHeight = height.toFloat()
        if (chartWidth <= 0f || chartHeight <= 0f) return

        for (line in 1..3) {
            val y = chartHeight * line / 4f
            gridPath.reset()
            gridPath.moveTo(0f, y)
            gridPath.lineTo(chartWidth, y)
            canvas.drawPath(gridPath, gridPaint)
        }

        val rawMax = max(
            downloadSamples.maxOrNull() ?: 0L,
            uploadSamples.maxOrNull() ?: 0L,
        )
        val ceiling = max(MINIMUM_SCALE, rawMax)

        drawSeries(
            canvas,
            downloadSamples,
            ceiling,
            downloadPaint,
            downloadFillPaint,
            downloadColor,
            Color.argb(64, 110, 231, 183),
            chartWidth,
            chartHeight,
        )
        drawSeries(
            canvas,
            uploadSamples,
            ceiling,
            uploadPaint,
            uploadFillPaint,
            uploadColor,
            Color.argb(42, 96, 165, 250),
            chartWidth,
            chartHeight,
        )

        if (rawMax > 0L) {
            val label = formatDataRate(rawMax)
            val textWidth = peakTextPaint.measureText(label)
            val padH = dp(6f)
            val padV = dp(3f)
            val right = chartWidth - dp(4f)
            val top = dp(4f)
            val textHeight = peakTextPaint.textSize
            peakRect.set(
                right - textWidth - padH * 2f,
                top,
                right,
                top + textHeight + padV * 2f,
            )
            canvas.drawRoundRect(peakRect, dp(8f), dp(8f), peakBgPaint)
            canvas.drawText(
                label,
                peakRect.left + padH,
                peakRect.bottom - padV - dp(1.5f),
                peakTextPaint,
            )
        }
    }

    private fun drawSeries(
        canvas: Canvas,
        samples: ArrayDeque<Long>,
        ceiling: Long,
        strokePaint: Paint,
        fillPaint: Paint,
        color: Int,
        topFillColor: Int,
        chartWidth: Float,
        chartHeight: Float,
    ) {
        if (samples.isEmpty()) return
        val values = samples.toList()
        val startIndex = MAX_SAMPLES - values.size
        val drawWidth = max(1f, chartWidth - dp(5f))
        val topPad = dp(8f)
        val bottomPad = dp(6f)
        val usableHeight = max(1f, chartHeight - topPad - bottomPad)

        val xs = FloatArray(values.size)
        val ys = FloatArray(values.size)
        values.forEachIndexed { index, value ->
            xs[index] = drawWidth * (startIndex + index) / (MAX_SAMPLES - 1)
            ys[index] = chartHeight - bottomPad -
                usableHeight * value.coerceAtMost(ceiling).toFloat() / ceiling.toFloat()
        }

        val strokePath = Path()
        strokePath.moveTo(xs[0], ys[0])
        if (values.size > 1) {
            for (i in 1 until values.size - 1) {
                val midX = (xs[i] + xs[i + 1]) / 2f
                val midY = (ys[i] + ys[i + 1]) / 2f
                strokePath.quadTo(xs[i], ys[i], midX, midY)
            }
            strokePath.lineTo(xs[values.lastIndex], ys[values.lastIndex])
        }

        val fillPath = Path(strokePath).apply {
            lineTo(xs[values.lastIndex], chartHeight)
            lineTo(xs[0], chartHeight)
            close()
        }
        fillPaint.shader = LinearGradient(
            0f,
            topPad,
            0f,
            chartHeight,
            topFillColor,
            Color.TRANSPARENT,
            Shader.TileMode.CLAMP,
        )
        canvas.drawPath(fillPath, fillPaint)
        canvas.drawPath(strokePath, strokePaint)

        if (values.last() > 0L) {
            val endX = xs[values.lastIndex]
            val endY = ys[values.lastIndex]
            dotHaloPaint.color = topFillColor
            canvas.drawCircle(endX, endY, dp(5.5f), dotHaloPaint)
            dotPaint.color = color
            canvas.drawCircle(endX, endY, dp(2.8f), dotPaint)
        }
    }

    private fun append(samples: ArrayDeque<Long>, value: Long) {
        if (samples.size == MAX_SAMPLES) samples.removeFirst()
        samples.addLast(value.coerceAtLeast(0L))
    }

    private fun linePaint(colorValue: Int) = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = colorValue
        strokeWidth = dp(2f)
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }

    private fun dp(value: Float): Float = value * resources.displayMetrics.density

    companion object {
        private const val MAX_SAMPLES = 60
        private const val MINIMUM_SCALE = 1024L
    }
}

internal fun formatDataRate(bytesPerSecond: Long): String {
    val value = bytesPerSecond.coerceAtLeast(0L).toDouble()
    return when {
        value >= 1024.0 * 1024.0 -> String.format(Locale.US, "%.1f MB/s", value / (1024.0 * 1024.0))
        value >= 1024.0 -> String.format(Locale.US, "%.1f KB/s", value / 1024.0)
        else -> "${value.toLong()} B/s"
    }
}

internal fun formatDataSize(bytes: Long): String {
    val value = bytes.coerceAtLeast(0L).toDouble()
    return when {
        value >= 1024.0 * 1024.0 * 1024.0 ->
            String.format(Locale.US, "%.2f GB", value / (1024.0 * 1024.0 * 1024.0))
        value >= 1024.0 * 1024.0 -> String.format(Locale.US, "%.1f MB", value / (1024.0 * 1024.0))
        value >= 1024.0 -> String.format(Locale.US, "%.1f KB", value / 1024.0)
        else -> "${value.toLong()} B"
    }
}
