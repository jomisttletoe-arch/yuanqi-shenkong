// 元启深空 (yuanqi-shenkong) — Android client: animated in-app logo.
//
// Original code written for this project. The two in-app logo areas
// (main chrome header, Connect tab status card) play the transparent
// animated logo — golden planet orbiting the mark — in a loop over the
// deep-blue theme. The launcher/round/adaptive program icons stay
// static; only the in-app branding moves.
//
// The GIF master is tracked as base64 text in
// assets/logo-anim.gif.b64; the generateAnimatedLogo Gradle task
// decodes it into res/raw/logo_anim.gif before resource processing
// (generated file, gitignored, never committed). The layouts keep
// android:src="@drawable/logo" (the static logo) as the placeholder;
// attach() swaps in the animation at runtime, and any decode failure
// simply leaves the static logo in place.
//
// Playback uses only platform APIs, no third-party libraries:
//  - API 28+: ImageDecoder + AnimatedImageDrawable, repeat infinite.
//  - API 26-27: a small Movie-backed Drawable (Movie is deprecated
//    from API 28, which is exactly where the path above takes over).
//
// Lifecycle: the owner calls attach() when its view exists, start() on
// resume, stop() on pause, and release() when the view/activity is
// destroyed. Nothing animates while paused or destroyed, and the
// drawable is dropped on release so a recreated view starts clean.

package dev.yuanqi.app

import android.graphics.Canvas
import android.graphics.ColorFilter
import android.graphics.ImageDecoder
import android.graphics.Movie
import android.graphics.Paint
import android.graphics.PixelFormat
import android.graphics.drawable.Animatable
import android.graphics.drawable.AnimatedImageDrawable
import android.graphics.drawable.Drawable
import android.os.Build
import android.os.SystemClock
import android.widget.ImageView
import androidx.annotation.RequiresApi
import java.io.IOException

/**
 * Plays the animated logo in one [ImageView]. One instance per logo
 * area; main thread only (every lifecycle callback already is).
 */
class AnimatedLogo(private val imageView: ImageView) {

    private var drawable: Drawable? = null
    private var playing = false

    /** Decode the GIF and show it, paused until [start]. */
    fun attach() {
        if (drawable != null) return
        // Branding must never take the screen down with it: any decode
        // failure (missing/corrupt generated resource) falls back to
        // the static logo the layout already references.
        val decoded = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                Api28.decode(imageView)
            } else {
                GifMovieDrawable.decode(imageView)
            }
        } catch (e: Exception) {
            null
        }
        if (decoded == null) {
            imageView.setImageResource(R.drawable.logo)
            return
        }
        drawable = decoded
        imageView.setImageDrawable(decoded)
        if (playing) setPlaying(true)
    }

    /** Start (or resume) the loop; call from onResume. */
    fun start() {
        playing = true
        setPlaying(true)
    }

    /** Pause the loop on the current frame; call from onPause. */
    fun stop() {
        playing = false
        setPlaying(false)
    }

    /** Stop and drop the drawable; the view is going away. */
    fun release() {
        stop()
        drawable = null
        imageView.setImageDrawable(null)
    }

    private fun setPlaying(play: Boolean) {
        // AnimatedImageDrawable (API 28+) and the Movie fallback both
        // implement Animatable, so start/stop need no API branch here.
        val animatable = drawable as? Animatable ?: return
        if (play) {
            if (!animatable.isRunning) animatable.start()
        } else if (animatable.isRunning) {
            animatable.stop()
        }
    }

    /** API 28+ decode; only ever touched behind the SDK_INT check. */
    @RequiresApi(Build.VERSION_CODES.P)
    private object Api28 {
        fun decode(imageView: ImageView): Drawable {
            val source = ImageDecoder.createSource(
                imageView.resources, R.raw.logo_anim
            )
            val decoded = ImageDecoder.decodeDrawable(source)
            if (decoded is AnimatedImageDrawable) {
                // Loop forever regardless of the GIF's own loop count.
                decoded.repeatCount = AnimatedImageDrawable.REPEAT_INFINITE
            }
            return decoded
        }
    }
}

/**
 * API 26-27 fallback: frame playback of the same GIF via [Movie].
 * Loops indefinitely while playing; a pause keeps the current frame
 * so resume continues where it left off. Transparent pixels stay
 * transparent — nothing is painted behind the movie.
 */
@Suppress("DEPRECATION")
private class GifMovieDrawable private constructor(
    private val movie: Movie
) : Drawable(), Animatable, Runnable {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG or Paint.FILTER_BITMAP_FLAG)
    private var playing = false
    private var startedAtMs = 0L
    private var pausedElapsedMs = 0L

    override fun draw(canvas: Canvas) {
        val bounds = bounds
        if (bounds.isEmpty || movie.width() <= 0 || movie.height() <= 0) return
        val duration = movie.duration()
        if (duration > 0) {
            val elapsed = if (playing) {
                SystemClock.uptimeMillis() - startedAtMs
            } else {
                pausedElapsedMs
            }
            movie.setTime((elapsed % duration).toInt())
        }
        // Fit the movie inside the bounds preserving aspect, centred.
        // With the layouts' default FIT_CENTER the bounds already equal
        // the intrinsic size, so this transform is a no-op there.
        val scale = minOf(
            bounds.width().toFloat() / movie.width(),
            bounds.height().toFloat() / movie.height()
        )
        val x = bounds.left + (bounds.width() - movie.width() * scale) / 2f
        val y = bounds.top + (bounds.height() - movie.height() * scale) / 2f
        val save = canvas.save()
        canvas.translate(x, y)
        canvas.scale(scale, scale)
        movie.draw(canvas, 0f, 0f, paint)
        canvas.restoreToCount(save)
        if (playing) {
            scheduleSelf(this, SystemClock.uptimeMillis() + FRAME_MS)
        }
    }

    override fun run() {
        if (playing) invalidateSelf()
    }

    override fun start() = setPlaying(true)

    override fun stop() = setPlaying(false)

    override fun isRunning(): Boolean = playing

    private fun setPlaying(play: Boolean) {
        if (play == playing) return
        playing = play
        if (play) {
            startedAtMs = SystemClock.uptimeMillis() - pausedElapsedMs
            invalidateSelf()
        } else {
            pausedElapsedMs = SystemClock.uptimeMillis() - startedAtMs
            unscheduleSelf(this)
        }
    }

    override fun getIntrinsicWidth(): Int = movie.width()

    override fun getIntrinsicHeight(): Int = movie.height()

    override fun setAlpha(alpha: Int) {
        paint.alpha = alpha
    }

    override fun setColorFilter(colorFilter: ColorFilter?) {
        paint.colorFilter = colorFilter
    }

    override fun getOpacity(): Int = PixelFormat.TRANSLUCENT

    companion object {
        // Redraw cadence; the GIF runs at 40 ms/frame (with one
        // longer hold), so this tracks its frame rate.
        private const val FRAME_MS = 40L

        fun decode(imageView: ImageView): GifMovieDrawable? {
            val stream = imageView.resources.openRawResource(R.raw.logo_anim)
            val movie = try {
                Movie.decodeStream(stream)
            } finally {
                try {
                    stream.close()
                } catch (e: IOException) {
                    // Nothing useful to do about a failed close here.
                }
            }
            return movie?.let { GifMovieDrawable(it) }
        }
    }
}
