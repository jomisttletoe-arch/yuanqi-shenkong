// 元启深空 (yuanqi-shenkong) — Android client: ordered desktop input.
//
// Original code written for this project. Pure Kotlin (no
// Android imports) so it unit-tests on a plain JVM.
//
// The old code spawned one thread per touch event: events
// raced, so a button-up could arrive before its button-down
// and moves arrived shuffled. This queue is drained by one
// sender thread, in order. Mouse moves coalesce (a queued
// move is replaced by the newest one — only the latest
// pointer position matters), button/key events are never
// coalesced or reordered, and the queue is bounded: when
// full, moves are dropped first.

package dev.yuanqi.core

class DesktopInputQueue(private val capacity: Int = 256) {

    data class Event(
        val kind: Int,
        val x: Int,
        val y: Int,
        val key: Int,
        val pressed: Int
    )

    private val lock = Object()
    private val queue = ArrayDeque<Event>()

    /** Offer one event. Returns false when dropped (full queue, move). */
    fun offer(event: Event): Boolean {
        synchronized(lock) {
            if (event.kind == DESKTOP_INPUT_MOUSE_MOVE) {
                // Replace a still-queued move: it is stale the
                // moment a newer position exists. Only replace
                // when no button/key event sits after it, so a
                // move never jumps ahead of a click.
                val idx = queue.indexOfLast { it.kind == DESKTOP_INPUT_MOUSE_MOVE }
                if (idx >= 0 && idx == queue.size - 1) {
                    queue[idx] = event
                    return true
                }
            }
            if (queue.size >= capacity) {
                if (event.kind == DESKTOP_INPUT_MOUSE_MOVE) return false
                // Make room for a button/key by dropping the
                // oldest queued move.
                val idx = queue.indexOfFirst { it.kind == DESKTOP_INPUT_MOUSE_MOVE }
                if (idx < 0) return false
                queue.removeAt(idx)
            }
            queue.addLast(event)
            lock.notifyAll()
            return true
        }
    }

    /** Take the next event, waiting up to [timeoutMs]. Null on timeout. */
    fun take(timeoutMs: Long): Event? {
        synchronized(lock) {
            var remaining = timeoutMs
            val deadline = System.currentTimeMillis() + timeoutMs
            while (queue.isEmpty()) {
                if (remaining <= 0) return null
                lock.wait(remaining)
                remaining = deadline - System.currentTimeMillis()
            }
            return queue.removeFirst()
        }
    }

    fun clear() {
        synchronized(lock) { queue.clear() }
    }

    fun size(): Int = synchronized(lock) { queue.size }
}
