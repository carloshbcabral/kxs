package kotlinxmlsigner.internal.soap

import kotlin.time.Duration
import kotlin.time.Instant

private const val NANOS_PER_SECOND = 1_000_000_000

/**
 * Compare end minus start to a finite, nonnegative limit. Subtracting instants as a Duration can
 * round away a nanosecond at long intervals. The full Instant span fits in Long seconds.
 */
internal fun compareSoapElapsed(start: Instant, end: Instant, limit: Duration): Int =
    limit.toComponents { seconds, nanoseconds ->
        val fraction = end.nanosecondsOfSecond - start.nanosecondsOfSecond
        val borrow = if (fraction < 0) 1 else 0
        val elapsedSeconds = end.epochSeconds - start.epochSeconds - borrow
        val order = elapsedSeconds.compareTo(seconds)
        if (order == 0) (fraction + borrow * NANOS_PER_SECOND).compareTo(nanoseconds) else order
    }
