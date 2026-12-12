package kotlinxmlsigner.internal.fiscal

import kotlin.time.Instant

private const val EVENT_ID_LENGTH = 36
private const val FIELD_WIDTH = 2
private val eventIdShape = Regex("ID1[A-Z0-9]{8}0{6}([0-9]{4})([0-9]{4})([0-9]{6})[0-9]{5}")

/** Check the local calendar fields without assigning a time zone to the event. */
internal fun isEsocialEventId(value: String): Boolean {
    if (value.length != EVENT_ID_LENGTH) return false
    val fields = eventIdShape.matchEntire(value)?.destructured
    return if (fields == null) {
        false
    } else {
        val (year, monthDay, clock) = fields
        val date = "$year-${monthDay.take(FIELD_WIDTH)}-${monthDay.takeLast(FIELD_WIDTH)}"
        val time = clock.chunked(FIELD_WIDTH).joinToString(":")
        // Z only supplies the offset required by the parser. The instant is discarded.
        year != "0000" && Instant.parseOrNull("${date}T${time}Z") != null
    }
}
