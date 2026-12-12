package kotlinxmlsigner.internal.time

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.hours
import kotlin.time.Instant

/** The protocol caller owns the year and zone profile. Here only instant conversion is tested. */
internal class XmlEndOfDayTest {
    @Test
    fun rollsOverInTheLocalOffset() {
        val next = Instant.parse("2024-02-29T00:00:00Z")
        assertEquals(expected = next, actual = parseXmlInstant("2024-02-29T00:00:00Z"))
        assertEquals(expected = next, actual = parseXmlInstant("2024-02-28T24:00:00Z"))
        assertEquals(expected = next, actual = parseXmlInstant("2024-02-28t24:00:00.000000000z"))
        assertEquals(
            expected = Instant.parse("2024-12-31T18:15:00Z"),
            actual = parseXmlInstant("2024-12-31T24:00:00.0+05:45"),
        )
        assertEquals(
            expected = Instant.parse("2025-01-01T03:30:00Z"),
            actual = parseXmlInstant("2024-12-31T24:00:00-03:30"),
        )
    }

    @Test
    fun rejectsInvalidRollover() {
        for (text in
            listOf(
                "2024-12-31",
                "2024-12-31T25:00:00Z",
                "2024-02-30T24:00:00Z",
                "2024-12-31T24:00:00",
                "2024-12-31T24:00:00.000000001Z",
                "2024-12-31T24:00:01Z",
                "2024-12-31T24:00:00+18:01",
            )) assertNull(parseXmlInstant(text), text)
    }

    @Test
    fun rejectsSaturation() {
        val end = Instant.fromEpochSeconds(Long.MAX_VALUE)
        val day = end.toString().substringBefore('T')
        assertEquals(
            expected = end.epochSeconds,
            actual = parseXmlInstant("${day}T23:59:59Z")?.epochSeconds,
        )
        assertNull(parseXmlInstant("${day}T24:00:00Z"))
        assertEquals(
            expected = end.epochSeconds + 1 - 1.hours.inWholeSeconds,
            actual = parseXmlInstant("${day}T24:00:00+01:00")?.epochSeconds,
        )
    }
}
