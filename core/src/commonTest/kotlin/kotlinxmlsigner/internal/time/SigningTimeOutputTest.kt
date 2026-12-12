package kotlinxmlsigner.internal.time

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

private const val LOWER_SECOND = -62_135_596_800L
private const val UPPER_SECOND = 253_402_300_799L
private const val NEXT_SECOND = 1_000_000_000

internal class SigningTimeOutputTest {
    @Test
    fun rendersExactUtcClaims() {
        assertEquals(expected = "0001-01-01T00:00:00Z", actual = xadesSigningTime(LOWER_SECOND, 0))
        assertEquals(
            expected = "9999-12-31T23:59:59.999999999Z",
            actual = xadesSigningTime(UPPER_SECOND, NEXT_SECOND - 1),
        )
        assertEquals(expected = "1970-01-01T00:00:00.000000001Z", actual = xadesSigningTime(0L, 1))
    }

    @Test
    fun refusesNormalization() {
        assertNull(xadesSigningTime(LOWER_SECOND - 1, 0))
        assertNull(xadesSigningTime(UPPER_SECOND + 1, 0))
        assertNull(xadesSigningTime(0L, -1))
        assertNull(xadesSigningTime(0L, NEXT_SECOND))
    }
}
