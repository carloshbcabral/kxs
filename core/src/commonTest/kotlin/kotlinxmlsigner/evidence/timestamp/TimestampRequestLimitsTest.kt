package kotlinxmlsigner.evidence.timestamp

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

internal class TimestampRequestLimitsTest {
    private fun checkSetting(maximum: Int, setting: (Int) -> Int) {
        assertFailsWith<IllegalArgumentException> { setting(-1) }
        assertEquals(expected = 0, actual = setting(0))
        assertEquals(expected = maximum, actual = setting(maximum))
        assertFailsWith<IllegalArgumentException> { setting(maximum + 1) }
    }

    @Test
    fun validatesEveryRequestSetting() {
        checkSetting(REQUEST_WIRE_CEILING) {
            TimestampRequestLimits(maxInputBytes = it).maxInputBytes
        }
        checkSetting(REQUEST_WIRE_CEILING) {
            TimestampRequestLimits(maxOutputBytes = it).maxOutputBytes
        }
        checkSetting(REQUEST_DEPTH_CEILING) { TimestampRequestLimits(maxDepth = it).maxDepth }
        checkSetting(REQUEST_NONCE_CEILING) {
            TimestampRequestLimits(maxNonceBytes = it).maxNonceBytes
        }
        checkSetting(REQUEST_POLICY_CEILING) {
            TimestampRequestLimits(maxPolicyCharacters = it).maxPolicyCharacters
        }
    }
}
