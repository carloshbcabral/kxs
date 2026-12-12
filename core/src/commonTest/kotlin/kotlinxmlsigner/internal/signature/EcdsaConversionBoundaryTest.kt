package kotlinxmlsigner.internal.signature

import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame

internal class EcdsaConversionBoundaryTest {
    private val der = "300702020080020101".hexToByteArray()
    private val malformed = EcdsaFormatRejection.INVALID_DER

    @Test
    fun keepsOnlyRequiredSignPadding() {
        for (curve in EcdsaSignatureCurve.entries) {
            val xml = ByteArray(curve.rawBytes)
            xml[curve.componentBytes - 1] = Byte.MIN_VALUE
            xml[xml.lastIndex] = 1
            val forward = EcdsaFormatLimits(maxInputBytes = xml.size, maxOutputBytes = der.size)
            val reverse = EcdsaFormatLimits(maxInputBytes = der.size, maxOutputBytes = xml.size)
            assertContentEquals(
                expected = der,
                actual = EcdsaSignatureFormat.toDer(xml, curve, forward),
            )
            assertContentEquals(
                expected = xml,
                actual = EcdsaSignatureFormat.toXml(der, curve, reverse),
            )
            val failure =
                assertFailsWith<EcdsaFormatException> {
                    EcdsaSignatureFormat.toXml(
                        der,
                        curve,
                        reverse.copy(maxOutputBytes = xml.lastIndex),
                    )
                }
            assertEquals(expected = EcdsaFormatRejection.OUTPUT_LIMIT, actual = failure.reason)
        }
    }

    @Test
    fun rejectsOverwideSecondComponent() {
        for (curve in EcdsaSignatureCurve.entries) {
            val width = curve.componentBytes + 1
            val oversized =
                byteArrayOf(48, (5 + width).toByte(), 2, 1, 1, 2, width.toByte()) +
                    ByteArray(width) { 1 }
            val failure =
                assertFailsWith<EcdsaFormatException> {
                    EcdsaSignatureFormat.toXml(oversized, curve)
                }
            assertEquals(expected = EcdsaFormatRejection.INVALID_COMPONENT, actual = failure.reason)
        }
    }

    @Test
    fun rejectsInvalidBudgets() {
        for (length in listOf(-1, ECDSA_FORMAT_MAX_BYTES + 1)) {
            assertFailsWith<IllegalArgumentException> { EcdsaFormatLimits(maxInputBytes = length) }
            assertFailsWith<IllegalArgumentException> { EcdsaFormatLimits(maxOutputBytes = length) }
        }
        val closed = EcdsaFormatLimits(0, 0)
        val failure =
            assertFailsWith<EcdsaFormatException> {
                EcdsaSignatureFormat.toXml(der, EcdsaSignatureCurve.P256, closed) {
                    error("Unexpected parse")
                }
            }
        assertEquals(expected = EcdsaFormatRejection.INPUT_LIMIT, actual = failure.reason)
    }

    private fun wrap(cause: Throwable, layers: Int = 1): Throwable {
        var result = cause
        repeat(layers) { result = IllegalArgumentException("Wrapped failure", result) }
        return result
    }

    private fun convert(failure: Throwable): ByteArray =
        ecdsaFormatNative(malformed) { throw failure }

    @Test
    fun preservesFailureWithinBound() {
        val original = EcdsaFormatException(EcdsaFormatRejection.INVALID_COMPONENT)
        val nested = wrap(original, 63)
        assertSame(
            expected = original,
            actual = assertFailsWith<EcdsaFormatException> { convert(nested) },
        )
        val tooDeep = assertFailsWith<EcdsaFormatException> { convert(wrap(nested)) }
        assertEquals(expected = EcdsaFormatRejection.NATIVE_FAILURE, actual = tooDeep.reason)
        assertNull(tooDeep.cause)
        val ordinary =
            assertFailsWith<EcdsaFormatException> {
                convert(IllegalArgumentException("Malformed input"))
            }
        assertEquals(expected = malformed, actual = ordinary.reason)
        assertNull(ordinary.cause)
    }

    @Test
    fun preservesAbortIdentity() {
        val cancelled = CancellationException("Stopped conversion")
        val fatal = AssertionError("Aborted conversion")
        assertSame(
            expected = cancelled,
            actual = assertFailsWith<CancellationException> { convert(wrap(cancelled)) },
        )
        assertSame(
            expected = fatal,
            actual = assertFailsWith<AssertionError> { convert(wrap(fatal)) },
        )
    }
}
