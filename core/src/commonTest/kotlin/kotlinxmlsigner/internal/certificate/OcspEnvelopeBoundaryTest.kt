package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlinxmlsigner.evidence.certificate.BASIC_OCSP_BYTES
import kotlinxmlsigner.evidence.certificate.BasicOcspResponseReader
import kotlinxmlsigner.evidence.certificate.MAXIMUM_OCSP_RESPONSE_BYTES
import kotlinxmlsigner.evidence.certificate.OcspProcessingFailure
import kotlinxmlsigner.evidence.certificate.OcspResponseEnvelope
import kotlinxmlsigner.evidence.certificate.OcspResponseEnvelopeReader
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

/** Check only the envelope and the unsigned structural preconditions for authentication. */
internal class OcspEnvelopeBoundaryTest {
    private val signatureLimit = 1024
    private val unassigned = listOf(-1, 4, 7)
    private val invalid = TimestampResponseRejection.INVALID_RESPONSE
    private val success = status(0)
    private val basic = pathOid("1.3.6.1.5.5.7.48.1.1")
    private val data = Asn1Sequence(emptyList())
    private val algorithm = Asn1Sequence(listOf(pathOid("1.2.840.113549.1.1.11")))
    private val signature = bits(1)

    private fun status(value: Int) =
        Asn1Primitive(Asn1Element.Tag.ENUM, byteArrayOf(value.toByte()))

    private fun contents(vararg values: Asn1Element) =
        Asn1.ExplicitlyTagged(0uL) { +Asn1Sequence(values.toList()) }

    private fun read(vararg values: Asn1Element) =
        OcspResponseEnvelopeReader.read(Asn1Sequence(values.toList()).derEncoded) {}

    private fun bits(count: Int) = Asn1BitString(ByteArray(count) { 1 }).encodeToTlv()

    private fun inner(vararg values: Asn1Element) =
        BasicOcspResponseReader.read(
            OcspResponseEnvelope.Basic(Asn1Sequence(values.toList()).derEncoded),
        ) {}

    private fun rejects(reason: TimestampResponseRejection = invalid, operation: () -> Unit) {
        val failure = assertFailsWith<TimestampResponseException> { operation() }
        assertEquals(expected = reason, actual = failure.reason)
        assertNull(failure.cause)
    }

    @Test
    fun requiresBareFailureStatus() {
        val tokens =
            mapOf(
                1 to OcspProcessingFailure.MALFORMED_REQUEST,
                2 to OcspProcessingFailure.INTERNAL_ERROR,
                3 to OcspProcessingFailure.TRY_LATER,
                5 to OcspProcessingFailure.SIGNATURE_REQUIRED,
                6 to OcspProcessingFailure.UNAUTHORIZED,
            )
        for ((code, expected) in tokens) {
            val result = assertIs<OcspResponseEnvelope.Failed>(read(status(code)))
            assertEquals(expected = expected, actual = result.status)
            rejects { read(status(code), contents(basic, Asn1.OctetString(data.derEncoded))) }
        }
        for (code in unassigned) {
            rejects(TimestampResponseRejection.UNKNOWN_STATUS) { read(status(code)) }
        }
    }

    @Test
    fun rejectsMalformedEnvelopes() {
        rejects { read() }
        rejects { read(success) }
        rejects { read(success, success, success) }
        rejects { read(Asn1.Int(1)) }
        rejects { read(Asn1Primitive(Asn1Element.Tag.ENUM, byteArrayOf(1, 0))) }
        rejects { read(success, contents(basic)) }
        rejects { read(success, contents(basic, Asn1.OctetString(byteArrayOf()))) }
        rejects(TimestampResponseRejection.UNSUPPORTED_CONTENT_TYPE) {
            read(success, contents(pathOid("1.2.3"), Asn1.OctetString(data.derEncoded)))
        }
    }

    @Test
    fun boundsAndCopiesBasicResponse() {
        val body = ByteArray(BASIC_OCSP_BYTES) { -1 }
        val envelope =
            assertIs<OcspResponseEnvelope.Basic>(
                read(success, contents(basic, Asn1.OctetString(body))),
            )
        envelope.copyDer().fill(0)
        assertContentEquals(expected = body, actual = envelope.copyDer())
        rejects(TimestampResponseRejection.TOKEN_LIMIT) {
            OcspResponseEnvelopeReader.read(wrapOcsp(body + 0.toByte())) {}
        }
        rejects(TimestampResponseRejection.INPUT_LIMIT) {
            OcspResponseEnvelopeReader.read(ByteArray(MAXIMUM_OCSP_RESPONSE_BYTES + 1)) {}
        }
    }

    @Test
    fun checksSignatureShape() {
        val accepted = inner(data, algorithm, bits(signatureLimit))
        assertContentEquals(expected = ByteArray(signatureLimit) { 1 }, actual = accepted.signature)
        rejects { inner(data, algorithm) }
        rejects { inner(data, algorithm, signature, data, data) }
        rejects { inner(Asn1.Int(1), algorithm, signature) }
        rejects { inner(data, algorithm, Asn1.OctetString(byteArrayOf(1))) }
        rejects { inner(data, algorithm, Asn1BitString(true).encodeToTlv()) }
        rejects {
            inner(data, algorithm, Asn1Primitive(Asn1Element.Tag.BIT_STRING, byteArrayOf(0)))
        }
        rejects { inner(data, algorithm, bits(signatureLimit + 1)) }
    }

    @Test
    fun checksCertificateListStructure() {
        rejects(TimestampResponseRejection.CERTIFICATE_LIMIT) {
            inner(data, algorithm, signature, contents())
        }
        rejects { inner(data, algorithm, signature, contents(Asn1.Int(1))) }
    }
}
