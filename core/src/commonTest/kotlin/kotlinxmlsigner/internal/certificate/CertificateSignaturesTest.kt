package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.parse
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinxmlsigner.internal.crypto.EcFields
import kotlinxmlsigner.internal.crypto.RsaFields
import kotlinxmlsigner.internal.crypto.Sha2
import kotlinxmlsigner.internal.crypto.SignaturePrimitives
import kotlinxmlsigner.internal.crypto.SignatureScheme
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

private const val EXCESS_DEPTH = 34
private const val EXCESS_SPKI = 2_049

private fun time(value: String) = Asn1Primitive(Asn1Element.Tag.TIME_UTC, value.encodeToByteArray())

private fun List<Asn1Element>.changed(index: Int, value: Asn1Element) =
    toMutableList().apply { this[index] = value }

internal class CertificateSignaturesTest {
    private val rsa = RsaFields()
    private val ec = EcFields()
    private val recorder = IssuerRecorder()
    private val issuer = rsa.spki()
    private val provider = CertificateSignatures(recorder) {}
    private val oid = ObjectIdentifier("1.2.840.113549.1.1.12").encodeToTlv()
    private val algorithm = Asn1Sequence(listOf(oid, rsa.nil))
    private val ecAlgorithm =
        Asn1Sequence(listOf(ObjectIdentifier("1.2.840.10045.4.3.2").encodeToTlv()))
    private val value = Asn1BitString(ByteArray(rsa.width) { 2 }).encodeToTlv()
    private val malformed = CertificateSignatureRejection.INVALID_CERTIFICATE
    private val encoding = CertificateSignatureRejection.INVALID_SIGNATURE_ENCODING
    private val badKey = CertificateSignatureRejection.INVALID_ISSUER_KEY
    private val name = Asn1Sequence(emptyList())
    private val validity = Asn1Sequence(listOf(time("260101000000Z"), time("270101000000Z")))
    private val fields =
        listOf(Asn1.Int(1), algorithm, name, validity, name, Asn1Element.parse(ec.spki()))
    private val body = Asn1Sequence(fields)

    @Test
    fun bindsExactBytes() {
        val input = envelope()
        val key = issuer.copyOf()
        val operation =
            CertificateSignatures(recorder) {
                input.fill(0)
                key.fill(0)
            }
        assertFalse(operation.verify(certificateDer = input, issuerSpki = key))
        assertEquals(expected = 1, actual = recorder.calls)
        assertTrue(body.derEncoded.contentEquals(recorder.input))
        assertTrue(issuer.contentEquals(recorder.issuer))
        assertEquals(expected = SignatureScheme(Sha2.SHA_384, null), actual = recorder.scheme)
        assertEquals(
            expected = listOf(SignatureMethod.RSA_SHA256),
            actual = SignatureMethod.entries.filter { it.isBaseMethod && !it.isEcdsa },
        )
    }

    @Test
    fun rejectsBadDer() {
        val bytes = envelope()
        reject(bytes + 0)
        reject(bytes.copyOf(bytes.size - 1))
        reject(byteArrayOf())
        reject(ByteArray(SignedCertificate.MAX_BYTES + 1))
        reject(envelope(tbs = emptyList()))
        reject(Asn1Sequence(listOf(body, algorithm)).derEncoded)
        reject(Asn1Sequence(listOf(body, algorithm, value, name)).derEncoded)
        reject(envelope(tbs = fields.dropLast(1)))
        reject(envelope(tbs = fields.changed(0, Asn1.Int(-1))))
        val wide = Asn1Primitive(Asn1Element.Tag.INT, ByteArray(21) { 1 })
        reject(envelope(tbs = fields.changed(0, wide)))
        reject(envelope(tbs = listOf(Asn1.Int(0)) + fields.drop(1)))
        val explicitDefault = Asn1.ExplicitlyTagged(0uL) { +Asn1.Int(0) }
        reject(envelope(tbs = listOf(explicitDefault) + fields))
        val invalidVersion = Asn1.ExplicitlyTagged(0uL) { +Asn1.Int(3) }
        reject(envelope(tbs = listOf(invalidVersion) + fields))
        val extra = Asn1.ExplicitlyTagged(3uL) { +name }
        reject(envelope(tbs = fields + extra))
        val many =
            Asn1.ExplicitlyTagged(0uL) {
                +Asn1.Int(2)
                +Asn1.Int(2)
            }
        reject(envelope(tbs = listOf(many) + fields))
        val version2 = Asn1.ExplicitlyTagged(0uL) { +Asn1.Int(1) }
        val version3 = Asn1.ExplicitlyTagged(0uL) { +Asn1.Int(2) }
        reject(envelope(tbs = listOf(version2) + fields + extra))
        reject(envelope(tbs = listOf(version3) + fields + extra))
        val multiple =
            Asn1.ExplicitlyTagged(3uL) {
                +name
                +name
            }
        reject(envelope(tbs = listOf(version3) + fields + multiple))
        val idTag = Asn1Element.Tag(1uL, constructed = false, tagClass = TagClass.CONTEXT_SPECIFIC)
        val id = Asn1Primitive(idTag, byteArrayOf(0, 1))
        reject(envelope(tbs = listOf(version2) + fields + id + id))
        val first = Asn1.ExplicitlyTagged(0uL) { +name }
        reject(envelope(tbs = listOf(version3) + fields + first))
        val unknown = Asn1.ExplicitlyTagged(4uL) { +name }
        reject(envelope(tbs = listOf(version3) + fields + unknown))
    }

    @Test
    fun rejectsOverBudget() {
        var nested = name
        repeat(EXCESS_DEPTH) { nested = Asn1Sequence(listOf(nested)) }
        reject(envelope(tbs = fields.changed(2, nested)))
        val broad = Asn1Sequence(List(4_096) { name })
        reject(envelope(tbs = fields.changed(2, broad)))
    }

    @Test
    fun rejectsAlgorithmDrift() {
        reject(envelope(outer = Asn1Sequence(listOf(oid))))
        val invalid = Asn1Sequence(listOf(oid, Asn1.Int(0)))
        reject(withAlgorithm(invalid), CertificateSignatureRejection.INVALID_ALGORITHM_PARAMETERS)
        val unsupported = Asn1Sequence(listOf(rsa.oid))
        reject(withAlgorithm(unsupported), CertificateSignatureRejection.UNSUPPORTED_ALGORITHM)
        reject(envelope(), badKey, ec.spki())
        reject(envelope(), badKey, ByteArray(EXCESS_SPKI))
        reject(envelope(), badKey, issuer + 0)
        reject(envelope(), badKey, byteArrayOf())
        reject(withAlgorithm(Asn1Sequence(emptyList())))
        reject(withAlgorithm(Asn1Sequence(listOf(rsa.nil))))
        reject(withAlgorithm(Asn1Sequence(listOf(oid, rsa.nil, rsa.nil))))
    }

    @Test
    fun rejectsInvalidIdentifiers() {
        val cases = listOf(byteArrayOf(), byteArrayOf(42, -128), ByteArray(129), ByteArray(80))
        for (content in cases) {
            val invalid = Asn1Primitive(Asn1Element.Tag.OID, content)
            reject(withAlgorithm(Asn1Sequence(listOf(invalid))))
        }
    }

    @Test
    fun checksSignatureBits() {
        val padded =
            Asn1Primitive(Asn1Element.Tag.BIT_STRING, byteArrayOf(1) + ByteArray(rsa.width))
        reject(envelope(bits = padded))
        val short = Asn1BitString(ByteArray(rsa.width - 1)).encodeToTlv()
        reject(envelope(bits = short), encoding)
        val zero = Asn1Sequence(listOf(Asn1.Int(1), Asn1.Int(0))).derEncoded
        val invalid = Asn1BitString(zero).encodeToTlv()
        reject(withAlgorithm(ecAlgorithm, invalid), encoding, ec.spki())
    }

    @Test
    fun distinguishesProviderOutcomes() {
        val outcomes =
            mapOf(
                SignatureRejection.ALGORITHM_UNAVAILABLE to
                    CertificateSignatureRejection.ALGORITHM_UNAVAILABLE,
                SignatureRejection.KEY_UNUSABLE to badKey,
                SignatureRejection.PROVIDER_FAILURE to
                    CertificateSignatureRejection.PROVIDER_FAILURE,
                SignatureRejection.SIGNATURE_PROCESSING_FAILURE to
                    CertificateSignatureRejection.PROVIDER_FAILURE,
            )
        for ((failure, expected) in outcomes) {
            val operation = CertificateSignatures(IssuerRecorder(failure)) {}
            val result =
                assertFailsWith<CertificateSignatureException> {
                    operation.verify(certificateDer = envelope(), issuerSpki = issuer)
                }
            assertEquals(expected, result.reason)
        }
    }

    @Test
    fun propagatesCancellation() {
        val operation = CertificateSignatures(recorder) { throw CancellationException() }
        assertFailsWith<CancellationException> {
            operation.verify(certificateDer = envelope(), issuerSpki = issuer)
        }
        assertEquals(expected = 0, actual = recorder.calls)
    }

    private fun withAlgorithm(id: Asn1Element, bits: Asn1Element = value): ByteArray =
        envelope(fields.changed(1, id), id, bits)

    private fun envelope(
        tbs: List<Asn1Element> = fields,
        outer: Asn1Element = algorithm,
        bits: Asn1Element = value,
    ): ByteArray = Asn1Sequence(listOf(Asn1Sequence(tbs), outer, bits)).derEncoded

    private fun reject(
        bytes: ByteArray,
        reason: CertificateSignatureRejection = malformed,
        key: ByteArray = issuer,
    ) {
        val failure =
            assertFailsWith<CertificateSignatureException> {
                provider.verify(certificateDer = bytes, issuerSpki = key)
            }
        assertEquals(expected = reason, actual = failure.reason)
        assertEquals(expected = 0, actual = recorder.calls)
    }
}

private class IssuerRecorder(private val failure: SignatureRejection? = null) :
    SignaturePrimitives {
    var calls = 0
        private set

    var issuer = byteArrayOf()
        private set

    var input = byteArrayOf()
        private set

    var scheme: SignatureScheme? = null
        private set

    override fun verify(
        scheme: SignatureScheme,
        spki: ByteArray,
        input: ByteArray,
        signature: ByteArray,
        checkpoint: () -> Unit,
    ): Boolean {
        calls++
        failure?.let { rejectSignature(it) }
        this.input = input.copyOf()
        issuer = spki.copyOf()
        this.scheme = scheme
        return false
    }

    override fun sign(
        scheme: SignatureScheme,
        pkcs8: ByteArray,
        input: ByteArray,
        checkpoint: () -> Unit,
    ): ByteArray = error("Certificate verification must never sign.")
}
