package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.Asn1Set
import at.asitplus.awesn1.encoding.Asn1
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.internal.crypto.CryptoPrimitives

private const val EXCESS_MATERIALIZED_DEPTH = 65
private const val EXCESS_MATERIALIZED_NODES = 8193

internal class CmsTokensTest {
    private val fixture = CmsFixture()
    private val token = fixture.token()
    private val invalid = TimestampResponseRejection.INVALID_DER
    private val signed = TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES
    private val certLimit = TimestampResponseRejection.CERTIFICATE_LIMIT
    private val attrLimit = TimestampResponseRejection.ATTRIBUTE_LIMIT
    private val provider = TimestampResponseRejection.PROVIDER_FAILURE

    @Test
    fun checksExactSignedSetAndHash() {
        for (algorithm in TimestampDigestAlgorithm.entries) {
            val sample = CmsFixture(algorithm)
            val bytes = sample.token()
            val result = CmsTokens { bytes.fill(0) }.read(bytes)
            assertEquals(expected = algorithm, actual = result.envelope.signer.digest)
            assertEquals(
                expected = TimestampDigestAlgorithm.SHA_256,
                actual = result.attributes.ess.algorithm,
            )
            assertContentEquals(
                expected = sample.signature,
                actual = result.envelope.signer.signature,
            )
            assertContentEquals(expected = sample.content, actual = result.envelope.content)
            assertContentEquals(
                expected = Asn1Set(sample.attributes).derEncoded,
                actual = result.attributes.signatureInput,
            )
            assertFalse(result.envelope.isCertificatesPresent)
            val wrong = cmsAttribute(MESSAGE_DIGEST_ATTRIBUTE, Asn1.OctetString(sample.hash + 0))
            val altered = sample.attributes.toMutableList()
            altered[1] = wrong
            reject(
                TimestampResponseRejection.CONTENT_DIGEST_MISMATCH,
                sample.token(signed = altered),
            )
            sample.hash[0]++
            altered[1] = cmsAttribute(MESSAGE_DIGEST_ATTRIBUTE, Asn1.OctetString(sample.hash))
            reject(
                TimestampResponseRejection.CONTENT_DIGEST_MISMATCH,
                sample.token(signed = altered),
            )
        }
    }

    @Test
    fun enforcesTokenAndTreeBounds() {
        val never =
            CmsTokens(limits = TimestampResponseLimits(maxTokenBytes = token.size - 1)) {
                error("Unexpected checkpoint")
            }
        reject(TimestampResponseRejection.TOKEN_LIMIT, reader = never)
        val exact = CmsTokens(limits = TimestampResponseLimits(maxTokenBytes = token.size))
        assertContentEquals(expected = fixture.content, actual = exact.read(token).envelope.content)
        reject(invalid, token + 0)
        reject(invalid, token.copyOf(token.size - 1))
        reject(invalid, byteArrayOf())
        reject(
            TimestampResponseRejection.NODE_LIMIT,
            reader = limited(TimestampStructureLimits(maxNodes = 0)),
        )
        reject(
            TimestampResponseRejection.DEPTH_LIMIT,
            reader = limited(TimestampStructureLimits(maxDepth = 1)),
        )
        val info = TimestampResponseLimits(maxTstInfoBytes = fixture.content.size - 1)
        reject(TimestampResponseRejection.TSTINFO_LIMIT, reader = CmsTokens(limits = info))
    }

    @Test
    fun boundsInferredOctets() {
        var nested = Asn1Sequence(emptyList())
        repeat(EXCESS_MATERIALIZED_DEPTH) { nested = Asn1Sequence(listOf(nested)) }
        val broad = Asn1Sequence(List(EXCESS_MATERIALIZED_NODES) { Asn1.Int(1) })
        for (inner in listOf(nested, broad)) {
            val wrapped = Asn1.OctetString(inner.derEncoded).derEncoded
            reject(TimestampResponseRejection.MATERIALIZATION_LIMIT, wrapped)
        }
    }

    @Test
    fun preservesCertificatePresence() {
        val empty = fixture.token(certificates = emptyList())
        val parsed = CmsTokens().read(empty)
        assertTrue(parsed.envelope.isCertificatesPresent)
        assertTrue(parsed.envelope.certificates.isEmpty())
        val data = fixture.certificate.derEncoded
        val one = fixture.token(certificates = listOf(fixture.certificate))
        val limits =
            TimestampCertificateLimits(
                maxCertificateBytes = data.size,
                maxCertificates = 1,
                maxTotalCertificateBytes = data.size,
            )
        val bounded = CmsTokens(limits = TimestampResponseLimits(certificates = limits))
        assertContentEquals(
            expected = data,
            actual = bounded.read(one).envelope.certificates.single(),
        )
        reject(certLimit, fixture.token(certificates = List(2) { fixture.certificate }), bounded)
        for (smaller in
            listOf(
                TimestampCertificateLimits(maxCertificateBytes = data.size - 1),
                TimestampCertificateLimits(maxTotalCertificateBytes = data.size - 1),
            )) {
            reject(
                certLimit,
                one,
                CmsTokens(limits = TimestampResponseLimits(certificates = smaller)),
            )
        }
    }

    @Test
    fun retainsPairedDebits() {
        val der = fixture.certificate.derEncoded
        val bytes = fixture.token(certificates = listOf(fixture.certificate))
        val pair =
            PairedTimestampBudget(
                maximumNodes = PAIRED_TIMESTAMP_WIRE_NODES,
                maximumCandidateBytes = der.size,
            )
        val reader = CmsTokens(budget = pair)
        assertContentEquals(
            expected = der,
            actual = reader.read(bytes).envelope.certificates.single(),
        )
        reject(certLimit, bytes, reader)
        val nodes = PairedTimestampBudget(maximumNodes = 1, maximumCandidateBytes = 0)
        val bounded = CmsTokens(budget = nodes)
        reject(TimestampResponseRejection.NODE_LIMIT, reader = bounded)
        assertFailsWith<TimestampResponseException> { nodes.visitNode() }
    }

    @Test
    fun closesAttributeProfile() {
        for (limits in
            listOf(
                TimestampAttributeLimits(maxSignedAttributes = 2),
                TimestampAttributeLimits(maxAttributeValues = 0),
            )) {
            reject(
                attrLimit,
                reader = CmsTokens(limits = TimestampResponseLimits(attributes = limits)),
            )
        }
        val attrs = fixture.attributes
        for (idx in attrs.indices) {
            reject(signed, fixture.token(signed = attrs.filterIndexed { index, _ -> index != idx }))
            reject(signed, fixture.token(signed = attrs + listOf(attrs[idx])))
        }
        val unknown = cmsAttribute("1.2.3", Asn1.Int(1))
        val old = cmsAttribute(ESS_V1_ATTRIBUTE, fixture.ess)
        reject(
            TimestampResponseRejection.UNSUPPORTED_SIGNED_ATTRIBUTE,
            fixture.token(signed = attrs + listOf(unknown)),
        )
        reject(
            TimestampResponseRejection.UNSUPPORTED_ESS,
            fixture.token(signed = attrs + listOf(old)),
        )
        reject(TimestampResponseRejection.UNSUPPORTED_SIGNER_COUNT, fixture.token(signerCount = 0))
    }

    @Test
    fun separatesProviderFailure() {
        reject(
            TimestampResponseRejection.UNSUPPORTED_ALGORITHM,
            reader = CmsTokens(primitives = CryptoPrimitives { _, _ -> null }),
        )
        reject(
            provider,
            reader =
                CmsTokens(primitives = CryptoPrimitives { _, _ -> error("unavailable operation") }),
        )
        reject(
            provider,
            reader = CmsTokens(primitives = CryptoPrimitives { _, _ -> byteArrayOf() }),
        )
        val cancelled =
            CmsTokens(primitives = CryptoPrimitives { _, _ -> throw CancellationException() })
        assertFailsWith<CancellationException> { cancelled.read(token) }
        val aborted = CmsTokens { throw CancellationException() }
        assertFailsWith<CancellationException> { aborted.read(token) }
    }

    @Test
    fun retainsStructuredFailure() {
        val wrapped = IllegalArgumentException(TimestampResponseException(attrLimit))
        val failed =
            assertFailsWith<TimestampResponseException> {
                responseNative(invalid) { throw wrapped }
            }
        assertEquals(expected = attrLimit, actual = failed.reason)
        assertFailsWith<CancellationException> {
            responseFailure(IllegalArgumentException(CancellationException()), invalid)
        }
        assertFailsWith<AssertionError> {
            responseFailure(IllegalArgumentException(AssertionError()), invalid)
        }
    }

    private fun limited(limits: TimestampStructureLimits) =
        CmsTokens(limits = TimestampResponseLimits(structure = limits))

    private fun reject(
        reason: TimestampResponseRejection,
        bytes: ByteArray = token,
        reader: CmsTokens = CmsTokens(),
    ) {
        val failure = assertFailsWith<TimestampResponseException> { reader.read(bytes) }
        assertEquals(expected = reason, actual = failure.reason)
    }
}
