package kotlinxmlsigner.evidence.certificate

import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlinx.coroutines.Job
import kotlinxmlsigner.evidence.timestamp.RequestDispatcher
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.evidence.timestamp.response.FRACTION
import kotlinxmlsigner.evidence.timestamp.response.POLICY
import kotlinxmlsigner.evidence.timestamp.response.TimestampFixture
import kotlinxmlsigner.evidence.timestamp.response.timestampCall
import kotlinxmlsigner.internal.crypto.OptimalCryptoPrimitives
import kotlinxmlsigner.internal.crypto.Sha2

private val validation = Instant.parse("2026-12-12T01:01:01.123456789Z")
private val rejected = OfflinePathStatus.NO_ANCHORS
private const val TOO_LARGE = 131_073

private fun OfflineTimestampPathAssessor.observe(
    accepted: EmbeddedTimestampPathAssessment,
    sources: List<TimestampCertificateStatusSources>,
    age: Duration = Duration.ZERO,
) = timestampCall { assessEmbeddedRevocation(accepted, sources, age) }

internal class TimestampPathTest {
    private val source = TimestampFixture()
    private val assessor = OfflineTimestampPathAssessor(RequestDispatcher())
    private val chain = listOf(source.signerDer)
    private val anchors = listOf(source.anchorDer())
    private val embedded = timestampCall {
        source.verifier.authenticateEmbedded(
            tokenDer = source.token,
            canonicalInput = source.input,
            acceptedPolicies = setOf(POLICY),
        )
    }

    private fun path(roots: List<ByteArray> = anchors) = timestampCall {
        assessor.assessEmbedded(
            authenticated = embedded,
            orderedPath = chain,
            explicitAnchors = roots,
            validationTime = validation,
        )
    }

    @Test
    fun separatesTrustAndIdentity() {
        val response =
            assertIs<AuthenticatedTimestampResponse>(
                timestampCall {
                    source.verifier.authenticate(source.response, source.request())
                },
            )
        val root = anchors.first().copyOf()
        val leaf = chain.first().copyOf()
        val worker = RequestDispatcher {
            root.fill(0)
            leaf.fill(0)
        }
        val result = timestampCall {
            OfflineTimestampPathAssessor(worker)
                .assess(
                    authenticated = response,
                    orderedPath = listOf(leaf),
                    explicitAnchors = listOf(root),
                    validationTime = validation,
                )
        }
        assertEquals(expected = OfflinePathStatus.PATH_ACCEPTED, actual = result.path)
        assertEquals(expected = validation, actual = result.validationTime)
        assertEquals(expected = FRACTION, actual = result.generationTimeFraction)
        assertEquals(expected = validation, actual = result.generationTimeProjection)
        assertFalse(result.isTrustedEvidence || result.isXadesTimestampEligible)
        assertEquals(expected = OfflineUnassessed.NOT_ASSESSED, actual = result.revocation)
        assertEquals(expected = OfflineUnassessed.NOT_ASSESSED, actual = result.time)
        result.acceptedAnchorDer?.fill(0)
        result.responseDer.fill(0)
        result.signerCertificateDer.fill(0)
        assertContentEquals(expected = anchors.first(), actual = result.acceptedAnchorDer)
        assertContentEquals(expected = source.response, actual = result.responseDer)
        assertContentEquals(expected = chain.first(), actual = result.signerCertificateDer)
        assertEquals(
            expected = response.compareTimeTo(validation),
            actual = embedded.compareTimeTo(validation),
        )
    }

    @Test
    fun rejectsImplicitTrust() {
        val denied = path(emptyList())
        assertEquals(expected = rejected, actual = denied.status)
        assertNull(denied.acceptedAnchorDer)
        val observations = assessor.observe(denied, emptyList())
        assertFalse(observations.isAssessed)
        assertTrue(observations.certificates.isEmpty())
        val result = assessor.evaluateEmbeddedRequirements(observations, emptyList())
        assertTrue(result.certificates.isEmpty())
        assertEquals(
            expected = TimestampClaimRelation.AFTER,
            actual = result.claimRelationToAssessment,
        )
        val skipped = timestampCall {
            assessor.inspectEmbeddedCrlChronology(denied, 0, byteArrayOf())
        }
        assertNull(skipped.chronology)
        val bad = timestampCall {
            assessor.assessEmbedded(
                authenticated = embedded,
                orderedPath = anchors,
                explicitAnchors = anchors,
                validationTime = validation,
            )
        }
        assertEquals(expected = OfflinePathStatus.LEAF_MISMATCH, actual = bad.status)
    }

    @Test
    fun checksStatusBeforeDispatch() {
        val accepted = path()
        val blocked =
            OfflineTimestampPathAssessor(RequestDispatcher { error("Unexpected dispatch") })
        val source =
            TimestampCertificateStatusSources(0, ByteArray(TOO_LARGE), ByteArray(TOO_LARGE))
        val result = timestampCall {
            blocked.assessEmbeddedRevocation(accepted, listOf(source), Duration.ZERO)
        }
        val entry = result.certificates.single()
        assertTrue(result.isAssessed)
        assertSame(expected = accepted, actual = result.pathAssessment)
        assertEquals(
            expected = OfflineOcspResult.Rejected(OfflineOcspRejection.INPUT_LIMIT),
            actual = entry.ocsp,
        )
        assertEquals(
            expected = OfflineCrlResult.Rejected(OfflineCrlRejection.INPUT_LIMIT),
            actual = entry.crl,
        )
        assertNull(entry.crlSourceSha256)
        assertNull(entry.ocspSourceSha256)
        val missing = assessor.observe(accepted, emptyList()).certificates.single()
        assertNull(missing.crl)
        assertNull(missing.ocsp)
        assertContentEquals(expected = chain.first(), actual = missing.certificateDer)
        assertContentEquals(expected = anchors.first(), actual = missing.issuerCertificateDer)
    }

    @Test
    fun capturesBothBeforeDispatch() {
        val accepted = path()
        val ocsp = byteArrayOf(1)
        val crl = byteArrayOf(2)
        val first = sha(ocsp)
        val second = sha(crl)
        val worker = RequestDispatcher {
            ocsp.fill(0)
            crl.fill(0)
        }
        val sources =
            listOf(
                TimestampCertificateStatusSources(
                    pathIndex = 0,
                    ocspResponseDer = ocsp,
                    crlDer = crl,
                ),
            )
        val observations = timestampCall {
            OfflineTimestampPathAssessor(worker)
                .assessEmbeddedRevocation(accepted, sources, Duration.ZERO)
        }
        val entry = observations.certificates.single()
        assertEquals(expected = first, actual = entry.ocspSourceSha256)
        assertEquals(expected = second, actual = entry.crlSourceSha256)
        assertIs<OfflineOcspResult.Rejected>(entry.ocsp)
        assertIs<OfflineCrlResult.Rejected>(entry.crl)
        for (rule in RequiredRevocationSources.entries) {
            val decision = assessor.evaluateEmbeddedRequirements(observations, listOf(rule))
            assertEquals(
                expected = CertificateStatusRequirementResult.INSUFFICIENT,
                actual = decision.certificates.single(),
            )
        }
        val history = timestampCall {
            assessor.inspectEmbeddedCrlChronology(accepted, 0, byteArrayOf(1))
        }
        assertIs<OfflineCrlChronology.Rejected>(history.chronology)
        assertEquals(expected = 0, actual = history.pathIndex)
    }

    private fun sha(data: ByteArray) =
        checkNotNull(OptimalCryptoPrimitives.digest(Sha2.SHA_256, data)).toHexString()

    @Test
    fun rejectsInvalidRequests() {
        val accepted = path()
        for (age in listOf(Duration.INFINITE, (-1).seconds)) {
            assertFailsWith<IllegalArgumentException> {
                val _ = assessor.observe(accepted, emptyList(), age)
            }
        }
        for (index in listOf(-1, 1)) {
            val invalid = TimestampCertificateStatusSources(index)
            assertFailsWith<IllegalArgumentException> {
                val _ = assessor.observe(accepted, listOf(invalid))
            }
            assertFailsWith<IllegalArgumentException> {
                val _ = timestampCall {
                    assessor.inspectEmbeddedCrlChronology(accepted, index, byteArrayOf())
                }
            }
        }
        val valid = TimestampCertificateStatusSources(0)
        assertFailsWith<IllegalArgumentException> {
            val _ = assessor.observe(accepted, listOf(valid, valid))
        }
        val observations = assessor.observe(accepted, emptyList())
        assertFailsWith<IllegalArgumentException> {
            val _ = assessor.evaluateEmbeddedRequirements(observations, emptyList())
        }
    }

    @Test
    fun rejectsInvalidAgeFirst() {
        val denied = path(emptyList())
        val invalid = listOf(TimestampCertificateStatusSources(-1))
        assertFailsWith<IllegalArgumentException> {
            val _ = assessor.observe(denied, invalid, Duration.INFINITE)
        }
        assertFailsWith<IllegalArgumentException> {
            val _ = timestampCall {
                assessor.inspectEmbeddedCrlChronology(denied, -1, byteArrayOf())
            }
        }
        val unassessed = assessor.observe(denied, invalid)
        val result =
            assessor.evaluateEmbeddedRequirements(unassessed, RequiredRevocationSources.entries)
        assertTrue(result.certificates.isEmpty())
        assertEquals(
            expected = TimestampClaimRelation.AFTER,
            actual = result.claimRelationToAssessment,
        )
    }

    @Test
    fun stopsAfterIteratorProbe() {
        for (cancelPath in listOf(true, false)) {
            val job = Job()
            val elements = chain.iterator()
            val cancel =
                object : List<ByteArray> by chain {
                    override fun iterator(): Iterator<ByteArray> =
                        object : Iterator<ByteArray> by elements {
                            override fun hasNext(): Boolean {
                                job.cancel()
                                return elements.hasNext()
                            }
                        }
                }
            assertFailsWith<CancellationException> {
                val _ =
                    timestampCall(job) {
                        assessor.assessEmbedded(
                            authenticated = embedded,
                            orderedPath = if (cancelPath) cancel else chain,
                            explicitAnchors = if (cancelPath) anchors else cancel,
                            validationTime = validation,
                        )
                    }
            }
            assertTrue(elements.hasNext())
        }
    }

    @Test
    fun stopsDuringCapture() {
        val job = Job()
        var reads = 0
        val values =
            object : AbstractList<ByteArray>() {
                override val size: Int = 2

                override fun get(index: Int): ByteArray {
                    check(index == 0)
                    reads++
                    job.cancel()
                    return source.signerDer
                }
            }
        val blocked =
            OfflineTimestampPathAssessor(RequestDispatcher { error("Unexpected dispatch") })
        assertFailsWith<CancellationException> {
            val _ =
                timestampCall(job) {
                    blocked.assessEmbedded(
                        authenticated = embedded,
                        orderedPath = values,
                        explicitAnchors = anchors,
                        validationTime = validation,
                    )
                }
        }
        assertEquals(expected = 1, actual = reads)
    }

    @Test
    fun propagatesCancellation() {
        val job = Job()
        val reader = OfflineTimestampPathAssessor(RequestDispatcher { job.cancel() })
        assertFailsWith<CancellationException> {
            val _ =
                timestampCall(job) {
                    reader.assessEmbedded(
                        authenticated = embedded,
                        orderedPath = chain,
                        explicitAnchors = anchors,
                        validationTime = validation,
                    )
                }
        }
    }
}
