package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import kotlin.coroutines.Continuation
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.cancellation.CancellationException
import kotlin.coroutines.startCoroutine
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.nanoseconds
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Job
import kotlinx.coroutines.Runnable
import kotlinxmlsigner.evidence.certificate.BASIC_OCSP_BYTES
import kotlinxmlsigner.evidence.certificate.MAXIMUM_OCSP_RESPONSE_BYTES
import kotlinxmlsigner.evidence.certificate.OcspReferenceResponder
import kotlinxmlsigner.evidence.certificate.OfflineCertificatePathAssessor
import kotlinxmlsigner.evidence.certificate.OfflineOcspReferenceAssessment
import kotlinxmlsigner.evidence.certificate.OfflineOcspRejection
import kotlinxmlsigner.evidence.certificate.OfflineOcspResponseAssessor
import kotlinxmlsigner.evidence.certificate.OfflineOcspResult
import kotlinxmlsigner.evidence.certificate.OfflineOcspStatus
import kotlinxmlsigner.evidence.certificate.OfflineOcspUnavailableReason
import kotlinxmlsigner.internal.crypto.OptimalCryptoPrimitives
import kotlinxmlsigner.internal.crypto.Sha2

private class StatusWorker(private val onDispatch: () -> Unit = {}) : CoroutineDispatcher() {
    override fun dispatch(context: CoroutineContext, block: Runnable) {
        onDispatch()
        block.run()
    }
}

private fun runStatusTest(operation: suspend () -> Unit) {
    var result: Result<Unit>? = null
    operation.startCoroutine(Continuation(EmptyCoroutineContext) { result = it })
    checkNotNull(result).getOrThrow()
}

private fun sha256Hex(bytes: ByteArray) =
    checkNotNull(OptimalCryptoPrimitives.digest(Sha2.SHA_256, bytes)).toHexString()

private fun ByteArray.corrupted(): ByteArray =
    copyOf().apply { this[lastIndex] = (last().toInt() xor 1).toByte() }

private fun OfflineOcspReferenceAssessment.assertRejected(expected: OfflineOcspRejection) {
    assertNull(identity)
    assertEquals(expected = expected, actual = assertIs<OfflineOcspResult.Rejected>(result).reason)
}

internal class OcspResponseTest {
    private val fixture = OcspFixture()
    private val ca = fixture.ca
    private val assessor = OfflineOcspResponseAssessor(StatusWorker())

    private suspend fun assess(response: ByteArray, target: ByteArray = ca.target) =
        assessor.assessWithReferenceIdentity(
            responseDer = response,
            targetCertificateDer = target,
            issuerCertificateDer = ca.issuer,
            policy = fixture.policy,
        )

    @Test
    fun identityUsesOriginalBytes() = runStatusTest {
        val response = fixture.response()
        val target = ca.target.copyOf()
        val issuer = ca.issuer.copyOf()
        val expected = sha256Hex(response)
        val worker = StatusWorker {
            response.fill(0)
            target.fill(0)
            issuer.fill(0)
        }
        val proof =
            OfflineOcspResponseAssessor(worker)
                .assessWithReferenceIdentity(
                    responseDer = response,
                    targetCertificateDer = target,
                    issuerCertificateDer = issuer,
                    policy = fixture.policy,
                )
        val identity = assertNotNull(proof.identity)
        assertEquals(expected = expected, actual = identity.responseSha256)
        assertEquals(expected = sha256Hex(ca.target), actual = identity.targetCertificateSha256)
        assertEquals(expected = sha256Hex(ca.issuer), actual = identity.issuerCertificateSha256)
        assertEquals(expected = fixture.policy.evaluationTime, actual = identity.producedAt)
        val id = assertIs<OcspReferenceResponder.ByName>(identity.responder)
        assertEquals(expected = ca.name.derEncoded.toHexString(), actual = id.nameDerHex)
        assertEquals(
            expected = OfflineOcspStatus.GOOD,
            actual = assertIs<OfflineOcspResult.Applicable>(proof.result).status,
        )
    }

    @Test
    fun verifyBothSignaturesAndAge() = runStatusTest {
        val response = fixture.response()
        assess(response.corrupted()).assertRejected(OfflineOcspRejection.INVALID_SIGNATURE)
        assess(response, ca.target.corrupted())
            .assertRejected(OfflineOcspRejection.INVALID_EVIDENCE)
        val deadline = fixture.policy.evaluationTime + fixture.policy.maximumAge
        val stale = fixture.policy.copy(evaluationTime = deadline + 1.nanoseconds)
        assessor
            .assessWithReferenceIdentity(
                responseDer = response,
                targetCertificateDer = ca.target,
                issuerCertificateDer = ca.issuer,
                policy = stale,
            )
            .assertRejected(OfflineOcspRejection.STALE_EVIDENCE)
        val usage = Asn1BitString(true)
        val wrongCa = ca.issueCa(usage)
        assessor
            .assessWithReferenceIdentity(
                responseDer = response,
                targetCertificateDer = ca.target,
                issuerCertificateDer = wrongCa,
                policy = fixture.policy,
            )
            .assertRejected(OfflineOcspRejection.ISSUER_MISMATCH)
    }

    @Test
    fun rejectMalformedEvidence() = runStatusTest {
        val response = fixture.response()
        assess(response + byteArrayOf(0)).assertRejected(OfflineOcspRejection.INVALID_EVIDENCE)
        val malformed = Asn1Sequence(emptyList()).derEncoded
        assess(fixture.response(candidates = listOf(ca.issuer, malformed)))
            .assertRejected(OfflineOcspRejection.INVALID_EVIDENCE)
        val tooMany = List(9) { ca.issuer }
        assess(fixture.response(candidates = tooMany))
            .assertRejected(OfflineOcspRejection.INPUT_LIMIT)
        val extension = Asn1.ExplicitlyTagged(1uL) { +Asn1.Int(1) }
        assess(fixture.response(extra = extension).corrupted())
            .assertRejected(OfflineOcspRejection.INVALID_SIGNATURE)
        assess(fixture.response(extra = extension))
            .assertRejected(OfflineOcspRejection.INVALID_EVIDENCE)
        val unsupported = Asn1Sequence(listOf(pathOid("1.2.840.113549.1.1.5")))
        assess(fixture.response(algorithm = unsupported))
            .assertRejected(OfflineOcspRejection.UNSUPPORTED_ALGORITHM)
    }

    @Test
    fun requireUniqueDelegate() = runStatusTest {
        val signer = fixture.delegate
        val certificate = fixture.delegateCertificate()
        val approved = assess(fixture.response(signer, candidates = listOf(certificate)))
        val id = assertIs<OcspReferenceResponder.ByName>(assertNotNull(approved.identity).responder)
        assertEquals(expected = signer.name.derEncoded.toHexString(), actual = id.nameDerHex)
        assess(fixture.response(signer)).assertRejected(OfflineOcspRejection.RESPONDER_MISMATCH)
        val duplicates = listOf(certificate, certificate)
        assess(fixture.response(signer, candidates = duplicates))
            .assertRejected(OfflineOcspRejection.AMBIGUOUS_RESPONDER)
        val wrong = fixture.delegateCertificate(listOf(ocspNoCheck()))
        assess(fixture.response(signer, candidates = listOf(wrong)))
            .assertRejected(OfflineOcspRejection.RESPONDER_UNAUTHORIZED)
        assess(fixture.response(signer, candidates = listOf(certificate.corrupted())))
            .assertRejected(OfflineOcspRejection.RESPONDER_UNAUTHORIZED)
    }

    @Test
    fun checkDelegateNoCheck() = runStatusTest {
        val purpose = fixture.signing
        val signer = fixture.delegate
        val missing = fixture.delegateCertificate(listOf(purpose))
        val unavailable = assess(fixture.response(signer, candidates = listOf(missing)))
        assertNull(unavailable.identity)
        assertEquals(
            expected = OfflineOcspUnavailableReason.RESPONDER_REVOCATION_REQUIRED,
            actual = assertIs<OfflineOcspResult.Unavailable>(unavailable.result).reason,
        )
        val critical = fixture.delegateCertificate(listOf(purpose, ocspNoCheck(critical = true)))
        assess(fixture.response(signer, candidates = listOf(critical)))
            .assertRejected(OfflineOcspRejection.RESPONDER_UNAUTHORIZED)
        val wrong = fixture.delegateCertificate(listOf(purpose, ocspNoCheck(Asn1.Int(1))))
        assess(fixture.response(signer, candidates = listOf(wrong)))
            .assertRejected(OfflineOcspRejection.INVALID_EVIDENCE)
    }

    @Test
    fun enforcesEnvelopeAndInnerLimits() = runStatusTest {
        val never = OfflineOcspResponseAssessor(StatusWorker { error("Unexpected dispatch") })
        val oversized = ByteArray(MAXIMUM_OCSP_RESPONSE_BYTES + 1)
        never
            .assessWithReferenceIdentity(
                responseDer = oversized,
                targetCertificateDer = ca.target,
                issuerCertificateDer = ca.issuer,
                policy = fixture.policy,
            )
            .assertRejected(OfflineOcspRejection.INPUT_LIMIT)
        assess(wrapOcsp(ByteArray(BASIC_OCSP_BYTES + 1)))
            .assertRejected(OfflineOcspRejection.INPUT_LIMIT)
        assess(wrapOcsp(byteArrayOf())).assertRejected(OfflineOcspRejection.INVALID_EVIDENCE)
        val badHash = Asn1.ExplicitlyTagged(2uL) { +Asn1.OctetString(ByteArray(19)) }
        assess(fixture.response(id = badHash)).assertRejected(OfflineOcspRejection.INVALID_EVIDENCE)
        val noMatch = Asn1.ExplicitlyTagged(2uL) { +Asn1.OctetString(ByteArray(20)) }
        assess(fixture.response(id = noMatch))
            .assertRejected(OfflineOcspRejection.RESPONDER_MISMATCH)
    }

    @Test
    fun cancelDuringPathCapture() {
        val job = Job()
        val path =
            object : AbstractList<ByteArray>() {
                override val size = 1

                override fun get(index: Int): ByteArray {
                    check(index == 0)
                    job.cancel()
                    return byteArrayOf()
                }
            }
        val operation = suspend {
            OfflineCertificatePathAssessor(StatusWorker { error("Unexpected dispatch") })
                .assess(
                    expectedLeafCertificateDer = ca.target,
                    orderedPath = path,
                    explicitAnchors = listOf(ca.issuer),
                    validationTime = fixture.policy.evaluationTime,
                )
            Unit
        }
        var result: Result<Unit>? = null
        operation.startCoroutine(Continuation(job) { result = it })
        assertFailsWith<CancellationException> { checkNotNull(result).getOrThrow() }
    }

    @Test
    fun detachSelectedAnchorAndLeaf() = runStatusTest {
        val other = PathFixture("OCSP authority")
        val decoy = other.issue(other, listOf(caExtension()))
        val issuer = ca.issuer.copyOf()
        val target = ca.target.copyOf()
        val worker = StatusWorker {
            issuer.fill(0)
            target.fill(0)
        }
        val path =
            OfflineCertificatePathAssessor(worker)
                .assess(
                    expectedLeafCertificateDer = target,
                    orderedPath = listOf(target),
                    explicitAnchors = listOf(decoy, issuer),
                    validationTime = fixture.policy.evaluationTime,
                )
        assertEquals(expected = CertificatePathStatus.PATH_ACCEPTED, actual = path.path)
        assertNotNull(path.expectedLeafCertificateDer).fill(0)
        assertNotNull(path.acceptedAnchorDer).fill(0)
        assertContentEquals(expected = ca.target, actual = path.expectedLeafCertificateDer)
        assertContentEquals(expected = ca.issuer, actual = path.acceptedAnchorDer)
    }
}
