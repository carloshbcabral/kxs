package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1BitString
import kotlin.coroutines.Continuation
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.startCoroutine
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Runnable
import kotlinxmlsigner.evidence.certificate.OfflineCrlAssessor
import kotlinxmlsigner.evidence.certificate.OfflineCrlChronology
import kotlinxmlsigner.evidence.certificate.OfflineCrlEvidenceIdentity
import kotlinxmlsigner.evidence.certificate.OfflineCrlReferenceAssessment
import kotlinxmlsigner.evidence.certificate.OfflineCrlRejection
import kotlinxmlsigner.evidence.certificate.OfflineCrlResult
import kotlinxmlsigner.evidence.certificate.OfflineCrlUnavailableReason
import kotlinxmlsigner.internal.crypto.OptimalCryptoPrimitives
import kotlinxmlsigner.internal.crypto.Sha2

private class CrlWorker(private val onDispatch: () -> Unit = {}) : CoroutineDispatcher() {
    override fun dispatch(context: CoroutineContext, block: Runnable) {
        onDispatch()
        block.run()
    }
}

// The injected worker completes synchronously. Never let a suspended test silently pass.
private fun runCrlTest(operation: suspend () -> Unit) {
    var result: Result<Unit>? = null
    operation.startCoroutine(Continuation(EmptyCoroutineContext) { result = it })
    checkNotNull(result).getOrThrow()
}

private fun sourceHash(bytes: ByteArray): String =
    checkNotNull(OptimalCryptoPrimitives.digest(Sha2.SHA_256, bytes)).toHexString()

private fun damagedSignature(bytes: ByteArray): ByteArray =
    bytes.copyOf().apply { this[lastIndex] = (last().toInt() xor 1).toByte() }

internal class DirectCrlTest {
    private val fixture = DirectCrlFixture()
    private val assessor = OfflineCrlAssessor(CrlWorker())
    private val issued = Instant.parse("2026-05-01T12:00:00Z")
    private val expires = Instant.parse("2026-05-02T12:00:00Z")
    private val held = Instant.parse("2026-05-01T11:59:59Z")

    private suspend fun reference(
        list: ByteArray = fixture.list,
        at: Instant = issued,
        target: ByteArray = fixture.target,
    ): OfflineCrlReferenceAssessment =
        assessor.assessWithReferenceIdentity(
            crlDer = list,
            targetCertificateDer = target,
            issuerCertificateDer = fixture.issuer,
            evaluationTime = at,
        )

    @Test
    fun ownsCapturedInputsAndName() = runCrlTest {
        val list = fixture.list.copyOf()
        val target = fixture.target.copyOf()
        val issuer = fixture.issuer.copyOf()
        val worker = CrlWorker {
            list.fill(0)
            target.fill(0)
            issuer.fill(0)
        }
        val assessment =
            OfflineCrlAssessor(worker)
                .assessWithReferenceIdentity(
                    crlDer = list,
                    targetCertificateDer = target,
                    issuerCertificateDer = issuer,
                    evaluationTime = issued,
                )
        assertTrue(list.all { it == 0.toByte() })
        val result = assertIs<OfflineCrlResult.Revoked>(assessment.result)
        assertEquals(expected = held, actual = result.revocationTime)
        assertEquals(expected = CrlReason.CERTIFICATE_HOLD, actual = result.revocationReason)
        val identity = assertNotNull(assessment.identity)
        val expected =
            OfflineCrlEvidenceIdentity(
                crlSha256 = sourceHash(fixture.list),
                targetCertificateSha256 = sourceHash(fixture.target),
                issuerCertificateSha256 = sourceHash(fixture.issuer),
            )
        assertEquals(expected = expected, actual = identity.source)
        assertEquals(expected = issued, actual = identity.thisUpdate)
        assertEquals(expected = "abcd", actual = identity.numberHex)
        identity.issuerDer.fill(0)
        assertContentEquals(
            expected = pathName("Direct CRL issuer").derEncoded,
            actual = identity.issuerDer,
        )
    }

    @Test
    fun verifiesBothSignatures() = runCrlTest {
        val invalid = OfflineCrlRejection.INVALID_SIGNATURE
        val pairs =
            listOf(
                damagedSignature(fixture.list) to fixture.target,
                fixture.list to damagedSignature(fixture.target),
            )
        for ((list, target) in pairs) {
            val assessment = reference(list = list, at = expires, target = target)
            assertEquals(expected = OfflineCrlResult.Rejected(invalid), actual = assessment.result)
            assertNull(assessment.identity)
            val dates =
                assessor.inspectChronology(
                    crlDer = list,
                    targetCertificateDer = target,
                    issuerCertificateDer = fixture.issuer,
                )
            assertEquals(expected = OfflineCrlChronology.Rejected(invalid), actual = dates)
        }
    }

    @Test
    fun requiresCaAndCrlUsage() = runCrlTest {
        val certificateOnly = Asn1BitString(false, false, false, false, false, true)
        val listOnly = Asn1BitString(false, false, false, false, false, false, true)
        val denied =
            listOf(
                fixture.issueCa(null),
                fixture.issueCa(certificateOnly),
                fixture.issueCa(listOnly, isCa = false),
            )
        for (issuer in denied) {
            val result =
                assessor.assess(
                    crlDer = fixture.list,
                    targetCertificateDer = fixture.target,
                    issuerCertificateDer = issuer,
                    evaluationTime = issued,
                )
            val refusal = assertIs<OfflineCrlResult.Rejected>(result)
            assertEquals(
                expected = OfflineCrlRejection.CERTIFICATE_CONSTRAINTS,
                actual = refusal.reason,
            )
        }
        val valid =
            assessor.assess(
                crlDer = fixture.list,
                targetCertificateDer = fixture.target,
                issuerCertificateDer = fixture.issueCa(listOnly),
                evaluationTime = issued,
            )
        assertIs<OfflineCrlResult.Revoked>(valid)
    }

    @Test
    fun limitsReferenceAvailability() = runCrlTest {
        val empty = fixture.signedList(entryTime = null, number = null)
        val last = expires - 1.nanoseconds
        val available = reference(list = empty, at = last)
        assertEquals(
            expected =
                OfflineCrlResult.NotListed(
                    evaluationTime = last,
                    thisUpdate = issued,
                    nextUpdate = expires,
                ),
            actual = available.result,
        )
        val identity = assertNotNull(available.identity)
        assertNull(identity.numberHex)
        assertEquals(expected = sourceHash(empty), actual = identity.source.crlSha256)
        val edges =
            listOf(
                issued - 1.nanoseconds to OfflineCrlUnavailableReason.FUTURE_LIST,
                expires to OfflineCrlUnavailableReason.STALE_LIST,
            )
        for ((at, reason) in edges) {
            val assessment = reference(list = empty, at = at)
            assertNull(assessment.identity)
            val result = assertIs<OfflineCrlResult.Unavailable>(assessment.result)
            assertEquals(expected = reason, actual = result.reason)
            assertEquals(expected = at, actual = result.evaluationTime)
        }
    }

    @Test
    fun rejectsFutureEntryStatus() = runCrlTest {
        val future = fixture.signedList(entryTime = "260501120001Z")
        val timeline =
            assessor.inspectChronology(
                crlDer = future,
                targetCertificateDer = fixture.target,
                issuerCertificateDer = fixture.issuer,
            )
        val observed = assertIs<OfflineCrlChronology.Observed>(timeline)
        assertTrue(observed.hasEntriesAfterThisUpdate)
        assertTrue(observed.issuedWithinIssuerValidity)
        assertEquals(
            expected = Instant.parse("2026-05-01T12:00:01Z"),
            actual = observed.targetEntryDate,
        )
        assertEquals(expected = sourceHash(future), actual = observed.identity.crlSha256)
        val invalid = OfflineCrlUnavailableReason.INCONSISTENT_TIMELINE
        val cases =
            listOf(
                future to invalid,
                fixture.signedList(next = "260501120000Z") to invalid,
                fixture.signedList(next = null) to OfflineCrlUnavailableReason.MISSING_NEXT_UPDATE,
            )
        for ((list, reason) in cases) {
            val assessment = reference(list = list)
            assertNull(assessment.identity)
            val result = assertIs<OfflineCrlResult.Unavailable>(assessment.result)
            assertEquals(expected = reason, actual = result.reason)
        }
    }

    @Test
    fun checksIssuerExpiry() = runCrlTest {
        val list = fixture.signedList(next = "270102000000Z")
        val end = Instant.parse("2027-01-01T00:00:00Z")
        assertNotNull(reference(list = list, at = end).identity)
        val outside = reference(list = list, at = end + 1.nanoseconds)
        assertNull(outside.identity)
        val result = assertIs<OfflineCrlResult.Unavailable>(outside.result)
        assertEquals(
            expected = OfflineCrlUnavailableReason.SIGNER_OUTSIDE_VALIDITY,
            actual = result.reason,
        )
    }

    @Test
    fun boundsBeforeDispatch() = runCrlTest {
        val bounded =
            OfflineCrlAssessor(CrlWorker { error("Oversized certificate reached worker") })
        val excess = ByteArray(SignedCertificate.MAX_BYTES + 1)
        val reference =
            bounded.assessWithReferenceIdentity(
                crlDer = fixture.list,
                targetCertificateDer = excess,
                issuerCertificateDer = fixture.issuer,
                evaluationTime = issued,
            )
        val limit = OfflineCrlRejection.INPUT_LIMIT
        assertEquals(expected = OfflineCrlResult.Rejected(limit), actual = reference.result)
        assertNull(reference.identity)
        val dates =
            bounded.inspectChronology(
                crlDer = fixture.list,
                targetCertificateDer = fixture.target,
                issuerCertificateDer = excess,
            )
        assertEquals(expected = OfflineCrlChronology.Rejected(limit), actual = dates)
    }
}
