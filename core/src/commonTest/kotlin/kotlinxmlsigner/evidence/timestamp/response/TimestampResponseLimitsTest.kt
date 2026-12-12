package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlinx.coroutines.Job
import kotlinxmlsigner.evidence.timestamp.RequestDispatcher

private const val SESSION_NODES = 3
private const val TREE_DEPTH = 64

internal class TimestampResponseLimitsTest {
    private val fixture = TimestampFixture()
    private val request = fixture.request()
    private val response = fixture.response
    private val token = fixture.token
    private val input = fixture.input
    private val accepted = setOf(POLICY)
    private val worker = RequestDispatcher()

    @Test
    fun rejectsBeforeDispatch() {
        val blocked = RequestDispatcher { error("Rejected input reached the worker") }
        val limits =
            TimestampResponseLimits(
                maxResponseBytes = response.size - 1,
                maxTokenBytes = token.size - 1,
            )
        val verifier = TimestampResponseAuthenticator(limits, blocked)
        rejectTimestamp(TimestampResponseRejection.INPUT_LIMIT) {
            verifier.authenticate(response, request)
        }
        rejectTimestamp(TimestampResponseRejection.TOKEN_LIMIT) {
            verifier.authenticateEmbedded(
                tokenDer = token,
                canonicalInput = input,
                acceptedPolicies = accepted,
            )
        }
        rejectTimestamp(TimestampResponseRejection.POLICY_LIMIT) {
            verifier.authenticateEmbedded(
                tokenDer = byteArrayOf(),
                canonicalInput = input,
                acceptedPolicies = setOf("1".repeat(POLICY_CHARACTERS + 1)),
            )
        }
        rejectTimestamp(TimestampResponseRejection.CERTIFICATE_LIMIT) {
            verifier.authenticateEmbedded(
                tokenDer = byteArrayOf(),
                canonicalInput = input,
                acceptedPolicies = accepted,
                signerCertificates = List(CERTIFICATE_COUNT + 1) { byteArrayOf() },
            )
        }
    }

    @Test
    fun enforcesInnerByteCeilings() {
        val exact =
            TimestampResponseLimits(
                maxResponseBytes = response.size,
                maxTokenBytes = token.size,
                maxTstInfoBytes = fixture.info.size,
            )
        val verifier = TimestampResponseAuthenticator(exact, worker)
        assertIs<AuthenticatedTimestampResponse>(
            timestampCall { verifier.authenticate(response, request) },
        )
        for ((limits, reason) in
            listOf(
                TimestampResponseLimits(maxTokenBytes = token.size - 1) to
                    TimestampResponseRejection.TOKEN_LIMIT,
                TimestampResponseLimits(maxTstInfoBytes = fixture.info.size - 1) to
                    TimestampResponseRejection.TSTINFO_LIMIT,
                TimestampResponseLimits(structure = TimestampStructureLimits(maxNodes = 0)) to
                    TimestampResponseRejection.NODE_LIMIT,
                TimestampResponseLimits(structure = TimestampStructureLimits(maxDepth = 0)) to
                    TimestampResponseRejection.DEPTH_LIMIT,
            )) {
            val reduced = TimestampResponseAuthenticator(limits, worker)
            rejectTimestamp(reason) { reduced.authenticate(response, request) }
        }
    }

    @Test
    fun sharesSessionWireCharges() {
        val reader =
            TimestampResponseAuthenticator.forVerificationSession(
                maximumWireNodes = SESSION_NODES,
                workerDispatcher = worker,
            )
        val denied = statusResponse(2)
        val first = timestampCall { reader.authenticate(denied, request) }
        assertEquals(expected = TimestampResponseStatus.REJECTION, actual = first.status)
        rejectTimestamp(TimestampResponseRejection.NODE_LIMIT) {
            reader.authenticateEmbedded(
                tokenDer = token,
                canonicalInput = input,
                acceptedPolicies = accepted,
            )
        }
        val fresh = TimestampResponseAuthenticator.forVerificationSession(workerDispatcher = worker)
        assertIs<AuthenticatedTimestampResponse>(
            timestampCall { fresh.authenticate(response, request) },
        )
    }

    @Test
    fun chargesFailedAndDuplicateWork() {
        val reader =
            TimestampResponseAuthenticator.forVerificationSession(
                maximumCandidateCertificateBytes = fixture.signerDer.size,
                workerDispatcher = worker,
            )
        rejectTimestamp(TimestampResponseRejection.POLICY_MISMATCH) {
            reader.authenticate(response, request, acceptedPolicies = setOf(OTHER_POLICY))
        }
        rejectTimestamp(TimestampResponseRejection.CERTIFICATE_LIMIT) {
            reader.authenticateEmbedded(
                tokenDer = token,
                canonicalInput = input,
                acceptedPolicies = accepted,
            )
        }
        val limited =
            TimestampResponseLimits(certificates = TimestampCertificateLimits(maxCertificates = 1))
        val one = TimestampResponseAuthenticator(limited, worker)
        rejectTimestamp(TimestampResponseRejection.CERTIFICATE_LIMIT) {
            one.authenticate(response, request, listOf(fixture.signerDer))
        }
    }

    @Test
    fun checksDerBeforeBinding() {
        val verifier = fixture.verifier
        val invalid = TimestampResponseRejection.INVALID_DER
        rejectTimestamp(invalid) { verifier.authenticate(response + response, request) }
        rejectTimestamp(invalid) {
            verifier.authenticateEmbedded(
                tokenDer = token + byteArrayOf(0),
                canonicalInput = input,
                acceptedPolicies = accepted,
            )
        }
        var root: Asn1Element = Asn1.Int(1)
        repeat(TREE_DEPTH) { root = Asn1Sequence(listOf(root)) }
        rejectTimestamp(TimestampResponseRejection.DEPTH_LIMIT) {
            verifier.authenticate(root.derEncoded, request)
        }
        val opaque = Asn1.OctetString(root.derEncoded)
        rejectTimestamp(TimestampResponseRejection.INVALID_RESPONSE) {
            verifier.authenticate(opaque.derEncoded, request)
        }
        rejectTimestamp(TimestampResponseRejection.MATERIALIZATION_LIMIT) {
            verifier.authenticate(Asn1Sequence(listOf(opaque)).derEncoded, request)
        }
    }

    @Test
    fun retainsCancelledCharges() {
        val supplied = listOf(fixture.signerDer)
        for (isEmbedded in listOf(false, true)) {
            val caller = Job()
            val reader =
                TimestampResponseAuthenticator.forVerificationSession(
                    maximumCandidateCertificateBytes = supplied.first().size,
                    workerDispatcher = RequestDispatcher { caller.cancel() },
                )
            assertFailsWith<CancellationException> {
                timestampCall(caller) {
                    if (isEmbedded) {
                        reader.authenticateEmbedded(
                            tokenDer = token,
                            canonicalInput = input,
                            acceptedPolicies = accepted,
                            signerCertificates = supplied,
                        )
                    } else {
                        reader.authenticate(response, request, supplied)
                    }
                }
            }
            rejectTimestamp(TimestampResponseRejection.CERTIFICATE_LIMIT) {
                reader.authenticate(response, request)
            }
        }
        val fresh =
            TimestampResponseAuthenticator.forVerificationSession(
                maximumCandidateCertificateBytes = supplied.first().size,
                workerDispatcher = worker,
            )
        assertIs<AuthenticatedTimestampResponse>(
            timestampCall { fresh.authenticate(response, request) },
        )
    }

    @Test
    fun propagatesCancellation() {
        val cancelled = CancellationException("caller cancelled")
        val failure =
            assertFailsWith<CancellationException> {
                ResponseDer.parse(
                    bytes = response,
                    limits = TimestampResponseLimits(),
                    checkpoint = { throw cancelled },
                )
            }
        assertSame(expected = cancelled, actual = failure)
    }
}
