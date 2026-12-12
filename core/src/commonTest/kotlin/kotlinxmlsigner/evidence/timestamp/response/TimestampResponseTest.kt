package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinxmlsigner.evidence.timestamp.RequestDispatcher
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.internal.certificate.ALT_NAME
import kotlinxmlsigner.internal.certificate.caExtension
import kotlinxmlsigner.internal.certificate.extension

internal class TimestampResponseTest {
    private val fixture = TimestampFixture()
    private val request = fixture.request()
    private val verifier = fixture.verifier
    private val response = fixture.response
    private val token = fixture.token
    private val accepted = setOf(POLICY)

    @Test
    fun authenticatesDetachedEvidence() {
        val bytes = response.copyOf()
        val dispatch = RequestDispatcher { bytes.fill(0) }
        val reader = TimestampResponseAuthenticator(workerDispatcher = dispatch)
        val result =
            assertIs<AuthenticatedTimestampResponse>(
                timestampCall { reader.authenticate(bytes, request) },
            )
        assertTrue(bytes.all { it == 0.toByte() })
        result.responseDer.fill(0)
        result.tokenDer.fill(0)
        result.signerCertificateDer.fill(0)
        result.tstInfoDer.fill(0)
        result.digest.fill(0)
        assertContentEquals(expected = response, actual = result.responseDer)
        assertContentEquals(expected = token, actual = result.tokenDer)
        assertContentEquals(expected = fixture.signerDer, actual = result.signerCertificateDer)
        assertContentEquals(expected = fixture.info, actual = result.tstInfoDer)
        assertContentEquals(expected = fixture.digest, actual = result.digest)
        assertContentEquals(expected = byteArrayOf(1), actual = result.nonce)
        assertEquals(expected = FRACTION, actual = result.generationTime.fractionalSeconds)
        assertEquals(expected = POLICY, actual = result.policy)
        assertEquals(expected = TimestampResponseStatus.GRANTED, actual = result.status)
        val pending = TimestampAssessment.NOT_ASSESSED
        assertEquals(expected = pending, actual = result.pathAssessment)
        assertEquals(expected = pending, actual = result.revocationAssessment)
        assertEquals(expected = pending, actual = result.timeAssessment)
    }

    @Test
    fun correlatesRequest() {
        val other = fixture.digest.copyOf().apply { fill(0) }
        for ((different, reason) in
            listOf(
                fixture.request(value = other) to TimestampResponseRejection.IMPRINT_MISMATCH,
                fixture.request(policy = OTHER_POLICY) to
                    TimestampResponseRejection.POLICY_MISMATCH,
                fixture.request(nonce = byteArrayOf(2)) to
                    TimestampResponseRejection.NONCE_MISMATCH,
                fixture.request(isRequested = false) to TimestampResponseRejection.CERTREQ_MISMATCH,
                fixture.request(policy = null) to TimestampResponseRejection.POLICY_MISMATCH,
            )) {
            rejectTimestamp(reason) { verifier.authenticate(response, different) }
        }
        rejectTimestamp(TimestampResponseRejection.POLICY_MISMATCH) {
            verifier.authenticate(response, request, acceptedPolicies = setOf(OTHER_POLICY))
        }
        val unspecified = fixture.request(policy = null)
        assertIs<AuthenticatedTimestampResponse>(
            timestampCall {
                verifier.authenticate(response, unspecified, acceptedPolicies = accepted)
            },
        )
    }

    @Test
    fun supportsSuppliedCertificates() {
        val external = statusResponse(1, fixture.token(isEmbedded = false))
        val supplied = listOf(fixture.signerDer.copyOf())
        val worker = RequestDispatcher { supplied.first().fill(0) }
        val reader = TimestampResponseAuthenticator(workerDispatcher = worker)
        val bare = fixture.request(isRequested = false)
        val result = timestampCall { reader.authenticate(external, bare, supplied) }
        assertEquals(
            expected = TimestampResponseStatus.GRANTED_WITH_MODIFICATIONS,
            actual = result.status,
        )
        rejectTimestamp(TimestampResponseRejection.CERTREQ_MISMATCH) {
            verifier.authenticate(external, request, listOf(fixture.signerDer))
        }
        rejectTimestamp(TimestampResponseRejection.MISSING_SIGNER_CERTIFICATE) {
            verifier.authenticate(external, bare)
        }
    }

    @Test
    fun bindsCanonicalInputAndPolicy() {
        val canonical = fixture.input.copyOf()
        val copy = token.copyOf()
        val reader =
            TimestampResponseAuthenticator(
                workerDispatcher =
                    RequestDispatcher {
                        canonical.fill(0)
                        copy.fill(0)
                    },
            )
        val proof = timestampCall {
            reader.authenticateEmbedded(
                tokenDer = copy,
                canonicalInput = canonical,
                acceptedPolicies = accepted,
            )
        }
        assertContentEquals(expected = token, actual = proof.tokenDer)
        assertContentEquals(expected = fixture.signerDer, actual = proof.signerCertificateDer)
        assertEquals(expected = POLICY, actual = proof.policy)
        assertEquals(expected = TimestampDigestAlgorithm.SHA_256, actual = proof.algorithm)
        rejectTimestamp(TimestampResponseRejection.IMPRINT_MISMATCH) {
            verifier.authenticateEmbedded(
                tokenDer = token,
                canonicalInput = canonical,
                acceptedPolicies = accepted,
            )
        }
        rejectTimestamp(TimestampResponseRejection.POLICY_MISMATCH) {
            verifier.authenticateEmbedded(
                tokenDer = token,
                canonicalInput = fixture.input,
                acceptedPolicies = emptySet(),
            )
        }
        val imprint = EmbeddedTimestampImprint(proof.algorithm, fixture.digest)
        val embedded = EmbeddedTimestampAuthenticator(workerDispatcher = RequestDispatcher())
        val direct = timestampCall {
            embedded.authenticate(
                tokenDer = token,
                expectedImprint = imprint,
                signerCertificates = emptyList(),
                acceptedPolicies = accepted,
            )
        }
        assertContentEquals(expected = token, actual = direct.tokenDer)
    }

    @Test
    fun checksSignerPurposeAndName() {
        val purpose = TimestampResponseRejection.INVALID_TSA_PURPOSE
        val critical = TimestampResponseRejection.UNSUPPORTED_CRITICAL_EXTENSION
        val unknown = extension("1.2.3.4.5", Asn1.Int(1))
        for ((extensions, expected) in
            listOf(
                emptyList<Asn1Element>() to purpose,
                listOf(tsaPurpose(critical = false)) to purpose,
                listOf(tsaPurpose(), caExtension()) to purpose,
                listOf(tsaPurpose(), unknown) to critical,
            )) {
            val invalid = fixture.token(der = fixture.issue(extensions))
            rejectTimestamp(expected) { verifier.authenticate(statusResponse(0, invalid), request) }
        }
        val alias = "Alternative"
        val alternate = fixture.info(alias)
        val wrong = fixture.token(content = alternate)
        rejectTimestamp(TimestampResponseRejection.TSA_NAME_MISMATCH) {
            verifier.authenticate(statusResponse(0, wrong), request)
        }
        val names = extension(ALT_NAME, Asn1Sequence(listOf(tsaName(alias))), critical = false)
        val der = fixture.issue(listOf(tsaPurpose(), names))
        val valid = fixture.token(der = der, content = alternate)
        assertIs<AuthenticatedTimestampResponse>(
            timestampCall {
                verifier.authenticate(statusResponse(0, valid), request)
            },
        )
    }

    @Test
    fun classifiesBadExtensions() {
        val invalidUsage = extension("2.5.29.15", Asn1.Int(1))
        val explicitDefault = extension("2.5.29.19", Asn1Sequence(listOf(Asn1.Bool(false))))
        val emptyPurposes = extension("2.5.29.37", Asn1Sequence(emptyList()))
        for ((extensions, expected) in
            listOf(
                listOf(tsaPurpose(), invalidUsage) to
                    TimestampResponseRejection.INVALID_TSA_KEY_USAGE,
                listOf(tsaPurpose(), explicitDefault) to TimestampResponseRejection.INVALID_DER,
                listOf(emptyPurposes) to TimestampResponseRejection.INVALID_TSA_PURPOSE,
            )) {
            val invalid = fixture.token(der = fixture.issue(extensions))
            rejectTimestamp(expected) { verifier.authenticate(statusResponse(0, invalid), request) }
        }
    }

    @Test
    fun rejectsDamagedSignature() {
        val damaged = fixture.token(isDamaged = true)
        rejectTimestamp(TimestampResponseRejection.INVALID_SIGNATURE) {
            verifier.authenticate(statusResponse(0, damaged), request)
        }
    }

    @Test
    fun separatesRemoteStatus() {
        val denied = statusResponse(2)
        val remote =
            assertIs<TimestampRemoteResponse>(
                timestampCall { verifier.authenticate(denied, request) },
            )
        assertEquals(expected = TimestampResponseStatus.REJECTION, actual = remote.status)
        remote.responseDer.fill(0)
        assertContentEquals(expected = denied, actual = remote.responseDer)
        assertTrue(remote.statusMessages.isEmpty() && remote.failureInfo.isEmpty())
        for (invalid in listOf(statusResponse(0), statusResponse(2, token))) {
            rejectTimestamp(TimestampResponseRejection.STATUS_TOKEN_MISMATCH) {
                verifier.authenticate(invalid, request)
            }
        }
    }

    @Test
    fun freezesPolicyChoices() {
        val values = mutableSetOf(POLICY)
        val selection = TimestampPolicySelection(null, values)
        values.clear()
        assertEquals(expected = accepted, actual = selection.acceptedPolicies)
        assertEquals(
            expected = accepted,
            actual = TimestampPolicySelection(POLICY).acceptedPolicies,
        )
        val empty = assertFailsWith<TimestampResponseException> { TimestampPolicySelection(null) }
        assertEquals(expected = TimestampResponseRejection.POLICY_MISMATCH, actual = empty.reason)
    }
}
