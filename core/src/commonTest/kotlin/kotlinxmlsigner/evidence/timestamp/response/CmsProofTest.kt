package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.Asn1Structure
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.parse
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlinxmlsigner.internal.crypto.CryptoPrimitives
import kotlinxmlsigner.internal.crypto.OptimalCryptoPrimitives
import kotlinxmlsigner.internal.crypto.OptimalSignatures
import kotlinxmlsigner.internal.crypto.SignaturePrimitives
import kotlinxmlsigner.internal.crypto.SignatureScheme
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

private const val RSA_NODES = 3
private const val RSA_PSS = "1.2.840.113549.1.1.10"
private const val EC_SHA384 = "1.2.840.10045.4.3.3"

private class CmsVerifier(private val verdict: () -> Boolean) :
    SignaturePrimitives by OptimalSignatures {
    var calls = 0
        private set

    override fun verify(
        scheme: SignatureScheme,
        spki: ByteArray,
        input: ByteArray,
        signature: ByteArray,
        checkpoint: () -> Unit,
    ): Boolean {
        calls++
        return verdict()
    }
}

private fun wireNodes(root: Asn1Element): Int =
    if (root is Asn1Structure) 1 + root.children.sumOf(::wireNodes) else 1

internal class CmsProofTest {
    private val fixture = CmsProofFixture()
    private val nil = Asn1Primitive(Asn1Element.Tag.NULL, byteArrayOf())
    private val certificate = fixture.certificate
    private val other = fixture.other
    private val token = fixture.token()
    private val reader = CmsTokens()
    private val invalidDer = TimestampResponseRejection.INVALID_DER
    private val invalid = TimestampResponseRejection.INVALID_RESPONSE
    private val signature = TimestampResponseRejection.INVALID_SIGNATURE
    private val unsupported = TimestampResponseRejection.UNSUPPORTED_ALGORITHM
    private val missing = TimestampResponseRejection.MISSING_SIGNER_CERTIFICATE
    private val mismatch = TimestampResponseRejection.ESS_CERTIFICATE_MISMATCH
    private val limit = TimestampResponseRejection.CERTIFICATE_LIMIT

    private fun reject(
        reason: TimestampResponseRejection,
        bytes: ByteArray = token,
        supplied: List<ByteArray> = listOf(certificate),
        verifier: CmsTokens = reader,
    ) {
        val failure =
            assertFailsWith<TimestampResponseException> {
                verifier.verify(bytes, supplied)
            }
        assertEquals(expected = reason, actual = failure.reason)
    }

    @Test
    fun ownsInputsAndBindsContent() {
        val original = token.copyOf()
        val external = certificate.copyOf()
        val snapshot = CmsTokens {
            original.fill(0)
            external.fill(0)
        }
        val proof = snapshot.verify(original, listOf(external))
        assertContentEquals(expected = certificate, actual = proof.signerDer)
        assertContentEquals(expected = fixture.input.content, actual = proof.content)
        val embedded = fixture.token(embedded = certificate)
        val result = reader.verify(embedded, listOf(other, certificate))
        assertContentEquals(expected = certificate, actual = result.signerDer)
        assertContentEquals(expected = fixture.input.content, actual = result.content)
    }

    @Test
    fun requiresSidAndExactEss() {
        reject(missing, supplied = emptyList())
        reject(missing, fixture.token(sid = cmsSki(2)))
        reject(missing, fixture.token(sid = issuerSid(2)))
        reject(missing, supplied = listOf(fixture.ca.issue(fixture.signer)))
        reject(mismatch, supplied = listOf(other))
        reject(invalid, fixture.token(sid = Asn1Sequence(emptyList())))
        val result = reader.verify(fixture.withIssuer(essIssuer()), listOf(other, certificate))
        assertContentEquals(expected = certificate, actual = result.signerDer)
        reject(mismatch, fixture.withIssuer(essIssuer(2)))
        reject(
            mismatch,
            fixture.withIssuer(Asn1Sequence(listOf(Asn1Sequence(emptyList()), Asn1.Int(1)))),
        )
        reject(
            TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES,
            fixture.withIssuer(Asn1Sequence(emptyList())),
        )
    }

    @Test
    fun rejectsAmbiguousCandidates() {
        val spy = CmsVerifier { true }
        val collision = CryptoPrimitives { algorithm, bytes ->
            if (bytes.contentEquals(other)) {
                fixture.hash
            } else {
                OptimalCryptoPrimitives.digest(algorithm, bytes)
            }
        }
        val verifier = CmsTokens(primitives = collision, signatures = spy)
        reject(
            TimestampResponseRejection.AMBIGUOUS_SIGNER_CERTIFICATE,
            supplied = listOf(certificate, other),
            verifier = verifier,
        )
        reject(
            invalidDer,
            supplied = listOf(certificate, certificate.copyOf(certificate.size - 1)),
            verifier = verifier,
        )
        assertEquals(expected = 0, actual = spy.calls)
    }

    @Test
    fun rejectsMalformedTail() {
        val original = Asn1Element.parse(certificate).asSequence().children
        val tbs = original.first().asSequence().children
        val version = Asn1.ExplicitlyTagged(0uL) { +Asn1.Int(0) }
        val body = Asn1Sequence(listOf(version) + tbs.drop(1))
        val explicit = Asn1Sequence(listOf(body) + original.drop(1))
        val defaults =
            Asn1Sequence(
                listOf(
                    cmsOid("2.5.29.14"),
                    Asn1.Bool(false),
                    Asn1.OctetString(Asn1.OctetString(byteArrayOf(1)).derEncoded),
                ),
            )
        val critical = fixture.ca.issue(fixture.signer, listOf(defaults))
        reject(invalidDer, supplied = listOf(certificate, explicit.derEncoded))
        reject(invalidDer, supplied = listOf(certificate, critical))
        reject(invalid, supplied = listOf(certificate, fixture.input.certificate.derEncoded))
        reject(invalidDer, supplied = listOf(certificate, byteArrayOf()))
        val badKey = fixture.ca.issue(CmsSubject("Invalid", Asn1Sequence(emptyList())))
        reject(TimestampResponseRejection.DISALLOWED_KEY, supplied = listOf(certificate, badKey))
    }

    @Test
    fun boundsCombinedCandidates() {
        val size = certificate.size
        val ceilings =
            TimestampCertificateLimits(
                maxCertificateBytes = size,
                maxCertificates = 2,
                maxTotalCertificateBytes = size * 2,
            )
        val bounded = CmsTokens(limits = TimestampResponseLimits(certificates = ceilings))
        val embedded = fixture.token(embedded = certificate)
        val candidates = listOf(certificate, certificate)
        val proof = bounded.verify(embedded, listOf(certificate))
        assertContentEquals(expected = certificate, actual = proof.signerDer)
        reject(reason = limit, bytes = embedded, supplied = candidates, verifier = bounded)
        reject(limit, supplied = candidates + listOf(certificate), verifier = bounded)
        reject(limit, supplied = listOf(ByteArray(size + 1)), verifier = bounded)
        val total = TimestampCertificateLimits(maxTotalCertificateBytes = size * 2 - 1)
        reject(
            limit,
            supplied = candidates,
            verifier = CmsTokens(limits = TimestampResponseLimits(certificates = total)),
        )
        val pair =
            PairedTimestampBudget(
                maximumNodes = PAIRED_TIMESTAMP_WIRE_NODES,
                maximumCandidateBytes = size,
            )
        val paired = CmsTokens(budget = pair)
        paired.verify(token, listOf(certificate))
        reject(limit, verifier = paired)
    }

    @Test
    fun chargesEachRsaKey() {
        val rsa = RsaProofFixture(fixture)
        val bytes = rsa.token()
        val candidates = listOf(rsa.certificate, rsa.certificate)
        val nodes =
            wireNodes(Asn1Element.parse(bytes)) +
                candidates.size * (wireNodes(Asn1Element.parse(rsa.certificate)) + RSA_NODES)
        val total = rsa.certificate.size * candidates.size
        val exact =
            CmsTokens(
                budget = PairedTimestampBudget(maximumNodes = nodes, maximumCandidateBytes = total),
            )
        val proof = exact.verify(bytes, candidates)
        assertContentEquals(expected = rsa.certificate, actual = proof.signerDer)
        val smaller =
            CmsTokens(
                budget =
                    PairedTimestampBudget(maximumNodes = nodes - 1, maximumCandidateBytes = total),
            )
        reject(
            reason = TimestampResponseRejection.NODE_LIMIT,
            bytes = bytes,
            supplied = candidates,
            verifier = smaller,
        )
        val identifier = cmsAlgorithm(CMS_RSA_SHA256, nil)
        val second = reader.verify(rsa.token(identifier), candidates)
        assertContentEquals(expected = rsa.certificate, actual = second.signerDer)
        reject(
            signature,
            rsa.token(value = rsa.signature.copyOf(rsa.signature.size - 1)),
            candidates,
        )
        reject(signature, rsa.token(value = ByteArray(rsa.signature.size)), candidates)
    }

    @Test
    fun checksSignatureInputs() {
        val spy = CmsVerifier { true }
        val verifier = CmsTokens(signatures = spy)
        reject(unsupported, fixture.token(algorithm = cmsAlgorithm(RSA_PSS)), verifier = verifier)
        reject(
            unsupported,
            fixture.token(algorithm = cmsAlgorithm(CMS_EC_SHA256, nil)),
            verifier = verifier,
        )
        reject(
            unsupported,
            fixture.token(algorithm = cmsAlgorithm(RSA_OID, Asn1.Int(1))),
            verifier = verifier,
        )
        reject(
            TimestampResponseRejection.ALGORITHM_MISMATCH,
            fixture.token(algorithm = cmsAlgorithm(EC_SHA384)),
            verifier = verifier,
        )
        reject(
            TimestampResponseRejection.DISALLOWED_KEY,
            fixture.token(algorithm = cmsAlgorithm(RSA_OID)),
            verifier = verifier,
        )
        reject(invalidDer, fixture.token(value = byteArrayOf(1)), verifier = verifier)
        val zero = Asn1Sequence(listOf(Asn1.Int(0), Asn1.Int(1)))
        reject(signature, fixture.token(value = zero.derEncoded), verifier = verifier)
        assertEquals(expected = 0, actual = spy.calls)
        reject(signature, fixture.token(value = fixture.ca.sign(token)))
    }

    @Test
    fun distinguishesProviderFailures() {
        val broken = TimestampResponseRejection.PROVIDER_FAILURE
        val badKey = TimestampResponseRejection.DISALLOWED_KEY
        val pairs =
            mapOf(
                SignatureRejection.KEY_UNUSABLE to badKey,
                SignatureRejection.ALGORITHM_UNAVAILABLE to unsupported,
                SignatureRejection.SIGNATURE_PROCESSING_FAILURE to broken,
                SignatureRejection.PROVIDER_FAILURE to broken,
            )
        for ((reason, expected) in pairs) {
            reject(
                expected,
                verifier = CmsTokens(signatures = CmsVerifier { rejectSignature(reason) }),
            )
        }
        reject(signature, verifier = CmsTokens(signatures = CmsVerifier { false }))
    }

    @Test
    fun propagatesCancellation() {
        val wrapped = CryptoPrimitives { _, _ ->
            throw IllegalStateException(CancellationException())
        }
        assertFailsWith<CancellationException> {
            CmsTokens(primitives = wrapped).verify(token, listOf(certificate))
        }
        assertFailsWith<CancellationException> {
            CmsTokens { throw CancellationException() }.verify(token, listOf(certificate))
        }
    }

    @Test
    fun propagatesFatalErrors() {
        assertFailsWith<AssertionError> {
            CmsTokens(signatures = CmsVerifier { throw AssertionError() })
                .verify(token, listOf(certificate))
        }
    }
}
