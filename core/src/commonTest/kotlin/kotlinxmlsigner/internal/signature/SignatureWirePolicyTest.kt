package kotlinxmlsigner.internal.signature

import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.certificate.PathFixture
import kotlinxmlsigner.internal.crypto.CryptoPrimitives
import kotlinxmlsigner.internal.crypto.DerSignatureCrypto
import kotlinxmlsigner.internal.crypto.ReferenceDigests
import kotlinxmlsigner.internal.crypto.Sha2
import kotlinxmlsigner.internal.xades.ProfileSemanticFailure
import kotlinxmlsigner.internal.xades.requireProfileAlgorithms

private const val DIGEST_OPEN = "<ds:DigestValue>"
private const val DIGEST_END = "</ds:DigestValue>"
private const val SIGNATURE_END = "</ds:SignatureMethod>"
private const val DIGEST_METHOD_END = "</ds:DigestMethod>"
private const val WEAK = "http://www.w3.org/2000/09/xmldsig#sha1"

internal class SignatureWirePolicyTest {
    private val fixture = WirePolicyFixture()
    private val extended = listOf(Sha2.SHA_384, Sha2.SHA_512)
    private val valid = SignatureCheckState.VALID
    private val skipped = SignatureCheckState.NOT_EVALUATED
    private val badDigest = SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM
    private val badSignature = SignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM
    private val base = WireCheck(policy = SignatureWirePolicy.BASE)

    @Test
    fun keepsIndependentDigests() {
        val input = fixture.mixed()
        val spki = fixture.spki()
        val verified = fixture.verify(xml = input, key = spki) { spki.fill(0) }
        assertEquals(expected = valid, actual = verified.integrityState)
        assertEquals(
            expected =
                listOf(
                    ReferenceDigestMethod.SHA512,
                    ReferenceDigestMethod.SHA256,
                    ReferenceDigestMethod.SHA384,
                ),
            actual = verified.references.map { it.reference.digestMethod },
        )
        val changed = input.replace(oldValue = ">two<", newValue = ">six<")
        val result = fixture.verify(changed)
        assertEquals(expected = valid, actual = result.signatureState)
        assertEquals(
            expected = listOf("#p" to valid, "#q" to SignatureCheckState.INVALID, "#r" to valid),
            actual = result.references.map { it.reference.uri to it.state },
        )
        reject(badDigest) { fixture.verify(input, base) }
    }

    @Test
    fun chargesMismatchedReference() {
        val input = fixture.mixed().replace(oldValue = ">one<", newValue = ">ten<")
        val total = mixedCanonicalSize(input)
        fun states(limit: Int): SignatureEngineResult =
            fixture.verify(
                input,
                WireCheck(limits = SignatureOperationLimits(maxCanonicalBytes = limit)),
            )
        val invalid = SignatureCheckState.INVALID
        assertEquals(
            expected = listOf(invalid, valid, valid),
            actual = states(total).references.map { it.state },
        )
        val result = states(total - 1)
        assertEquals(expected = valid, actual = result.signatureState)
        assertEquals(
            expected = listOf(invalid, valid, skipped),
            actual = result.references.map { it.state },
        )
        assertEquals(
            expected = SignatureFailure.Shape(SignatureRejection.CANONICAL_BYTES_LIMIT),
            actual = result.references.last().failure,
        )
    }

    @Test
    fun keepsXadesAtBase() {
        val issuer = PathFixture("Signer")
        val certificate = issuer.issue(issuer)
        fun rejected(xml: String, reason: SignatureRejection) {
            reject(reason) { fixture.bind(xml) }
            reject(reason) { fixture.inspect(xml, certificate) }
        }
        for (digest in extended) {
            val input = fixture.direct(digest)
            rejected(input, badDigest)
            val verified = fixture.verify(input)
            assertEquals(expected = valid, actual = verified.integrityState)
            val stop =
                assertFailsWith<ProfileSemanticFailure> { requireProfileAlgorithms(verified) }
            assertEquals(expected = XmlXadesProfileStatus.UNSUPPORTED, actual = stop.status)
            assertEquals(expected = "REFERENCE_DIGEST_ALGORITHM", actual = stop.code)
        }
        val original = fixture.direct(Sha2.SHA_256)
        for (method in listOf(SignatureMethod.RSA_SHA384, SignatureMethod.RSA_SHA512)) {
            rejected(
                original.replace(oldValue = SignatureAlgorithms.RSA_SHA256, newValue = method.uri),
                badSignature,
            )
        }
    }

    @Test
    fun authenticatesBeforeResolving() {
        val input = fixture.mixed()
        val wrongKey = WirePolicyFixture().spki()
        val result = fixture.verify(xml = input, key = wrongKey)
        assertEquals(expected = SignatureCheckState.INVALID, actual = result.signatureState)
        assertEquals(
            expected = listOf("#p" to skipped, "#q" to skipped, "#r" to skipped),
            actual = result.references.map { it.reference.uri to it.state },
        )
        reject(SignatureRejection.CANONICAL_BYTES_LIMIT) {
            fixture.verify(
                input,
                WireCheck(limits = SignatureOperationLimits(maxCanonicalBytes = 1)),
            )
        }
        assertFailsWith<CancellationException> {
            val _ = fixture.verify(input) { throw CancellationException("Cancelled") }
        }
    }

    @Test
    fun rejectsMethodsBeforeImport() {
        val input = fixture.direct(Sha2.SHA_384)
        val invalidKey = byteArrayOf(0)
        val method = SignatureAlgorithms.RSA_SHA256
        for (alias in listOf(WEAK, SHA384_URI.uppercase(), "$SHA384_URI ")) {
            reject(badDigest) {
                fixture.verify(
                    xml = input.replace(oldValue = SHA384_URI, newValue = alias),
                    key = invalidKey,
                )
            }
            reject(badSignature) {
                fixture.verify(
                    xml = input.replace(oldValue = method, newValue = alias),
                    key = invalidKey,
                )
            }
        }
        for (closing in listOf(SIGNATURE_END, DIGEST_METHOD_END)) {
            val parameter = input.replace(oldValue = closing, newValue = "<Extra/>$closing")
            reject(SignatureRejection.UNSUPPORTED_PARAMETERS) {
                fixture.verify(xml = parameter, key = invalidKey)
            }
        }
    }

    @Test
    fun checksWidthAndLexicalBudget() {
        for (digest in Sha2.entries) {
            val input = fixture.direct(digest)
            val original = input.substringAfter(DIGEST_OPEN).substringBefore(DIGEST_END)
            val limit = SignatureOperationLimits(maxDigestLexicalCharacters = original.length)
            val exact = fixture.verify(input, WireCheck(limits = limit))
            assertEquals(expected = valid, actual = exact.integrityState)
            val reduced = limit.copy(maxDigestLexicalCharacters = original.lastIndex)
            reject(SignatureRejection.VALUE_LIMIT) {
                fixture.verify(input, WireCheck(limits = reduced))
            }
            val wrong =
                listOf(
                    "",
                    "!",
                    Base64.encode(ByteArray(digest.bytes - 1)),
                    Base64.encode(ByteArray(digest.bytes + 1)),
                )
            for (value in wrong) {
                val xml = input.replace(oldValue = original, newValue = value)
                reject(SignatureRejection.DIGEST_ENCODING) { fixture.verify(xml) }
            }
        }
    }

    @Test
    fun checksBase64Permission() {
        val enabled = WireCheck(areExtendedTransformsAllowed = true)
        for (digest in extended) {
            val input = fixture.decoded(digest)
            reject(SignatureRejection.UNSUPPORTED_TRANSFORM) { fixture.verify(input) }
            val changed = input.replace(oldValue = ">YQ==<", newValue = ">Yg==<")
            for (xml in listOf(input, changed)) {
                reject(badDigest) {
                    fixture.verify(xml, base.copy(areExtendedTransformsAllowed = true))
                }
            }
            assertEquals(expected = valid, actual = fixture.verify(input, enabled).integrityState)
            val result = fixture.verify(changed, enabled)
            assertEquals(expected = valid, actual = result.signatureState)
            assertEquals(
                expected = SignatureCheckState.INVALID,
                actual = result.references.single().state,
            )
        }
    }

    @Test
    fun keepsManifestChildPolicy() {
        for (digest in Sha2.entries) {
            val xml = fixture.manifest(digest)
            for (policy in SignatureWirePolicy.entries) {
                val options = WireCheck(policy = policy, manifest = XmlSignatureManifestLimits())
                val result = fixture.verify(xml, options)
                assertEquals(expected = valid, actual = result.integrityState)
                val manifest = assertNotNull(result.manifest)
                if (digest == Sha2.SHA_256) {
                    assertNull(manifest.stop)
                    assertEquals(expected = valid, actual = manifest.state)
                    assertEquals(expected = valid, actual = manifest.references.single().state)
                } else {
                    val stop = assertNotNull(manifest.stop)
                    assertEquals(expected = skipped, actual = manifest.state)
                    assertEquals(expected = listOf(0, 0), actual = stop.path)
                    assertEquals(
                        expected = SignatureFailure.Shape(badDigest),
                        actual = stop.failure,
                    )
                }
            }
        }
    }

    @Test
    fun preservesCreationPolicy() {
        val disallowed = listOf(SignatureMethod.RSA_SHA384, SignatureMethod.RSA_SHA512)
        for (method in disallowed) {
            assertEquals(
                expected = method,
                actual = SignatureWirePolicy.SHA2.signatureMethod(method.uri),
            )
            reject(badSignature) { SignatureMethod.fromUri(method.uri) }
            reject(badSignature) { SignatureWirePolicy.BASE.signatureMethod(method.uri) }
            val operation = DerSignatureCrypto { error("Unexpected signing checkpoint") }
            reject(badSignature) {
                operation.sign(
                    pkcs8 = byteArrayOf(),
                    spki = fixture.spki(),
                    signedInfo = byteArrayOf(1),
                    method = method,
                )
            }
        }
    }

    @Test
    fun keepsProviderFailuresDistinct() {
        val missing = ReferenceDigests(CryptoPrimitives { _, _ -> null }) {}
        val wrong = ReferenceDigests(CryptoPrimitives { _, _ -> byteArrayOf() }) {}
        val legacy = ReferenceDigestMatcher { _, _ -> false }
        val input = byteArrayOf(1)
        for (method in ReferenceDigestMethod.entries) {
            val expected = ByteArray(method.bytes)
            reject(SignatureRejection.ALGORITHM_UNAVAILABLE) {
                missing.matchesDigest(method = method, canonicalBytes = input, expected = expected)
            }
            reject(SignatureRejection.PROVIDER_FAILURE) {
                wrong.matchesDigest(method = method, canonicalBytes = input, expected = expected)
            }
            if (method == ReferenceDigestMethod.SHA256) {
                assertFalse(
                    legacy.matchesDigest(
                        method = method,
                        canonicalBytes = input,
                        expected = expected,
                    ),
                )
            } else {
                reject(badDigest) {
                    legacy.matchesDigest(
                        method = method,
                        canonicalBytes = input,
                        expected = expected,
                    )
                }
            }
        }
    }

    private fun reject(reason: SignatureRejection, operation: () -> Any) {
        val error =
            assertFailsWith<SignatureOperationException> {
                val _ = operation()
            }
        assertEquals(expected = reason, actual = error.reason)
    }
}
