package kotlinxmlsigner.internal.signature

import dev.whyoleg.cryptography.algorithms.EC
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.internal.crypto.MAX_SPKI_BYTES
import kotlinxmlsigner.internal.crypto.Sha2

private const val UNKNOWN_ALGORITHM = "urn:unknown"

internal class DerXmlSignatureVerifierTest {
    private val fixture = XmlSignatureFixture()

    @Test
    fun capturesSpkiBeforeCheckpoints() {
        val key = fixture.publicKey()
        val verified =
            fixture.verify(key = key, options = WireOptions(isProjectionRequested = true)) {
                key.fill(0)
            }
        assertTrue(key.all { it == 0.toByte() })
        assertEquals(expected = SignatureCheckState.VALID, actual = verified.integrityState)
        assertEquals(
            expected = SignatureCheckState.VALID,
            actual = verified.references.single().state,
        )
        assertNull(verified.manifest)
        val _ = assertNotNull(verified.references.single().projection?.root)
    }

    @Test
    fun refusesOversizedOrEmptyKeys() {
        for (size in listOf(0, MAX_SPKI_BYTES + 1)) {
            val error =
                assertFailsWith<SignatureOperationException> {
                    val _ =
                        fixture.verify(
                            input =
                                fixture.xml.replace(
                                    oldValue = SignatureAlgorithms.RSA_SHA256,
                                    newValue = UNKNOWN_ALGORITHM,
                                ),
                            key = ByteArray(size),
                        ) {
                            error("Unexpected checkpoint")
                        }
                }
            assertEquals(expected = SignatureRejection.KEY_UNUSABLE, actual = error.reason)
        }
    }

    @Test
    fun rejectsTrailingKeyBytes() {
        val key = fixture.publicKey() + 0.toByte()
        val error =
            assertFailsWith<SignatureOperationException> {
                val _ = fixture.verify(key = key)
            }
        assertEquals(expected = SignatureRejection.KEY_UNUSABLE, actual = error.reason)
    }

    @Test
    fun checksMethodsBeforeKeyImport() {
        val malformed = byteArrayOf(0)
        for ((input, reason) in
            listOf(
                fixture.xml.replace(
                    oldValue = SignatureAlgorithms.RSA_SHA256,
                    newValue = UNKNOWN_ALGORITHM,
                ) to SignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM,
                fixture.xml.replace(
                    oldValue = SignatureAlgorithms.SHA256,
                    newValue = UNKNOWN_ALGORITHM,
                ) to SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM,
                fixture.xml.replace(
                    oldValue = "URI=",
                    newValue = """Type="${SignatureAlgorithms.MANIFEST}" URI=""",
                ) to SignatureRejection.UNSUPPORTED_MANIFEST,
            )) {
            val error =
                assertFailsWith<SignatureOperationException> {
                    val _ = fixture.verify(input = input, key = malformed)
                }
            assertEquals(expected = reason, actual = error.reason)
        }
    }

    @Test
    fun skipsUnauthenticatedReferences() {
        val input = fixture.xml.replace(oldValue = "#p", newValue = "#missing")
        val result = fixture.verify(input)
        assertEquals(expected = SignatureCheckState.INVALID, actual = result.signatureState)
        val reference = result.references.single()
        assertEquals(expected = SignatureCheckState.NOT_EVALUATED, actual = reference.state)
        assertNull(reference.failure)
        assertNull(reference.selection)
        assertNull(reference.projection)
    }

    @Test
    fun detectsTamperedContent() {
        val input = fixture.twoReferences().replace(oldValue = ">kxs<", newValue = ">other<")
        val result =
            fixture.verify(input = input, options = WireOptions(isProjectionRequested = true))
        assertEquals(expected = SignatureCheckState.VALID, actual = result.signatureState)
        assertEquals(expected = SignatureCheckState.INVALID, actual = result.integrityState)
        assertEquals(
            expected = listOf("#p", "#q"),
            actual = result.references.map { it.reference.uri },
        )
        assertEquals(
            expected = listOf(SignatureCheckState.INVALID, SignatureCheckState.VALID),
            actual = result.references.map { it.state },
        )
        assertNull(result.references.first().projection)
        assertNull(result.references.last().projection)
    }

    @Test
    fun reportsMissingTarget() {
        val input = fixture.xml.replace(oldValue = "xml:id=\"p\"", newValue = "xml:id=\"gone\"")
        val result = fixture.verify(input)
        assertEquals(expected = SignatureCheckState.VALID, actual = result.signatureState)
        assertEquals(expected = SignatureCheckState.NOT_EVALUATED, actual = result.integrityState)
        val _ = assertIs<SignatureFailure.Reference>(result.references.single().failure)
    }

    @Test
    fun debitsOneCanonicalBudget() {
        assertCanonicalPrecedence(fixture)
        val exact = SignatureOperationLimits(maxCanonicalBytes = fixture.canonicalBytes)
        val valid = fixture.verify(limits = exact)
        assertEquals(expected = SignatureCheckState.VALID, actual = valid.integrityState)
        val short =
            fixture.verify(limits = exact.copy(maxCanonicalBytes = fixture.canonicalBytes - 1))
        assertEquals(expected = SignatureCheckState.VALID, actual = short.signatureState)
        assertEquals(expected = SignatureCheckState.NOT_EVALUATED, actual = short.integrityState)
        val failure = assertIs<SignatureFailure.Shape>(short.references.single().failure)
        assertEquals(expected = SignatureRejection.CANONICAL_BYTES_LIMIT, actual = failure.reason)
    }

    @Test
    fun verifiesEcdsaDocuments() {
        for ((curve, algorithm, hash) in
            listOf(
                Triple(EC.Curve.P256, SignatureMethod.ECDSA_SHA256, Sha2.SHA_256),
                Triple(EC.Curve.P384, SignatureMethod.ECDSA_SHA384, Sha2.SHA_384),
                Triple(EC.Curve.P521, SignatureMethod.ECDSA_SHA512, Sha2.SHA_512),
            )) {
            val result = fixture.verifyEc(curve = curve, method = algorithm, digest = hash)
            assertEquals(expected = SignatureCheckState.VALID, actual = result.integrityState)
            assertEquals(expected = algorithm, actual = result.shape.method)
        }
    }

    @Test
    fun requiresManifestOptIn() {
        val xml = fixture.manifest()
        val denied = fixture.verify(xml)
        assertEquals(expected = SignatureCheckState.VALID, actual = denied.signatureState)
        assertEquals(expected = SignatureCheckState.NOT_EVALUATED, actual = denied.integrityState)
        val failure = assertIs<SignatureFailure.Shape>(denied.references.single().failure)
        assertEquals(expected = SignatureRejection.UNSUPPORTED_MANIFEST, actual = failure.reason)
        val options = WireOptions(manifest = XmlSignatureManifestLimits())
        val valid = fixture.verify(input = xml, options = options)
        assertEquals(expected = SignatureCheckState.VALID, actual = valid.manifest?.state)
        assertEquals(
            expected = listOf(0, 0),
            actual = assertNotNull(valid.manifest).references.single().path,
        )
        val child =
            fixture.verify(
                input = xml.replace(oldValue = ">kxs<", newValue = ">other<"),
                options = options,
            )
        assertEquals(expected = SignatureCheckState.VALID, actual = child.integrityState)
        assertEquals(expected = SignatureCheckState.INVALID, actual = child.manifest?.state)
        val stopped =
            fixture.verify(
                input = xml.replace(oldValue = "#p", newValue = "#absent"),
                options = options,
            )
        assertEquals(expected = SignatureCheckState.INVALID, actual = stopped.integrityState)
        val result = assertNotNull(stopped.manifest)
        assertEquals(expected = SignatureCheckState.NOT_EVALUATED, actual = result.state)
        assertTrue(result.references.isEmpty())
    }

    @Test
    fun propagatesCancellation() {
        assertFailsWith<CancellationException> {
            val _ = fixture.verify { throw CancellationException("Cancelled") }
        }
    }
}

private fun assertCanonicalPrecedence(fixture: XmlSignatureFixture) {
    val zero = SignatureOperationLimits(maxSignedInfoBytes = 0)
    val output = WireOptions(output = 0)
    val total =
        assertFailsWith<SignatureOperationException> {
            val _ = fixture.verify(limits = zero.copy(maxCanonicalBytes = 0), options = output)
        }
    assertEquals(expected = SignatureRejection.CANONICAL_BYTES_LIMIT, actual = total.reason)
    val xml =
        assertFailsWith<XmlProcessingException> {
            val _ = fixture.verify(limits = zero, options = output)
        }
    assertEquals(expected = XmlRejection.OUTPUT_LIMIT, actual = xml.reason)
    val component =
        assertFailsWith<SignatureOperationException> {
            val _ = fixture.verify(limits = zero)
        }
    assertEquals(expected = SignatureRejection.SIGNED_INFO_LIMIT, actual = component.reason)
    val rejected = fixture.verify(limits = SignatureOperationLimits(maxReferenceBytes = 0))
    val failure = assertIs<SignatureFailure.Shape>(rejected.references.single().failure)
    assertEquals(expected = SignatureRejection.REFERENCE_BYTES_LIMIT, actual = failure.reason)
}
