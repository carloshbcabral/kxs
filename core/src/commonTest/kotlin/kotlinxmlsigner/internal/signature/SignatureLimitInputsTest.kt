package kotlinxmlsigner.internal.signature

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits

private const val MIN_BITS = 2048
private const val MAX_BITS = 8192
private const val MAX_DEPTH = 32
private const val MAX_CHILDREN = 4096

internal class SignatureLimitInputsTest {
    @Test
    fun preservesZeroBudgets() {
        val zero =
            SignatureOperationLimits(
                maxReferences = 0,
                maxTransformsPerReference = 0,
                maxSignedInfoBytes = 0,
                maxReferenceBytes = 0,
                maxCanonicalBytes = 0,
                maxSignatureLexicalCharacters = 0,
                maxSignatureBytes = 0,
                maxDigestLexicalCharacters = 0,
            )
        assertEquals(expected = 0, actual = zero.maxReferences)
        negative("maxReferences") { zero.copy(maxReferences = -1) }
        negative("maxTransformsPerReference") { zero.copy(maxTransformsPerReference = -1) }
        negative("maxSignedInfoBytes") { zero.copy(maxSignedInfoBytes = -1) }
        negative("maxReferenceBytes") { zero.copy(maxReferenceBytes = -1) }
        negative("maxCanonicalBytes") { zero.copy(maxCanonicalBytes = -1) }
        negative("maxSignatureLexicalCharacters") { zero.copy(maxSignatureLexicalCharacters = -1) }
        negative("maxSignatureBytes") { zero.copy(maxSignatureBytes = -1) }
        negative("maxDigestLexicalCharacters") { zero.copy(maxDigestLexicalCharacters = -1) }
    }

    @Test
    fun requiresFiniteSelectionLimits() {
        val zero =
            XmlReferenceLimits(
                maxUriUtf8Bytes = 0,
                maxIdValueUtf8Bytes = 0,
                maxIdClaims = 0,
                maxSelectionAtoms = 0,
                maxSelectionVisits = 0,
                maxNamespaceVisits = 0,
                maxRegistryEntries = 0,
            )
        assertEquals(expected = 0, actual = zero.maxSelectionVisits)
        negative("maxUriUtf8Bytes") { zero.copy(maxUriUtf8Bytes = -1) }
        negative("maxIdValueUtf8Bytes") { zero.copy(maxIdValueUtf8Bytes = -1) }
        negative("maxIdClaims") { zero.copy(maxIdClaims = -1) }
        negative("maxSelectionAtoms") { zero.copy(maxSelectionAtoms = -1) }
        negative("maxSelectionVisits") { zero.copy(maxSelectionVisits = -1) }
        negative("maxNamespaceVisits") { zero.copy(maxNamespaceVisits = -1) }
        negative("maxRegistryEntries") { zero.copy(maxRegistryEntries = -1) }
    }

    @Test
    fun checksManifestRanges() {
        val largest = XmlSignatureManifestLimits(maxDepth = MAX_DEPTH, maxReferences = MAX_CHILDREN)
        val smallest = XmlSignatureManifestLimits(maxDepth = 1, maxReferences = 1)
        assertEquals(expected = 1, actual = smallest.maxDepth)
        assertEquals(expected = MAX_CHILDREN, actual = largest.maxReferences)
        for (limit in listOf(0, MAX_DEPTH + 1)) {
            assertFailsWith<IllegalArgumentException> {
                val _ = XmlSignatureManifestLimits(maxDepth = limit)
            }
        }
        for (limit in listOf(0, MAX_CHILDREN + 1)) {
            assertFailsWith<IllegalArgumentException> {
                val _ = XmlSignatureManifestLimits(maxReferences = limit)
            }
        }
    }

    @Test
    fun checksModulusRange() {
        for (bits in listOf(MIN_BITS, MAX_BITS)) {
            val policy = XmlSignatureRsaPolicy(minimumBits = bits, maximumBits = bits)
            assertEquals(expected = bits, actual = policy.minimumBits)
            assertEquals(expected = bits, actual = policy.maximumBits)
        }
        assertFailsWith<IllegalArgumentException> {
            val _ = XmlSignatureRsaPolicy(minimumBits = MIN_BITS - 1)
        }
        assertFailsWith<IllegalArgumentException> {
            val _ = XmlSignatureRsaPolicy(maximumBits = MAX_BITS + 1)
        }
        assertFailsWith<IllegalArgumentException> {
            val _ = XmlSignatureRsaPolicy(minimumBits = MAX_BITS, maximumBits = MIN_BITS)
        }
        negative("minimumBits") { SignatureRsaPolicy(minimumBits = -1) }
        assertFailsWith<IllegalArgumentException> {
            val _ = SignatureRsaPolicy(minimumBits = MAX_BITS, maximumBits = MIN_BITS)
        }
    }

    private fun negative(field: String, construct: () -> Any) {
        val failure =
            assertFailsWith<IllegalArgumentException> {
                val _ = construct()
            }
        assertEquals(expected = "$field must be non-negative.", actual = failure.message)
    }
}
