package kotlinxmlsigner.internal.signature

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlinxmlsigner.internal.reference.XmlParsedReference
import kotlinxmlsigner.internal.reference.XmlReferenceForm
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.assertReferenceFailure
import kotlinxmlsigner.internal.reference.referenceWork

internal fun referenceTree(xml: String): SignatureTree {
    val work = referenceWork()
    return SignatureTree(XmlSnapshot.prepare(xml = xml, work = work), work)
}

internal fun assertDescriptorFailure(expected: SignatureRejection, action: () -> Unit) {
    val failure = assertFailsWith<SignatureOperationException> { action() }
    assertEquals(expected = expected, actual = failure.reason)
    assertNull(failure.cause)
}

/**
 * Parses descriptors only. The digest is an independently encoded byte sequence, not a signature.
 */
internal class ReferenceDescriptorTest {
    private val digest = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    private val value = "<DigestValue>$digest</DigestValue>"
    private val method = "<DigestMethod Algorithm='${SignatureAlgorithms.SHA256}'/>"
    private val header = "URI=' #%74arget '"
    private val transforms =
        "<Transforms><Transform Algorithm='${SignatureAlgorithms.C14N10}'/></Transforms>"

    @Test
    fun preservesWireAndIdentity() {
        val tree = descriptor(attributes = header, body = transforms + method + value)
        val key = tree.snapshot.rootKey
        val result = SignatureReferenceParser(tree, SignatureOperationLimits()).parse(key)
        assertEquals(expected = key, actual = result.element)
        assertEquals(expected = " #%74arget ", actual = result.uri)
        assertEquals(
            expected = XmlParsedReference(XmlReferenceForm.SHORTHAND, "target"),
            actual = result.parsed,
        )
        assertEquals(expected = 1, actual = tree.work.decodedPercentTriplets)
        assertEquals(
            expected = SignatureAlgorithms.C14N10,
            actual = result.transforms.single().algorithm,
        )
        assertEquals(expected = ReferenceDigestMethod.SHA256, actual = result.digestMethod)
        assertContentEquals(
            expected = ByteArray(SignatureAlgorithms.SHA256_BYTES) { it.toByte() },
            actual = result.digestValue,
        )
    }

    @Test
    fun rejectsIncompleteDescriptors() {
        assertReferenceFailure(XmlReferenceRejection.MISSING_REFERENCE_CONTEXT) {
            parse(descriptor(attributes = "", body = method + value))
        }
        for (body in
            listOf(
                "",
                method,
                value + method,
                method + value + transforms,
                "<DigestMethod/>$value",
            )) {
            assertDescriptorFailure(SignatureRejection.STRUCTURE) {
                parse(descriptor(header, body))
            }
        }
        val unknown = "<DigestMethod Algorithm='urn:no'/>"
        assertDescriptorFailure(SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM) {
            parse(descriptor(attributes = header, body = unknown + value))
        }
        val parameters =
            "<DigestMethod Algorithm='${SignatureAlgorithms.SHA256}'><P/></DigestMethod>"
        assertDescriptorFailure(SignatureRejection.UNSUPPORTED_PARAMETERS) {
            parse(descriptor(attributes = header, body = parameters + value))
        }
    }

    @Test
    fun restrictsManifestByContext() {
        val attributes = "$header Type='${SignatureAlgorithms.MANIFEST}'"
        val tree = descriptor(attributes, method + value)
        assertDescriptorFailure(SignatureRejection.UNSUPPORTED_MANIFEST) { parse(tree) }
        val parser = SignatureReferenceParser(tree, SignatureOperationLimits())
        val result =
            parser.parse(
                key = tree.snapshot.rootKey,
                allowExtendedTransforms = false,
                allowManifest = true,
            )
        assertEquals(expected = SignatureAlgorithms.MANIFEST, actual = result.type)
        assertEquals(expected = emptyList(), actual = result.transforms)
    }

    @Test
    fun separatesLexicalAndByteLimits() {
        val exact = SignatureOperationLimits(maxDigestLexicalCharacters = digest.length)
        val parsed =
            parse(tree = descriptor(attributes = header, body = method + value), limits = exact)
        assertEquals(expected = SignatureAlgorithms.SHA256_BYTES, actual = parsed.digestValue.size)
        val short = exact.copy(maxDigestLexicalCharacters = digest.length - 1)
        assertDescriptorFailure(SignatureRejection.VALUE_LIMIT) {
            parse(tree = descriptor(attributes = header, body = method + value), limits = short)
        }
        for (invalid in
            listOf(
                "AA==",
                "AAA=",
                "AA=A",
                "AAAA===",
                digest.dropLast(1),
                digest + "AAAA",
                digest.replace(oldChar = '=', newChar = 'A'),
            )) {
            val body = "$method<DigestValue>$invalid</DigestValue>"
            assertDescriptorFailure(SignatureRejection.DIGEST_ENCODING) {
                parse(descriptor(header, body))
            }
        }
    }

    private fun descriptor(attributes: String, body: String): SignatureTree =
        referenceTree(
            "<Reference xmlns='${SignatureAlgorithms.NAMESPACE}' $attributes>$body</Reference>",
        )

    private fun parse(
        tree: SignatureTree,
        limits: SignatureOperationLimits = SignatureOperationLimits(),
    ): SignatureReference = SignatureReferenceParser(tree, limits).parse(tree.snapshot.rootKey)
}
