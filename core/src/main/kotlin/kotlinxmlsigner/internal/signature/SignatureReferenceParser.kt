package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Preflights every declared digest and transform before any cryptographic provider call. */
internal class SignatureReferenceParser(
    private val tree: SignatureTree,
    private val limits: SignatureOperationLimits,
    private val wire: SignatureWireRules = SignatureWireRules.Base,
) {
    fun parse(key: XmlNodeKey): SignatureReference = parse(key, allowExtendedTransforms = false)

    fun parse(
        key: XmlNodeKey,
        allowExtendedTransforms: Boolean,
        allowManifest: Boolean = false,
    ): SignatureReference {
        tree.element(key, "Reference")
        val attributes = tree.attributes(key, setOf("URI", "Id", "Type"))
        val uri =
            attributes["URI"] ?: rejectReference(XmlReferenceRejection.MISSING_REFERENCE_CONTEXT)
        val parsed = XmlReferenceSelection.describe(present = true, value = uri, work = tree.work)
        val type = attributes["Type"]
        if (!allowManifest && type == SignatureAlgorithms.MANIFEST) {
            rejectSignature(SignatureRejection.UNSUPPORTED_MANIFEST)
        }
        val children = tree.elements(key)
        val hasTransforms = children.firstOrNull()?.let { tree.isElement(it, "Transforms") } == true
        val expectedChildren = if (hasTransforms) 3 else 2
        if (children.size != expectedChildren) rejectSignature(SignatureRejection.STRUCTURE)
        val digestIndex = if (hasTransforms) 1 else 0
        val method = digestMethod(children[digestIndex])
        val digest = digestValue(children[digestIndex + 1], method)
        return SignatureReference(
            element = key,
            uri = uri,
            parsed = parsed,
            type = type,
            transforms =
                if (hasTransforms) {
                    SignatureTransformParser(tree, limits)
                        .parse(children.first(), allowExtendedTransforms)
                } else {
                    emptyList()
                },
            digestValue = digest,
            digestMethod = method,
        )
    }

    private fun digestMethod(key: XmlNodeKey): ReferenceDigestMethod {
        tree.element(key, "DigestMethod")
        val attributes = tree.attributes(key, setOf("Algorithm"))
        val algorithm = attributes["Algorithm"] ?: rejectSignature(SignatureRejection.STRUCTURE)
        val method = wire.referenceDigest(algorithm)
        if (tree.elements(key, SignatureRejection.UNSUPPORTED_PARAMETERS).isNotEmpty()) {
            rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
        }
        return method
    }

    private fun digestValue(key: XmlNodeKey, method: ReferenceDigestMethod): ByteArray {
        tree.element(key, "DigestValue")
        tree.attributes(key, emptySet())
        val lexical = tree.text(key, limits.maxDigestLexicalCharacters)
        val value =
            try {
                SignatureBase64.decode(
                    lexical = lexical,
                    maximumLexicalCharacters = limits.maxDigestLexicalCharacters,
                    maximumDecodedBytes = method.bytes,
                    checkpoint = tree.work.checkpoint,
                )
            } catch (failure: SignatureOperationException) {
                // The lexical cap is checked before this call; a decoded excess is an invalid
                // width.
                if (
                    failure.reason == SignatureRejection.MALFORMED_VALUE ||
                        failure.reason == SignatureRejection.VALUE_LIMIT
                ) {
                    rejectSignature(SignatureRejection.DIGEST_ENCODING)
                }
                throw failure
            }
        if (value.size != method.bytes) {
            rejectSignature(SignatureRejection.DIGEST_ENCODING)
        }
        return value
    }
}
