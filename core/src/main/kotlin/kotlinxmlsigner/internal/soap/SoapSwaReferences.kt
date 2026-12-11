package kotlinxmlsigner.internal.soap

import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal const val SWA_CONTENT_TRANSFORM =
    "http://docs.oasis-open.org/wss/oasis-wss-SwAProfile-1.1#Attachment-Content-Signature-Transform"

internal const val SWA_COMPLETE_TRANSFORM =
    "http://docs.oasis-open.org/wss/oasis-wss-SwAProfile-1.1#Attachment-Complete-Signature-Transform"

internal enum class SoapSwaTransform {
    CONTENT,
    COMPLETE,
}

private const val REFERENCE_CHILDREN = 3
private const val ALGORITHM = "Algorithm"

internal data class SoapSwaReference(
    val uri: String,
    val digest: ByteArray,
    val transform: SoapSwaTransform,
)

/** Reads only the admitted detached transform and retains the exact signed URI. */
internal class SoapSwaReferenceParser(
    private val tree: SignatureTree,
    private val limits: SignatureOperationLimits,
) {
    fun attachment(key: XmlNodeKey): SoapSwaReference? {
        tree.element(key, "Reference")
        val attributes = tree.attributes(key, setOf("URI", "Id", "Type"))
        val uri =
            attributes["URI"]?.takeIf { it.startsWith("cid:", ignoreCase = true) } ?: return null
        if (attributes["Type"] != null) rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
        val children = tree.elements(key)
        if (children.size != REFERENCE_CHILDREN) rejectSignature(SignatureRejection.STRUCTURE)
        val transform = readTransform(children.first())
        checkDigestMethod(children[1])
        return SoapSwaReference(
            uri = uri,
            digest = readDigest(children.last()),
            transform = transform,
        )
    }

    private fun readTransform(node: XmlNodeKey): SoapSwaTransform {
        if (limits.maxTransformsPerReference == 0) {
            rejectSignature(SignatureRejection.TRANSFORM_COUNT_LIMIT)
        }
        tree.element(node, "Transforms")
        tree.attributes(node, emptySet())
        val transform =
            tree.elements(node).singleOrNull()
                ?: rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
        tree.element(transform, "Transform")
        val algorithm = tree.attributes(transform, setOf(ALGORITHM))[ALGORITHM]
        val mode =
            when (algorithm) {
                SWA_CONTENT_TRANSFORM -> SoapSwaTransform.CONTENT
                SWA_COMPLETE_TRANSFORM -> SoapSwaTransform.COMPLETE
                else -> rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
            }
        if (tree.elements(transform, SignatureRejection.UNSUPPORTED_PARAMETERS).isNotEmpty()) {
            rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
        }
        return mode
    }

    private fun checkDigestMethod(node: XmlNodeKey) {
        tree.element(node, "DigestMethod")
        val algorithm = tree.attributes(node, setOf(ALGORITHM))[ALGORITHM]
        if (algorithm != SignatureAlgorithms.SHA256) {
            rejectSignature(SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM)
        }
        if (tree.elements(node, SignatureRejection.UNSUPPORTED_PARAMETERS).isNotEmpty()) {
            rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
        }
    }

    private fun readDigest(node: XmlNodeKey): ByteArray {
        tree.element(node, "DigestValue")
        tree.attributes(node, emptySet())
        val lexical = tree.text(node, limits.maxDigestLexicalCharacters)
        val decoded =
            try {
                SignatureBase64.decode(
                    lexical = lexical,
                    maximumLexicalCharacters = limits.maxDigestLexicalCharacters,
                    maximumDecodedBytes = SignatureAlgorithms.SHA256_BYTES,
                    checkpoint = tree.work.checkpoint,
                )
            } catch (failure: SignatureOperationException) {
                if (
                    failure.reason == SignatureRejection.MALFORMED_VALUE ||
                        failure.reason == SignatureRejection.VALUE_LIMIT
                ) {
                    rejectSignature(SignatureRejection.DIGEST_ENCODING)
                }
                throw failure
            }
        if (decoded.size != SignatureAlgorithms.SHA256_BYTES) {
            rejectSignature(SignatureRejection.DIGEST_ENCODING)
        }
        return decoded
    }
}
