package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.signature.Base64Rejection
import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val MAXIMUM_TEXT_PER_BYTE: Long = 8L

internal const val PROFILE_NS: String = "http://uri.etsi.org/01903/v1.3.2#"
internal const val PROPERTIES_TYPE: String = "http://uri.etsi.org/01903#SignedProperties"

/** Reads only the operation's immutable source. Comments/PIs never become semantic text. */
internal class ProfileSemanticTree(val core: SignatureTree) {
    fun named(key: XmlNodeKey, local: String, namespace: String = PROFILE_NS): Boolean {
        core.work.selectionVisit()
        val name = core.snapshot.element(key).name
        return name.localName == local && name.namespaceUri == namespace
    }

    fun children(key: XmlNodeKey): List<XmlNodeKey> = grammar { core.elements(key) }

    fun attributes(key: XmlNodeKey, allowed: Set<String>): Map<String, String> = grammar {
        core.attributes(key, allowed)
    }

    fun one(parent: XmlNodeKey, local: String, namespace: String = PROFILE_NS): XmlNodeKey =
        children(parent).singleOrNull { named(it, local, namespace) }
            ?: semanticReject("MISSING_OR_DUPLICATE_${local.uppercase()}")

    fun text(key: XmlNodeKey, maximum: Int = 1024): String = grammar { core.text(key, maximum) }

    private inline fun <T> grammar(action: () -> T): T =
        try {
            action()
        } catch (_: SignatureOperationException) {
            semanticReject("PROPERTY_GRAMMAR")
        }

    fun empty(key: XmlNodeKey) {
        if (children(key).isNotEmpty()) {
            semanticReject("NONEMPTY_ALGORITHM_ELEMENT")
        }
    }

    fun sequence(parent: XmlNodeKey, order: List<String>): List<XmlNodeKey> {
        var previous = -1
        val children = children(parent)
        for (key in children) {
            val name = core.snapshot.element(key).name
            val index = order.indexOf(name.localName)
            if (index >= 0 && name.namespaceUri != PROFILE_NS) {
                semanticReject("PROPERTY_NAMESPACE")
            }
            if (name.namespaceUri != PROFILE_NS || index < 0) {
                semanticUnsupported("PROPERTY_OUTSIDE_MINIMAL_CONTRACT")
            }
            if (index <= previous) {
                semanticReject("PROPERTY_CARDINALITY_OR_ORDER")
            }
            previous = index
        }
        return children
    }

    fun binary(key: XmlNodeKey, maximumBytes: Int): ByteArray {
        val maximumText = maximumBytes * MAXIMUM_TEXT_PER_BYTE
        if (maximumText.toInt().toLong() != maximumText) {
            throw ArithmeticException("integer overflow")
        }
        val value = text(key, maximumText.toInt())
        return SignatureBase64.decodeBounded(value, maximumBytes, core.work.checkpoint) { reason ->
            when (reason) {
                Base64Rejection.MALFORMED -> semanticReject("INVALID_BASE64")
                Base64Rejection.NON_CANONICAL,
                Base64Rejection.DECODED_LIMIT -> semanticReject("INVALID_BASE64_OR_BOUND")
            }
        }
    }
}

internal class ProfileSemanticFailure(
    val status: XmlXadesProfileStatus,
    val code: String,
    val isCertificateMismatch: Boolean = false,
) : Exception(code)

internal fun semanticReject(code: String): Nothing =
    throw ProfileSemanticFailure(XmlXadesProfileStatus.REJECTED, code)

internal fun semanticUnsupported(code: String): Nothing =
    throw ProfileSemanticFailure(XmlXadesProfileStatus.UNSUPPORTED, code)

internal fun semanticCertificateMismatch(code: String): Nothing =
    throw ProfileSemanticFailure(XmlXadesProfileStatus.REJECTED, code, isCertificateMismatch = true)
