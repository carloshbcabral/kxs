package kotlinxmlsigner.internal.detached

import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Profile-specific grammar over the existing immutable XML snapshot, before resolver/key work. */
internal class DetachedSignatureParser(
    private val tree: SignatureTree,
    private val limits: SignatureOperationLimits,
) {
    fun parse(): DetachedSignatureShape {
        val signature = tree.snapshot.rootKey
        tree.element(signature, "Signature")
        tree.attributes(signature, setOf("Id"))
        val children = tree.elements(signature)
        if (children.size != SIGNATURE_CHILDREN) rejectSignature(SignatureRejection.STRUCTURE)
        val signedInfo = children.first()
        tree.element(signedInfo, "SignedInfo")
        tree.attributes(signedInfo, setOf("Id"))
        val descriptors = tree.elements(signedInfo)
        if (descriptors.size != SIGNED_INFO_CHILDREN) rejectSignature(SignatureRejection.STRUCTURE)
        if (limits.maxReferences == 0) rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)
        val canonicalization = canonicalization(descriptors[0])
        val method = signatureMethod(descriptors[1])
        val reference = reference(descriptors[2])
        return DetachedSignatureShape(
            signedInfo = signedInfo,
            canonicalization = canonicalization,
            method = method,
            signatureValue = signatureValue(children[1]),
            referenceUri = reference.first,
            digestValue = reference.second,
        )
    }

    private fun canonicalization(key: XmlNodeKey): SignatureCanonicalization {
        tree.element(key, "CanonicalizationMethod")
        val attributes = tree.attributes(key, setOf(ALGORITHM_ATTRIBUTE))
        if (attributes[ALGORITHM_ATTRIBUTE] != SignatureAlgorithms.EXCLUSIVE) {
            rejectSignature(SignatureRejection.UNSUPPORTED_CANONICALIZATION)
        }
        // Parameter presence matters even when PrefixList would have an empty effective set.
        if (tree.elements(key, SignatureRejection.UNSUPPORTED_PARAMETERS).isNotEmpty()) {
            rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
        }
        return checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE))
    }

    private fun signatureMethod(key: XmlNodeKey): SignatureMethod {
        tree.element(key, "SignatureMethod")
        val attributes = tree.attributes(key, setOf(ALGORITHM_ATTRIBUTE))
        val uri = attributes[ALGORITHM_ATTRIBUTE] ?: rejectSignature(SignatureRejection.STRUCTURE)
        val method = SignatureMethod.fromUri(uri)
        if (tree.elements(key, SignatureRejection.UNSUPPORTED_PARAMETERS).isNotEmpty()) {
            rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
        }
        return method
    }

    private fun reference(key: XmlNodeKey): Pair<String, ByteArray> {
        tree.element(key, "Reference")
        val attributes = tree.attributes(key, setOf("URI", "Id", "Type"))
        val uri =
            attributes["URI"] ?: rejectReference(XmlReferenceRejection.MISSING_REFERENCE_CONTEXT)
        DetachedReferenceUri.require(uri, tree.work)
        if (attributes["Type"] == SignatureAlgorithms.MANIFEST) {
            rejectSignature(SignatureRejection.UNSUPPORTED_MANIFEST)
        }
        val children = tree.elements(key)
        if (children.any { tree.isElement(it, "Transforms") }) {
            rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
        }
        if (children.size != REFERENCE_CHILDREN) rejectSignature(SignatureRejection.STRUCTURE)
        digestMethod(children[0])
        return uri to digestValue(children[1])
    }

    private fun digestMethod(key: XmlNodeKey) {
        tree.element(key, "DigestMethod")
        val attributes = tree.attributes(key, setOf(ALGORITHM_ATTRIBUTE))
        if (attributes[ALGORITHM_ATTRIBUTE] != SignatureAlgorithms.SHA256) {
            rejectSignature(SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM)
        }
        if (tree.elements(key, SignatureRejection.UNSUPPORTED_PARAMETERS).isNotEmpty()) {
            rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
        }
    }

    private fun digestValue(key: XmlNodeKey): ByteArray {
        tree.element(key, "DigestValue")
        tree.attributes(key, emptySet())
        val lexical = tree.text(key, limits.maxDigestLexicalCharacters)
        val value =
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
        if (value.size != SignatureAlgorithms.SHA256_BYTES) {
            rejectSignature(SignatureRejection.DIGEST_ENCODING)
        }
        return value
    }

    private fun signatureValue(key: XmlNodeKey): ByteArray {
        tree.element(key, "SignatureValue")
        tree.attributes(key, setOf("Id"))
        val lexical = tree.text(key, limits.maxSignatureLexicalCharacters)
        return try {
            SignatureBase64.decode(
                lexical = lexical,
                maximumLexicalCharacters = limits.maxSignatureLexicalCharacters,
                maximumDecodedBytes = limits.maxSignatureBytes,
                checkpoint = tree.work.checkpoint,
            )
        } catch (failure: SignatureOperationException) {
            if (failure.reason == SignatureRejection.MALFORMED_VALUE) {
                rejectSignature(SignatureRejection.SIGNATURE_ENCODING)
            }
            throw failure
        }
    }

    private companion object {
        const val ALGORITHM_ATTRIBUTE: String = "Algorithm"
        const val SIGNATURE_CHILDREN: Int = 2
        const val SIGNED_INFO_CHILDREN: Int = 3
        const val REFERENCE_CHILDREN: Int = 2
    }
}
