package kotlinxmlsigner.internal.asic

import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureCanonicalizationParser
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureShape
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal data class AsicSignatureHeader(
    val shape: SignatureShape,
    val referenceKeys: List<XmlNodeKey>,
    val id: String,
)

/**
 * ASiC uses the core canonicalization and value verifier with a separate package Reference grammar.
 */
internal class AsicSignatureHeaderParser(
    private val tree: SignatureTree,
    private val limits: SignatureOperationLimits,
) {
    fun parse(signature: XmlNodeKey): AsicSignatureHeader {
        tree.element(signature, "Signature")
        val id = tree.attributes(signature, setOf("Id"))["Id"] ?: asicShapeFailure()
        val children = tree.elements(signature)
        if (children.size < MIN_SIGNATURE_CHILDREN) asicShapeFailure()
        validateExtras(children.drop(MIN_SIGNATURE_CHILDREN))
        val signedInfo = children.first()
        tree.element(signedInfo, "SignedInfo")
        tree.attributes(signedInfo, setOf("Id"))
        val descriptors = tree.elements(signedInfo)
        if (descriptors.size <= FIRST_REFERENCE) asicShapeFailure()
        val references = descriptors.drop(FIRST_REFERENCE)
        if (references.size > limits.maxReferences) {
            rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)
        }
        tree.element(descriptors.first(), "CanonicalizationMethod")
        val shape =
            SignatureShape(
                signature = signature,
                signedInfo = signedInfo,
                canonicalization = SignatureCanonicalizationParser(tree).parse(descriptors.first()),
                method = signatureMethod(descriptors[1]),
                signatureValue = signatureValue(children[1]),
                references = emptyList(),
            )
        return AsicSignatureHeader(shape = shape, referenceKeys = references, id = id)
    }

    private fun signatureMethod(key: XmlNodeKey): SignatureMethod {
        tree.element(key, "SignatureMethod")
        val algorithm = tree.attributes(key, setOf("Algorithm"))["Algorithm"] ?: asicShapeFailure()
        if (tree.elements(key, SignatureRejection.UNSUPPORTED_PARAMETERS).isNotEmpty()) {
            rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
        }
        return SignatureMethod.fromUri(algorithm)
    }

    private fun signatureValue(key: XmlNodeKey): ByteArray {
        tree.element(key, "SignatureValue")
        tree.attributes(key, setOf("Id"))
        return SignatureBase64.decode(
            lexical = tree.text(key, limits.maxSignatureLexicalCharacters),
            maximumLexicalCharacters = limits.maxSignatureLexicalCharacters,
            maximumDecodedBytes = limits.maxSignatureBytes,
            checkpoint = tree.work.checkpoint,
        )
    }

    private fun validateExtras(extras: List<XmlNodeKey>) {
        for ((index, child) in extras.withIndex()) {
            tree.work.selectionVisit()
            if (index == 0 && tree.isElement(child, "KeyInfo")) {
                tree.attributes(child, setOf("Id"))
            } else {
                tree.element(child, "Object")
                tree.attributes(child, setOf("Id", "MimeType", "Encoding"))
            }
        }
    }

    private companion object {
        const val MIN_SIGNATURE_CHILDREN = 2
        const val FIRST_REFERENCE = 2
    }
}

internal fun asicShapeFailure(): Nothing = rejectSignature(SignatureRejection.STRUCTURE)
