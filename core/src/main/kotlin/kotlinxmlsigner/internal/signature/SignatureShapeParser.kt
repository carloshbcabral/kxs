package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Strict admitted-method grammar; KeyInfo never supplies a key or trust. */
internal class SignatureShapeParser(
    private val tree: SignatureTree,
    private val limits: SignatureOperationLimits,
    private val wire: SignatureWireRules,
) {
    constructor(
        tree: SignatureTree,
        limits: SignatureOperationLimits,
    ) : this(tree, limits, SignatureWireRules.Base)

    fun parse(signature: XmlNodeKey): SignatureShape =
        parse(signature, allowExtendedTransforms = false)

    fun parse(
        signature: XmlNodeKey,
        allowExtendedTransforms: Boolean,
        allowManifest: Boolean = false,
    ): SignatureShape {
        val parser = SignatureReferenceParser(tree, limits, wire)
        return parseWithReferences(signature) { key, hasInclusivePrefixes ->
            parser.parse(
                key = key,
                allowExtendedTransforms = allowExtendedTransforms && !hasInclusivePrefixes,
                allowManifest = allowManifest,
            )
        }
    }

    /** Optional profile parser separates detached descriptors without changing SignedInfo bytes. */
    fun parseWithReferences(
        signature: XmlNodeKey,
        parseReference: (XmlNodeKey, Boolean) -> SignatureReference?,
    ): SignatureShape {
        tree.element(signature, "Signature")
        tree.attributes(signature, setOf("Id"))
        val children = tree.elements(signature)
        if (children.size < 2) rejectSignature(SignatureRejection.STRUCTURE)
        val signedInfo = children.first()
        tree.element(signedInfo, "SignedInfo")
        val value = signatureValue(children[1])
        extras(children.drop(2))
        tree.attributes(signedInfo, setOf("Id"))
        val descriptors = tree.elements(signedInfo)
        if (descriptors.size < MIN_SIGNED_INFO_CHILDREN) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        tree.element(descriptors.first(), "CanonicalizationMethod")
        val canonicalization = SignatureCanonicalizationParser(tree).parse(descriptors.first())
        val method = signatureMethod(descriptors[1])
        val references = ArrayList<SignatureReference>()
        for (index in 2 until descriptors.size) {
            tree.work.selectionVisit()
            if (index - 2 >= limits.maxReferences) {
                rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)
            }
            val reference =
                parseReference(descriptors[index], canonicalization.inclusivePrefixes != null)
            if (reference != null) references.add(reference)
        }
        return SignatureShape(
            signature = signature,
            signedInfo = signedInfo,
            canonicalization = canonicalization,
            method = method,
            signatureValue = value,
            references = snapshotList(references),
        )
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

    private fun signatureMethod(key: XmlNodeKey): SignatureMethod {
        tree.element(key, "SignatureMethod")
        val attributes = tree.attributes(key, setOf("Algorithm"))
        val algorithm = attributes["Algorithm"] ?: rejectSignature(SignatureRejection.STRUCTURE)
        val method = wire.signatureMethod(algorithm)
        if (tree.elements(key, SignatureRejection.UNSUPPORTED_PARAMETERS).isNotEmpty()) {
            rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
        }
        return method
    }

    private fun extras(children: List<XmlNodeKey>): Unit {
        var isKeyInfoAllowed = true
        for (child in children) {
            tree.work.selectionVisit()
            if (isKeyInfoAllowed && tree.isElement(child, "KeyInfo")) {
                tree.attributes(child, setOf("Id"))
            } else {
                tree.element(child, "Object")
                tree.attributes(child, setOf("Id", "MimeType", "Encoding"))
            }
            isKeyInfoAllowed = false
        }
    }

    private companion object {
        const val MIN_SIGNED_INFO_CHILDREN: Int = 3
    }
}
