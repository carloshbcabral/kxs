package kotlinxmlsigner.internal.odf

import kotlinxmlsigner.internal.odf.OdfPackageSignatureResult.Rejected
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureCanonicalizationParser
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val SIGNATURE_CONTAINER_NS =
    "urn:oasis:names:tc:opendocument:xmlns:digitalsignature:1.0"
private const val ODF_MEMBER_TYPE =
    "http://docs.oasis-open.org/office/v1.2/OS/OpenDocument-v1.2.odt"
private const val SUPPORTED_SIGNATURE_CHILDREN = 3
private const val SIGNED_INFO_METHOD_COUNT = 2
private const val SIMPLE_REFERENCE_CHILDREN = 2
private const val TRANSFORMED_REFERENCE_CHILDREN = 3

internal data class OdfSignatureShape(
    val signedInfo: XmlNodeKey,
    val canonicalization: SignatureCanonicalization,
    val method: SignatureMethod,
    val signatureValue: ByteArray,
    val members: List<OdfSignatureMember>,
)

internal data class OdfSignatureMember(
    val name: String,
    val canonicalization: SignatureCanonicalization?,
    val digestValue: ByteArray,
)

/**
 * Parses package-member descriptors without passing them to the same-document reference grammar.
 */
internal class OdfSignatureShapeParser(
    private val tree: SignatureTree,
    private val limits: SignatureOperationLimits,
) {
    fun parse(): OdfSignatureShape {
        val root = tree.snapshot.rootKey
        tree.element(root, localName = "document-signatures", namespace = SIGNATURE_CONTAINER_NS)
        val signatures = tree.elements(root)
        if (signatures.isEmpty()) rejectOdfSignature(Rejected.MISSING_SIGNATURE)
        signatures.forEach { tree.element(it, "Signature") }
        if (signatures.size != 1) rejectOdfSignature(Rejected.MULTIPLE_SIGNATURES_UNSUPPORTED)
        val signature = signatures.single()
        val attributes = tree.attributes(signature, setOf("Id"))
        if ("Id" !in attributes) rejectOdfSignature(Rejected.SIGNATURE_STRUCTURE)
        val children = tree.elements(signature)
        if (children.size != SUPPORTED_SIGNATURE_CHILDREN) {
            rejectOdfSignature(Rejected.SIGNATURE_STRUCTURE)
        }
        tree.element(children[2], "KeyInfo")
        tree.attributes(children[2], setOf("Id"))
        return signedInfo(key = children[0], value = children[1])
    }

    private fun signedInfo(key: XmlNodeKey, value: XmlNodeKey): OdfSignatureShape {
        tree.element(key, "SignedInfo")
        tree.attributes(key, setOf("Id"))
        val descriptors = tree.elements(key)
        if (descriptors.size <= SIGNED_INFO_METHOD_COUNT) {
            rejectOdfSignature(Rejected.SIGNATURE_STRUCTURE)
        }
        if (descriptors.size - SIGNED_INFO_METHOD_COUNT > limits.maxReferences) {
            rejectOdfSignature(Rejected.MEMBER_INPUT_LIMIT)
        }
        tree.element(descriptors[0], "CanonicalizationMethod")
        val method = SignatureMethod.fromUri(algorithm(descriptors[1], "SignatureMethod"))
        return OdfSignatureShape(
            signedInfo = key,
            canonicalization = SignatureCanonicalizationParser(tree).parse(descriptors[0]),
            method = method,
            signatureValue =
                readValue(
                    key = value,
                    element = "SignatureValue",
                    textLimit = limits.maxSignatureLexicalCharacters,
                    decodedLimit = limits.maxSignatureBytes,
                ),
            members = descriptors.drop(SIGNED_INFO_METHOD_COUNT).map(::readMember),
        )
    }

    private fun readMember(key: XmlNodeKey): OdfSignatureMember {
        tree.element(key, "Reference")
        val attributes = tree.attributes(key, setOf("Id", "URI", "Type"))
        val uri = attributes["URI"] ?: rejectOdfSignature(Rejected.UNSUPPORTED_REFERENCE)
        if (attributes["Type"] != null && attributes["Type"] != ODF_MEMBER_TYPE) {
            rejectOdfSignature(Rejected.UNSUPPORTED_REFERENCE)
        }
        val name = memberName(uri)
        val children = tree.elements(key)
        val hasTransform = children.firstOrNull()?.let { tree.isElement(it, "Transforms") } == true
        val expected =
            if (hasTransform) TRANSFORMED_REFERENCE_CHILDREN else SIMPLE_REFERENCE_CHILDREN
        if (children.size != expected) rejectOdfSignature(Rejected.SIGNATURE_STRUCTURE)
        val digest = children[children.size - SIMPLE_REFERENCE_CHILDREN]
        if (algorithm(digest, "DigestMethod") != SignatureAlgorithms.SHA256) {
            rejectOdfSignature(Rejected.SIGNATURE_STRUCTURE)
        }
        val value =
            readValue(
                key = children.last(),
                element = "DigestValue",
                textLimit = limits.maxDigestLexicalCharacters,
                decodedLimit = SignatureAlgorithms.SHA256_BYTES,
            )
        if (value.size != SignatureAlgorithms.SHA256_BYTES) {
            rejectOdfSignature(Rejected.SIGNATURE_STRUCTURE)
        }
        val canonicalization = if (hasTransform) canonicalization(children.first()) else null
        return OdfSignatureMember(name, canonicalization, value)
    }

    private fun memberName(uri: String): String {
        if (uri.length > tree.work.limits.maxUriUtf8Bytes) {
            rejectOdfSignature(Rejected.MEMBER_INPUT_LIMIT)
        }
        var position = 0
        while (uri.startsWith("./", startIndex = position)) {
            tree.work.selectionVisit()
            position += "./".length
        }
        val name = uri.substring(position)
        try {
            checkOdfName(name)
        } catch (_: OdfPackageException) {
            rejectOdfSignature(Rejected.UNSUPPORTED_REFERENCE)
        }
        return name
    }

    private fun canonicalization(element: XmlNodeKey): SignatureCanonicalization {
        tree.attributes(element, emptySet())
        val transforms = tree.elements(element)
        val transform =
            transforms.singleOrNull() ?: rejectOdfSignature(Rejected.UNSUPPORTED_TRANSFORM)
        if (limits.maxTransformsPerReference == 0) rejectOdfSignature(Rejected.MEMBER_INPUT_LIMIT)
        val method = algorithm(transform, "Transform")
        return SignatureAlgorithms.canonicalization(method)
            ?: rejectOdfSignature(Rejected.UNSUPPORTED_TRANSFORM)
    }

    private fun algorithm(key: XmlNodeKey, element: String): String {
        tree.element(key, element)
        val value = tree.attributes(key, setOf("Algorithm"))["Algorithm"]
        if (value == null || tree.elements(key).isNotEmpty()) {
            rejectOdfSignature(Rejected.SIGNATURE_STRUCTURE)
        }
        return value
    }

    private fun readValue(
        key: XmlNodeKey,
        element: String,
        textLimit: Int,
        decodedLimit: Int,
    ): ByteArray {
        tree.element(key, element)
        val attributes = if (element == "SignatureValue") setOf("Id") else emptySet()
        tree.attributes(key, attributes)
        return SignatureBase64.decode(
            lexical = tree.text(key, textLimit),
            maximumLexicalCharacters = textLimit,
            maximumDecodedBytes = decodedLimit,
            checkpoint = tree.work.checkpoint,
        )
    }
}
