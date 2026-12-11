package kotlinxmlsigner.internal.creation

import java.util.Base64
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlText

/** Operation-owned construction; no source substring is interpreted as an insertion point. */
internal class CreationSignatureTree(
    private val signedInfoMethod: SignatureCanonicalization,
    private val referenceMethod: SignatureCanonicalization,
    private val referenceUri: String,
    private val signatureMethod: SignatureMethod,
    private val checkpoint: () -> Unit,
    private val leafCertificate: ByteArray? = null,
) {
    init {
        require(SignatureAlgorithms.canonicalization(signedInfoMethod.uri) == signedInfoMethod) {
            "SignedInfo canonicalization must match its declared algorithm."
        }
        require(SignatureAlgorithms.canonicalization(referenceMethod.uri) == referenceMethod) {
            "Reference canonicalization must match its declared algorithm."
        }
        require(signedInfoMethod.inclusivePrefixes.isNullOrEmpty()) {
            "Inclusive prefix parameters require separate creation qualification."
        }
        require(referenceMethod.inclusivePrefixes.isNullOrEmpty()) {
            "Inclusive prefix parameters require separate creation qualification."
        }
    }

    fun place(
        source: XmlSnapshot,
        digest: ByteArray,
        signature: ByteArray,
        insertion: Int?,
    ): XmlDocument {
        checkpoint()
        val root = source.element(source.rootKey)
        if (insertion == null) {
            require(referenceUri.isEmpty() || referenceUri == "#xpointer(/)") {
                "Creation requires an admitted whole-document reference."
            }
        }
        val created =
            CreationSignatureElements(
                    signedInfoMethod = signedInfoMethod,
                    referenceUri = referenceUri,
                    signatureMethod = signatureMethod,
                    transformUris = listOf(SignatureAlgorithms.ENVELOPED, referenceMethod.uri),
                    checkpoint = checkpoint,
                )
                .signature(digest, signature)
        val signatureElement = leafCertificate?.let { withLeafCertificate(created, it) } ?: created
        val children = ArrayList<XmlNode>(source.document.children.size)
        for (node in source.document.children) {
            checkpoint()
            children.add(
                if (node === root) insert(root, signatureElement, insertion) else node,
            )
        }
        return XmlDocument(children)
    }

    private fun withLeafCertificate(signature: XmlElement, certificate: ByteArray): XmlElement {
        val converted = unprefixed(signature)
        val leaf =
            signatureElement(
                "X509Certificate",
                XmlText(Base64.getEncoder().encodeToString(certificate)),
            )
        val keyInfo = signatureElement("KeyInfo", signatureElement("X509Data", leaf))
        return converted.copy(
            namespaces = listOf(XmlNamespace(prefix = "", uri = SignatureAlgorithms.NAMESPACE)),
            children = converted.children + keyInfo,
        )
    }

    private fun unprefixed(element: XmlElement): XmlElement {
        checkpoint()
        return element.copy(
            name =
                XmlName(
                    namespaceUri = SignatureAlgorithms.NAMESPACE,
                    localName = element.name.localName,
                    prefix = "",
                ),
            children =
                element.children.map { child ->
                    if (child is XmlElement) unprefixed(child) else child
                },
        )
    }

    private fun signatureElement(localName: String, child: XmlNode): XmlElement =
        XmlElement(
            name =
                XmlName(
                    namespaceUri = SignatureAlgorithms.NAMESPACE,
                    localName = localName,
                    prefix = "",
                ),
            namespaces = emptyList(),
            attributes = emptyList(),
            children = listOf(child),
        )

    private fun insert(root: XmlElement, signature: XmlElement, index: Int?): XmlElement {
        if (index == null) return root.copy(children = root.children + signature)
        require(index in 0..root.children.size)
        val children = ArrayList<XmlNode>(root.children.size + 1)
        for (position in 0..root.children.size) {
            checkpoint()
            if (position == index) children.add(signature)
            root.children.getOrNull(position)?.let(children::add)
        }
        return root.copy(children = children)
    }
}
