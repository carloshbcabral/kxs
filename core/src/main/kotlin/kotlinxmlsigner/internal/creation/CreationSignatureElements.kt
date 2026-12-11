package kotlinxmlsigner.internal.creation

import java.util.Base64
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlText

/** Shared operation-owned XMLDSig markup; cryptographic operations remain outside this builder. */
internal class CreationSignatureElements(
    private val signedInfoMethod: SignatureCanonicalization,
    private val referenceUri: String,
    private val signatureMethod: SignatureMethod,
    private val transformUris: List<String>,
    private val checkpoint: () -> Unit,
) {
    fun xmlObject(source: XmlSnapshot, objectId: String): XmlElement =
        element(
            localName = "Object",
            attributes = listOf(attribute(localName = "Id", value = objectId)),
            children = source.document.children,
        )

    fun manifest(id: String, references: List<XmlElement>): XmlElement =
        element(
            localName = "Manifest",
            attributes = listOf(attribute(localName = "Id", value = id)),
            children = references,
        )

    fun manifestObject(manifests: List<XmlElement>): XmlElement =
        element(localName = "Object", children = manifests)

    fun signature(
        digest: ByteArray,
        signature: ByteArray,
        objects: List<XmlElement> = emptyList(),
        additionalReferences: List<XmlElement> = emptyList(),
    ): XmlElement =
        signatureWithReferences(
            references = listOf(reference(digest)) + additionalReferences,
            signature = signature,
            objects = objects,
        )

    fun signatureWithReferences(
        references: List<XmlElement>,
        signature: ByteArray,
        objects: List<XmlElement>,
    ): XmlElement =
        element(
            localName = "Signature",
            namespaces = listOf(XmlNamespace(prefix = PREFIX, uri = SignatureAlgorithms.NAMESPACE)),
            children =
                listOf(
                    element(
                        localName = "SignedInfo",
                        children =
                            listOf(
                                algorithm(
                                    localName = "CanonicalizationMethod",
                                    uri = signedInfoMethod.uri,
                                ),
                                algorithm(
                                    localName = "SignatureMethod",
                                    uri = signatureMethod.uri,
                                ),
                            ) + references,
                    ),
                    element(
                        localName = "SignatureValue",
                        children = listOf(XmlText(Base64.getEncoder().encodeToString(signature))),
                    ),
                ) + objects,
        )

    fun reference(digest: ByteArray, type: String? = null): XmlElement =
        element(
            localName = "Reference",
            attributes =
                listOf(attribute(localName = "URI", value = referenceUri)) +
                    listOfNotNull(type?.let { attribute(localName = "Type", value = it) }),
            children =
                transforms() +
                    listOf(
                        algorithm(localName = "DigestMethod", uri = SignatureAlgorithms.SHA256),
                        element(
                            localName = "DigestValue",
                            children = listOf(XmlText(Base64.getEncoder().encodeToString(digest))),
                        ),
                    ),
        )

    private fun transforms(): List<XmlElement> =
        if (transformUris.isEmpty()) {
            emptyList()
        } else {
            listOf(
                element(
                    localName = "Transforms",
                    children =
                        transformUris.map { uri ->
                            algorithm(localName = "Transform", uri = uri)
                        },
                ),
            )
        }

    private fun algorithm(localName: String, uri: String): XmlElement =
        element(
            localName = localName,
            attributes = listOf(attribute(localName = "Algorithm", value = uri)),
        )

    private fun attribute(localName: String, value: String): XmlAttribute =
        XmlAttribute(XmlName(namespaceUri = "", localName = localName, prefix = ""), value)

    private fun element(
        localName: String,
        attributes: List<XmlAttribute> = emptyList(),
        namespaces: List<XmlNamespace> = emptyList(),
        children: List<XmlNode> = emptyList(),
    ): XmlElement {
        checkpoint()
        return XmlElement(
            name = XmlName(SignatureAlgorithms.NAMESPACE, localName, PREFIX),
            namespaces = namespaces,
            attributes = attributes,
            children = children,
        )
    }

    private companion object {
        const val PREFIX: String = "kxsds"
    }
}
