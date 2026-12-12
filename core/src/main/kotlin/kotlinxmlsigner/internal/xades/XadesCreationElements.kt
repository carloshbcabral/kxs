package kotlinxmlsigner.internal.xades

import kotlin.io.encoding.Base64
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.xades.XadesCreationElements.attribute
import kotlinxmlsigner.internal.xades.XadesCreationElements.signatureElement
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlText

internal const val XADES_NAMESPACE: String = "http://uri.etsi.org/01903/v1.3.2#"
internal const val XADES_SIGNED_PROPERTIES_TYPE: String =
    "http://uri.etsi.org/01903#SignedProperties"

/** Library-owned immutable element construction; no XML concatenation or raw escaping callback. */
internal object XadesCreationElements {
    fun attribute(name: String, value: String): XmlAttribute =
        XmlAttribute(XmlName(namespaceUri = "", localName = name, prefix = ""), value)

    fun signatureElement(
        name: String,
        attributes: List<XmlAttribute> = emptyList(),
        children: List<XmlNode> = emptyList(),
    ): XmlElement =
        XmlElement(
            name =
                XmlName(
                    namespaceUri = SignatureAlgorithms.NAMESPACE,
                    localName = name,
                    prefix = "kxsds",
                ),
            namespaces = emptyList(),
            attributes = attributes,
            children = children,
        )

    fun xades(
        name: String,
        attributes: List<XmlAttribute> = emptyList(),
        children: List<XmlNode> = emptyList(),
    ): XmlElement =
        XmlElement(
            name = XmlName(namespaceUri = XADES_NAMESPACE, localName = name, prefix = "kxsx"),
            namespaces = emptyList(),
            attributes = attributes,
            children = children,
        )

    fun text(name: String, value: String): XmlElement =
        xades(name, children = listOf(XmlText(value)))

    fun algorithm(name: String, uri: String): XmlElement =
        signatureElement(name, listOf(attribute(name = "Algorithm", value = uri)))

    fun digest(value: ByteArray): XmlElement =
        signatureElement("DigestValue", children = listOf(XmlText(base64(value))))

    fun base64(value: ByteArray): String = Base64.encode(value)

    fun namespaces(): List<XmlNamespace> =
        listOf(
            XmlNamespace(prefix = "kxsds", uri = SignatureAlgorithms.NAMESPACE),
            XmlNamespace(prefix = "kxsx", uri = XADES_NAMESPACE),
        )
}

/** The target and generated identifiers shared by construction and verified readback. */
internal data class XadesReferences(
    val payload: XmlSameDocumentReferenceTarget,
    val signature: String,
    val signedProperties: String,
    val dataReference: String,
    val propertiesReference: String,
)

/**
 * One direct-incorporation topology shared by both XAdES creation operations. Reference Id/Type are
 * present before signing.
 */
internal class XadesSignatureTree(
    val references: XadesReferences,
    private val objectRoot: XmlElement,
    val certificateValue: String,
    val method: SignatureMethod,
) {
    fun append(
        source: XmlSnapshot,
        dataDigest: ByteArray,
        objectDigest: ByteArray,
        value: ByteArray,
    ): XmlDocument {
        val signature =
            signatureElement(
                    name = "Signature",
                    attributes = listOf(attribute(name = "Id", value = references.signature)),
                    children =
                        listOf(
                            signatureElement(
                                "SignedInfo",
                                children =
                                    listOf(
                                        XadesCreationElements.algorithm(
                                            name = "CanonicalizationMethod",
                                            uri = SignatureAlgorithms.EXCLUSIVE,
                                        ),
                                        XadesCreationElements.algorithm(
                                            name = "SignatureMethod",
                                            uri = method.uri,
                                        ),
                                        reference(
                                            uri = references.payload.referenceUri,
                                            id = references.dataReference,
                                            type = null,
                                            hash = dataDigest,
                                        ),
                                        reference(
                                            uri = "#${references.signedProperties}",
                                            id = references.propertiesReference,
                                            type = XADES_SIGNED_PROPERTIES_TYPE,
                                            hash = objectDigest,
                                        ),
                                    ),
                            ),
                            signatureElement(
                                "SignatureValue",
                                children = listOf(XmlText(XadesCreationElements.base64(value))),
                            ),
                            keyInfo(),
                            signatureElement("Object", children = listOf(objectRoot)),
                        ),
                )
                .copy(namespaces = XadesCreationElements.namespaces())
        val root = source.element(source.rootKey)
        return XmlDocument(
            source.document.children.map { node ->
                if (node === root) {
                    root.copy(children = root.children + signature)
                } else {
                    node
                }
            },
        )
    }

    private fun keyInfo(): XmlElement =
        signatureElement(
            "KeyInfo",
            children =
                listOf(
                    signatureElement(
                        "X509Data",
                        children =
                            listOf(
                                signatureElement(
                                    "X509Certificate",
                                    children =
                                        listOf(
                                            XmlText(certificateValue),
                                        ),
                                ),
                            ),
                    ),
                ),
        )

    private fun reference(uri: String, id: String, type: String?, hash: ByteArray): XmlElement {
        val attributes =
            listOf(
                attribute(name = "URI", value = uri),
                attribute(name = "Id", value = id),
            ) +
                if (type == null) {
                    emptyList()
                } else {
                    listOf(attribute(name = "Type", value = type))
                }
        return signatureElement(
            name = "Reference",
            attributes = attributes,
            children =
                listOf(
                    signatureElement(
                        "Transforms",
                        children =
                            listOf(
                                XadesCreationElements.algorithm(
                                    name = "Transform",
                                    uri = SignatureAlgorithms.EXCLUSIVE,
                                ),
                            ),
                    ),
                    XadesCreationElements.algorithm(
                        name = "DigestMethod",
                        uri = SignatureAlgorithms.SHA256,
                    ),
                    XadesCreationElements.digest(hash),
                ),
        )
    }
}
