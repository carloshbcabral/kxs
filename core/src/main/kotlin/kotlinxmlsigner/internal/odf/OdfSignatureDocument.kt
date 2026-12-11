package kotlinxmlsigner.internal.odf

import java.util.Base64
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlText

internal data class OdfPartDigest(val name: String, val value: String)

internal data class OdfX509KeyInfo(val issuer: String, val serial: String, val value: String)

internal class OdfSignatureDocument(references: List<OdfPartDigest>, certificate: OdfX509KeyInfo) {
    private val signedInfo =
        dsElement(
            "SignedInfo",
            children =
                listOf(
                    algorithm(name = "CanonicalizationMethod", uri = SignatureAlgorithms.C14N10),
                    algorithm(name = "SignatureMethod", uri = SignatureAlgorithms.RSA_SHA256),
                ) + references.map(::reference),
        )
    private val keyInfo =
        dsElement(
            "KeyInfo",
            children =
                listOf(
                    dsElement(
                        "X509Data",
                        children =
                            listOf(
                                dsElement(
                                    "X509IssuerSerial",
                                    children =
                                        listOf(
                                            text(
                                                name = "X509IssuerName",
                                                value = certificate.issuer,
                                            ),
                                            text(
                                                name = "X509SerialNumber",
                                                value = certificate.serial,
                                            ),
                                        ),
                                ),
                                text(name = "X509Certificate", value = certificate.value),
                            ),
                    ),
                ),
        )

    internal fun withValue(value: ByteArray): XmlDocument {
        val signature =
            dsElement(
                "Signature",
                attributes = listOf(attribute(name = "Id", value = SIGNATURE_ID)),
                children =
                    listOf(
                        signedInfo,
                        text(
                            name = "SignatureValue",
                            value = Base64.getEncoder().encodeToString(value),
                        ),
                        keyInfo,
                    ),
            )
        val container =
            XmlElement(
                name =
                    XmlName(
                        namespaceUri = ODF_SIGNATURE_NS,
                        localName = "document-signatures",
                        prefix = "dsig",
                    ),
                namespaces =
                    listOf(
                        XmlNamespace(prefix = "dsig", uri = ODF_SIGNATURE_NS),
                        XmlNamespace(prefix = "ds", uri = SignatureAlgorithms.NAMESPACE),
                    ),
                attributes =
                    listOf(
                        XmlAttribute(
                            XmlName(
                                namespaceUri = ODF_SIGNATURE_NS,
                                localName = "version",
                                prefix = "dsig",
                            ),
                            "1.4",
                        ),
                    ),
                children = listOf(signature),
            )
        return XmlDocument(listOf(container))
    }
}

private fun reference(digest: OdfPartDigest): XmlElement =
    dsElement(
        "Reference",
        attributes = listOf(attribute(name = "URI", value = digest.name)),
        children =
            listOf(
                algorithm(name = "DigestMethod", uri = SignatureAlgorithms.SHA256),
                text(name = "DigestValue", value = digest.value),
            ),
    )

private fun algorithm(name: String, uri: String): XmlElement =
    dsElement(name, attributes = listOf(attribute(name = "Algorithm", value = uri)))

private fun text(name: String, value: String): XmlElement =
    dsElement(name, children = listOf(XmlText(value)))

private fun attribute(name: String, value: String): XmlAttribute =
    XmlAttribute(XmlName(namespaceUri = "", localName = name, prefix = ""), value)

private fun dsElement(
    name: String,
    attributes: List<XmlAttribute> = emptyList(),
    children: List<XmlNode> = emptyList(),
): XmlElement =
    XmlElement(
        name =
            XmlName(namespaceUri = SignatureAlgorithms.NAMESPACE, localName = name, prefix = "ds"),
        namespaces = emptyList(),
        attributes = attributes,
        children = children,
    )

private const val ODF_SIGNATURE_NS = "urn:oasis:names:tc:opendocument:xmlns:digitalsignature:1.0"
private const val SIGNATURE_ID = "document-signature"
