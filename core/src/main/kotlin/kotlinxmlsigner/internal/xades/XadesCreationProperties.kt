package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.xades.XadesCreationElements.attribute
import kotlinxmlsigner.internal.xades.XadesCreationElements.signatureElement
import kotlinxmlsigner.internal.xades.XadesCreationElements.text
import kotlinxmlsigner.internal.xades.XadesCreationElements.xades
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlText

internal enum class XadesCreationProfile(val certificateProperty: String) {
    CLASSIC_BES("SigningCertificate"),
    BASELINE_B_B("SigningCertificateV2"),
}

internal data class XadesIssuerSerial(val name: String, val number: String)

/** The exact, directly incorporated properties shared by the two bounded forms. */
internal class XadesCreationProperties(
    private val references: XadesReferences,
    private val profile: XadesCreationProfile,
    private val certificateDigest: ByteArray,
    issuer: () -> XadesIssuerSerial,
) {
    private val certificateBinding = certificateBinding(issuer)

    fun element(time: String, mimeType: String): XmlElement =
        xades(
            name = "QualifyingProperties",
            attributes = listOf(attribute(name = "Target", value = "#${references.signature}")),
            children = listOf(signedProperties(time, mimeType)),
        )

    private fun signedProperties(time: String, mimeType: String): XmlElement =
        xades(
            name = "SignedProperties",
            attributes = listOf(attribute(name = "Id", value = references.signedProperties)),
            children =
                listOf(
                    xades(
                        name = "SignedSignatureProperties",
                        children =
                            listOf(text(name = "SigningTime", value = time), certificateBinding),
                    ),
                    dataObjectProperties(mimeType),
                ),
        )

    private fun dataObjectProperties(mimeType: String): XmlElement =
        xades(
            name = "SignedDataObjectProperties",
            children =
                listOf(
                    xades(
                        name = "DataObjectFormat",
                        attributes =
                            listOf(
                                attribute(
                                    name = "ObjectReference",
                                    value = "#${references.dataReference}",
                                ),
                            ),
                        children = listOf(text(name = "MimeType", value = mimeType)),
                    ),
                ),
        )

    private fun certificateBinding(issuer: () -> XadesIssuerSerial): XmlElement {
        val certDigest =
            xades(
                name = "CertDigest",
                children =
                    listOf(
                        XadesCreationElements.algorithm(
                            name = "DigestMethod",
                            uri = SignatureAlgorithms.SHA256,
                        ),
                        XadesCreationElements.digest(certificateDigest),
                    ),
            )
        val fields =
            if (profile == XadesCreationProfile.CLASSIC_BES) {
                listOf(certDigest, issuerSerial(issuer()))
            } else {
                listOf(certDigest)
            }
        return xades(
            name = profile.certificateProperty,
            children = listOf(xades(name = "Cert", children = fields)),
        )
    }

    private fun issuerSerial(issuer: XadesIssuerSerial): XmlElement =
        xades(
            name = "IssuerSerial",
            children =
                listOf(
                    signatureElement(
                        name = "X509IssuerName",
                        children =
                            listOf(
                                XmlText(
                                    issuer.name,
                                ),
                            ),
                    ),
                    signatureElement(
                        name = "X509SerialNumber",
                        children = listOf(XmlText(issuer.number)),
                    ),
                ),
        )
}
