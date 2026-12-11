package kotlinxmlsigner.internal.xades

import javax.security.auth.x500.X500Principal
import kotlinxmlsigner.XmlXadesSignatureOptions
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SigningCertificateIdentity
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

/** The exact, directly incorporated properties shared by the two bounded forms. */
internal class XadesCreationProperties(
    private val options: XmlXadesSignatureOptions,
    private val profile: XadesCreationProfile,
    certificate: SigningCertificateIdentity,
    private val certificateDigest: ByteArray,
) {
    private val certificateBinding = certificateBinding(certificate)

    fun element(): XmlElement {
        options.requireSupportedMimeType()
        val time = options.checkedSigningTime()
        return xades(
            name = "QualifyingProperties",
            attributes = listOf(attribute(name = "Target", value = "#${options.ids.signature}")),
            children = listOf(signedProperties(time)),
        )
    }

    private fun signedProperties(time: String): XmlElement =
        xades(
            name = "SignedProperties",
            attributes = listOf(attribute(name = "Id", value = options.ids.signedProperties)),
            children =
                listOf(
                    xades(
                        name = "SignedSignatureProperties",
                        children =
                            listOf(text(name = "SigningTime", value = time), certificateBinding),
                    ),
                    dataObjectProperties(),
                ),
        )

    private fun dataObjectProperties(): XmlElement =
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
                                    value = "#${options.ids.dataReference}",
                                ),
                            ),
                        children = listOf(text(name = "MimeType", value = options.mimeType)),
                    ),
                ),
        )

    private fun certificateBinding(certificate: SigningCertificateIdentity): XmlElement {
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
                listOf(certDigest, issuerSerial(certificate))
            } else {
                listOf(certDigest)
            }
        return xades(
            name = profile.certificateProperty,
            children = listOf(xades(name = "Cert", children = fields)),
        )
    }

    private fun issuerSerial(certificate: SigningCertificateIdentity): XmlElement =
        xades(
            name = "IssuerSerial",
            children =
                listOf(
                    signatureElement(
                        name = "X509IssuerName",
                        children =
                            listOf(
                                XmlText(
                                    certificate.issuerX500Principal.getName(X500Principal.RFC2253),
                                ),
                            ),
                    ),
                    signatureElement(
                        name = "X509SerialNumber",
                        children = listOf(XmlText(certificate.serialNumber.toString())),
                    ),
                ),
        )
}
