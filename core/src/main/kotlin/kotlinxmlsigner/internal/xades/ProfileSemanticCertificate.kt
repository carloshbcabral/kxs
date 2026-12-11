package kotlinxmlsigner.internal.xades

import java.security.MessageDigest
import javax.security.auth.x500.X500Principal
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCrypto
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val CERTIFICATE_SHA256_BYTES = 32
private const val CERT_DIGEST = "CertDigest"
private const val ISSUER_SERIAL = "IssuerSerial"
private val certificateFieldOrder = listOf(CERT_DIGEST, ISSUER_SERIAL, "IssuerSerialV2")

/**
 * Exact certificate identity only. The independent DER/schema guard is deliberately not inferred.
 */
internal class ProfileSemanticCertificate(
    private val tree: ProfileSemanticTree,
    private val crypto: SignatureCrypto,
) {
    fun check(
        signatureProperties: XmlNodeKey,
        certificate: XadesSigningCertificate,
        profile: XmlXadesProfile,
    ): XmlNodeKey? {
        val expected =
            if (profile == XmlXadesProfile.CLASSIC_BES) {
                "SigningCertificate"
            } else {
                "SigningCertificateV2"
            }
        val forbidden =
            if (profile == XmlXadesProfile.CLASSIC_BES) {
                "SigningCertificateV2"
            } else {
                "SigningCertificate"
            }
        if (tree.children(signatureProperties).any { tree.named(it, forbidden) }) {
            semanticReject("CERTIFICATE_PROPERTY_WRONG_PROFILE")
        }
        val binding = tree.one(signatureProperties, expected)
        tree.attributes(binding, emptySet())
        val certificates = tree.children(binding)
        if (certificates.isEmpty()) {
            semanticReject("CERTIFICATE_PROPERTY_EMPTY")
        }
        if (certificates.size != 1) {
            semanticUnsupported("ADDITIONAL_CERTIFICATE_REFERENCES")
        }
        val cert = certificates.single()
        if (!tree.named(cert, "Cert")) {
            semanticReject("CERTIFICATE_PROPERTY_CHILD")
        }
        val attributes = tree.attributes(cert, setOf("URI"))
        if (attributes.isNotEmpty()) {
            if (profile == XmlXadesProfile.BASELINE_B_B) {
                semanticReject("BASELINE_CERT_URI_FORBIDDEN")
            }
            semanticUnsupported("CLASSIC_CERT_URI_NOT_PROCESSED")
        }
        if (profile == XmlXadesProfile.BASELINE_B_B) {
            checkDigest(tree.one(cert, CERT_DIGEST), certificate.der)
            return cert
        }
        val fields = tree.sequence(cert, certificateFieldOrder)
        checkDigest(tree.one(cert, CERT_DIGEST), certificate.der)
        if (fields.size != 2) semanticReject("CLASSIC_CERTIFICATE_FIELDS")
        checkIssuer(tree.one(cert, ISSUER_SERIAL), certificate)
        return null
    }

    fun checkBaselineHint(cert: XmlNodeKey, certificate: XadesSigningCertificate) {
        val fields = tree.sequence(cert, certificateFieldOrder)
        if (fields.any { tree.named(it, ISSUER_SERIAL) }) {
            semanticReject("BASELINE_CERTIFICATE_FIELDS")
        }
        fields.getOrNull(1)?.let { ProfileIssuerSerialV2.check(tree, it, certificate.certificate) }
    }

    fun checkKeyInfo(
        signature: XmlNodeKey,
        certificate: XadesSigningCertificate,
        profile: XmlXadesProfile,
    ) {
        val infos =
            tree.children(signature).filter {
                tree.named(key = it, local = "KeyInfo", namespace = SignatureAlgorithms.NAMESPACE)
            }
        if (infos.isEmpty() && profile == XmlXadesProfile.CLASSIC_BES) {
            return
        }
        if (infos.size != 1) {
            semanticReject("KEY_INFO_CARDINALITY")
        }
        val info = infos.single()
        tree.attributes(info, setOf("Id"))
        val data =
            tree.one(parent = info, local = "X509Data", namespace = SignatureAlgorithms.NAMESPACE)
        if (tree.children(info).size != 1) {
            semanticUnsupported("ADDITIONAL_KEY_INFO_CONTENT")
        }
        tree.attributes(data, emptySet())
        val certificates = tree.children(data)
        if (certificates.size != 1) {
            semanticUnsupported("ADDITIONAL_X509_DATA_CONTENT")
        }
        val embedded =
            tree.one(
                parent = data,
                local = "X509Certificate",
                namespace = SignatureAlgorithms.NAMESPACE,
            )
        tree.attributes(embedded, emptySet())
        if (
            !MessageDigest.isEqual(
                tree.binary(embedded, SigningCertificateInput.MAXIMUM_BYTES),
                certificate.der,
            )
        ) {
            semanticCertificateMismatch("EMBEDDED_CERTIFICATE_IDENTITY_MISMATCH")
        }
    }

    private fun checkDigest(key: XmlNodeKey, bytes: ByteArray) {
        tree.attributes(key, emptySet())
        val children = tree.children(key)
        if (
            children.size != 2 ||
                !tree.named(
                    key = children[0],
                    local = "DigestMethod",
                    namespace = SignatureAlgorithms.NAMESPACE,
                ) ||
                !tree.named(
                    key = children[1],
                    local = "DigestValue",
                    namespace = SignatureAlgorithms.NAMESPACE,
                )
        ) {
            semanticReject("CERTIFICATE_DIGEST_STRUCTURE")
        }
        if (
            tree.attributes(children[0], setOf("Algorithm"))["Algorithm"] !=
                SignatureAlgorithms.SHA256
        ) {
            semanticUnsupported("CERTIFICATE_DIGEST_ALGORITHM")
        }
        tree.empty(children[0])
        tree.attributes(children[1], emptySet())
        if (
            !MessageDigest.isEqual(
                tree.binary(children[1], CERTIFICATE_SHA256_BYTES),
                crypto.digest(bytes),
            )
        ) {
            semanticCertificateMismatch("SIGNED_CERTIFICATE_DIGEST_MISMATCH")
        }
    }

    private fun checkIssuer(key: XmlNodeKey, certificate: XadesSigningCertificate) {
        tree.attributes(key, emptySet())
        val values = tree.children(key)
        if (
            values.size != 2 ||
                !tree.named(
                    key = values[0],
                    local = "X509IssuerName",
                    namespace = SignatureAlgorithms.NAMESPACE,
                ) ||
                !tree.named(
                    key = values[1],
                    local = "X509SerialNumber",
                    namespace = SignatureAlgorithms.NAMESPACE,
                )
        ) {
            semanticReject("ISSUER_SERIAL_STRUCTURE")
        }
        tree.attributes(values[0], emptySet())
        tree.attributes(values[1], emptySet())
        val principal =
            try {
                X500Principal(tree.text(values[0]))
            } catch (_: IllegalArgumentException) {
                semanticReject("ISSUER_NAME_INVALID")
            }
        val serial =
            tree.text(values[1], 128).trim().toBigIntegerOrNull()
                ?: semanticReject("ISSUER_SERIAL_INVALID")
        if (
            principal != certificate.certificate.issuerX500Principal ||
                serial != certificate.certificate.serialNumber
        ) {
            semanticCertificateMismatch("ISSUER_SERIAL_IDENTITY_MISMATCH")
        }
    }
}
