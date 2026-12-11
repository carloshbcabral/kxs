package kotlinxmlsigner.internal.signature

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.MessageDigest
import java.security.ProviderException
import java.security.PublicKey
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.security.auth.x500.X500Principal
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal object SigningCertificateInput {
    const val MAXIMUM_BYTES: Int = 16_384

    fun publicKey(der: ByteArray): PublicKey = read(der) { it.publicKey }

    fun identity(der: ByteArray): SigningCertificateIdentity =
        read(der) { certificate ->
            SigningCertificateIdentity(
                publicKey = certificate.publicKey,
                issuerX500Principal = certificate.issuerX500Principal,
                serialNumber = certificate.serialNumber,
            )
        }

    private inline fun <T> read(der: ByteArray, useCertificate: (X509Certificate) -> T): T {
        val input = ByteArrayInputStream(der)
        return try {
            val certificate =
                CertificateFactory.getInstance("X.509").generateCertificate(input)
                    as? X509Certificate ?: rejectSignature(SignatureRejection.MALFORMED_VALUE)
            if (input.available() != 0 || !certificate.encoded.contentEquals(der)) {
                rejectSignature(SignatureRejection.MALFORMED_VALUE)
            }
            useCertificate(certificate)
        } catch (failure: CertificateException) {
            rethrowProviderAbort(failure)
            rejectSignature(SignatureRejection.MALFORMED_VALUE)
        } catch (failure: ProviderException) {
            rethrowProviderAbort(failure)
            rejectSignature(SignatureRejection.PROVIDER_FAILURE)
        }
    }
}

internal data class SigningCertificateIdentity(
    val publicKey: PublicKey,
    val issuerX500Principal: X500Principal,
    val serialNumber: BigInteger,
)

/** Binds the first authenticated SigningCertificateV2 reference to owned DER bytes. */
internal class SigningCertificateV2Binding(private val tree: SignatureTree) {
    fun check(signed: XmlNodeKey, certificateDer: ByteArray) {
        val signatureProperties = requiredChild(signed, "SignedSignatureProperties")
        val property = requiredChild(signatureProperties, "SigningCertificateV2")
        tree.attributes(property, emptySet())
        val references = tree.elements(property)
        if (references.isEmpty()) rejectSignature(SignatureRejection.STRUCTURE)
        if (references.size > MAXIMUM_REFERENCES) rejectSignature(SignatureRejection.VALUE_LIMIT)
        references.forEachIndexed { index, key ->
            val (algorithm, value) = readReference(key)
            if (index == 0) {
                val actual = MessageDigest.getInstance(algorithm.jca).digest(certificateDer)
                if (!MessageDigest.isEqual(actual, value)) {
                    rejectSignature(SignatureRejection.SIGNING_CERTIFICATE_MISMATCH)
                }
            }
        }
    }

    private fun readReference(key: XmlNodeKey): Pair<CertificateDigest, ByteArray> {
        tree.element(key = key, localName = "Cert", namespace = XADES_NAMESPACE)
        tree.attributes(key, setOf("URI"))
        val children = tree.elements(key)
        if (children.size !in 1..2) rejectSignature(SignatureRejection.STRUCTURE)
        children.getOrNull(1)?.let(::checkIssuerHint)
        val digest = children.first()
        tree.element(key = digest, localName = "CertDigest", namespace = XADES_NAMESPACE)
        tree.attributes(digest, emptySet())
        val fields = tree.elements(digest)
        if (fields.size != 2) rejectSignature(SignatureRejection.STRUCTURE)
        val algorithm = digestAlgorithm(fields[0])
        tree.element(fields[1], "DigestValue")
        tree.attributes(fields[1], emptySet())
        val value =
            decode(
                key = fields[1],
                maximumText = MAXIMUM_DIGEST_TEXT,
                maximumBytes = algorithm.bytes,
            )
        if (value.size != algorithm.bytes) rejectSignature(SignatureRejection.DIGEST_ENCODING)
        return algorithm to value
    }

    private fun digestAlgorithm(key: XmlNodeKey): CertificateDigest {
        tree.element(key, "DigestMethod")
        if (tree.elements(key).isNotEmpty()) {
            rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
        }
        val name = tree.attributes(key, setOf("Algorithm"))["Algorithm"]
        return CertificateDigest.entries.firstOrNull { it.uri == name }
            ?: rejectSignature(SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM)
    }

    private fun checkIssuerHint(key: XmlNodeKey) {
        tree.element(key = key, localName = "IssuerSerialV2", namespace = XADES_NAMESPACE)
        tree.attributes(key, emptySet())
        if (
            decode(key = key, maximumText = MAXIMUM_HINT_TEXT, maximumBytes = MAXIMUM_HINT_BYTES)
                .isEmpty()
        ) {
            rejectSignature(SignatureRejection.MALFORMED_VALUE)
        }
    }

    private fun decode(key: XmlNodeKey, maximumText: Int, maximumBytes: Int): ByteArray =
        SignatureBase64.decode(
            lexical = tree.text(key, maximumText),
            maximumLexicalCharacters = maximumText,
            maximumDecodedBytes = maximumBytes,
            checkpoint = tree.work.checkpoint,
        )

    private fun requiredChild(parent: XmlNodeKey, name: String): XmlNodeKey =
        tree.elements(parent).singleOrNull { key ->
            tree.work.selectionVisit()
            val node = tree.snapshot.record(key).node
            node is XmlElement &&
                node.name.namespaceUri == XADES_NAMESPACE &&
                node.name.localName == name
        } ?: rejectSignature(SignatureRejection.STRUCTURE)

    private enum class CertificateDigest(val uri: String, val jca: String, val bytes: Int) {
        SHA256(SignatureAlgorithms.SHA256, "SHA-256", SignatureAlgorithms.SHA256_BYTES),
        SHA384("http://www.w3.org/2001/04/xmldsig-more#sha384", "SHA-384", SHA384_BYTES),
        SHA512("http://www.w3.org/2001/04/xmlenc#sha512", "SHA-512", SHA512_BYTES),
    }

    private companion object {
        const val XADES_NAMESPACE: String = "http://uri.etsi.org/01903/v1.3.2#"
        const val SHA384_BYTES: Int = 48
        const val SHA512_BYTES: Int = 64
        const val MAXIMUM_REFERENCES: Int = 8
        const val MAXIMUM_DIGEST_TEXT: Int = 128
        const val MAXIMUM_HINT_TEXT: Int = 8_192
        const val MAXIMUM_HINT_BYTES: Int = 4_096
    }
}
