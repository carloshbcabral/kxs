package kotlinxmlsigner.internal.opc

import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlText

internal class OpcEmbeddedCertificateException :
    IllegalArgumentException("The embedded OPC certificate was rejected.")

/** An owned DER certificate and the platform object parsed from those same bytes. */
internal class OpcEmbeddedCertificate
private constructor(
    private val der: ByteArray,
    val certificate: X509Certificate,
) {
    fun copyDer(): ByteArray = der.copyOf()

    companion object {
        private val limits = XmlLimits(maxDepth = 16)
        internal const val MAX_BYTES = 16_384
        private const val MAX_LEXICAL_CHARACTERS = 24_576
        private val keyInfoElements = setOf("X509Data", "KeyName", "KeyValue")

        fun read(signature: OpcPart, checkpoint: () -> Unit): OpcEmbeddedCertificate? =
            try {
                val document = OpcMetadata.readDocument(signature.copyContent(), checkpoint, limits)
                val root =
                    document.children.filterIsInstance<XmlElement>().singleOrNull() ?: reject()
                if (!root.isDsig("Signature")) reject()
                val keyInfo = opcChildren(root).filter { it.isDsig("KeyInfo") }
                when (keyInfo.size) {
                    0 -> null
                    1 -> readKeyInfo(keyInfo.single(), checkpoint)
                    else -> reject()
                }
            } catch (_: OpcMetadataException) {
                reject()
            } catch (_: SignatureOperationException) {
                reject()
            } catch (_: CertificateException) {
                reject()
            }

        private fun readKeyInfo(
            keyInfo: XmlElement,
            checkpoint: () -> Unit,
        ): OpcEmbeddedCertificate {
            val x509 = x509Data(keyInfo)
            val certificate = certificateChild(x509, "X509Certificate")
            if (certificate.attributes.isNotEmpty()) reject()
            val lexical = buildString {
                for (node in certificate.children) {
                    checkpoint()
                    if (node !is XmlText) reject()
                    append(node.value)
                }
            }
            val der =
                SignatureBase64.decode(
                    lexical = lexical,
                    maximumLexicalCharacters = MAX_LEXICAL_CHARACTERS,
                    maximumDecodedBytes = MAX_BYTES,
                    checkpoint = checkpoint,
                )
            val parsed =
                der.inputStream().use { input ->
                    val value = CertificateFactory.getInstance("X.509").generateCertificate(input)
                    if (
                        value !is X509Certificate ||
                            input.available() != 0 ||
                            !value.encoded.contentEquals(der)
                    ) {
                        reject()
                    }
                    value
                }
            checkpoint()
            return OpcEmbeddedCertificate(der, parsed)
        }

        private fun certificateChild(parent: XmlElement, name: String): XmlElement {
            if (parent.attributes.isNotEmpty()) reject()
            return opcChildren(parent).singleOrNull()?.takeIf { it.isDsig(name) } ?: reject()
        }

        private fun x509Data(keyInfo: XmlElement): XmlElement {
            if (keyInfo.attributes.isNotEmpty()) reject()
            val children = opcChildren(keyInfo)
            val seen = HashSet<String>()
            for (child in children) {
                val name = child.name.localName
                if (!child.isDsig(name) || name !in keyInfoElements || !seen.add(name)) reject()
            }
            // WindowsBase emits KeyName and KeyValue alongside the certificate. They are hints
            // only; this operation always verifies with the exact certificate's public key.
            return children.singleOrNull { it.isDsig("X509Data") } ?: reject()
        }

        private fun XmlElement.isDsig(name: String): Boolean =
            this.name.localName == name && this.name.namespaceUri == SignatureAlgorithms.NAMESPACE

        private fun reject(): Nothing = throw OpcEmbeddedCertificateException()
    }
}
