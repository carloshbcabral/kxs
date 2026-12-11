package kotlinxmlsigner.internal.fiscal

import java.security.MessageDigest
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlText

/** Parsed fiscal document and the exact location to bind during signature processing. */
internal data class NfeDocumentAdmission(
    val document: XmlDocument,
    val target: XmlSameDocumentReferenceTarget,
    val signature: NfeSignatureDescription?,
    val signaturePath: List<Int>?,
)

internal class NfeSignatureDescription(
    val signedInfo: XmlElement,
    val expectedDigest: ByteArray,
    val signatureValue: ByteArray,
    val certificate: ByteArray,
) {
    fun matchesCertificate(pin: ByteArray): Boolean = MessageDigest.isEqual(pin, certificate)
}

internal data class NfeInvoiceIdentity(
    val expectedAccessKey: String,
    val expectedModel: NfeDocumentModel,
)

internal enum class NfeSignatureLayoutRejection {
    STRUCTURE,
    ALGORITHM,
    REFERENCE,
    BINARY_VALUE,
}

internal class NfeSignatureLayoutException(val reason: NfeSignatureLayoutRejection) :
    IllegalArgumentException("NF-e signature layout rejected: ${reason.name}.")

/** Admits one fiscal snapshot and keeps declared signature material untrusted. */
internal object NfeDocumentReader {
    fun read(
        xml: String,
        form: NfeWireForm,
        invoice: NfeInvoiceIdentity,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): NfeDocumentAdmission {
        val document = SecureXmlReader.read(xml, limits, checkpoint)
        val wire = NfeWireNamespaces.check(document, form, checkpoint)
        val target =
            NfeSigningTarget.select(
                document = document,
                expectedAccessKey = invoice.expectedAccessKey,
                expectedModel = invoice.expectedModel,
                checkpoint = checkpoint,
            )
        val signature = wire?.let {
            NfeSignatureLayout(checkpoint).read(it.element, target.referenceUri)
        }
        return NfeDocumentAdmission(
            document = document,
            target = target,
            signature = signature,
            signaturePath = wire?.path,
        )
    }
}

internal class NfeSignatureLayout(private val checkpoint: () -> Unit) {
    fun read(element: XmlElement, expectedUri: String): NfeSignatureDescription {
        exactAttributes(element)
        val (info, value, keyInfo) = children(element, "SignedInfo", "SignatureValue", "KeyInfo")
        val digest = signedInfo(info, expectedUri)
        exactAttributes(keyInfo)
        val (x509Data) = children(keyInfo, "X509Data")
        exactAttributes(x509Data)
        val (certificate) = children(x509Data, "X509Certificate")
        return NfeSignatureDescription(
            signedInfo = info,
            expectedDigest = digest,
            signatureValue = binary(value, maximumBytes = 1_024, maximumText = 4_096),
            certificate = binary(certificate, maximumBytes = 16_384, maximumText = 32_768),
        )
    }

    private fun signedInfo(info: XmlElement, expectedUri: String): ByteArray {
        exactAttributes(info)
        val (canonical, signature, reference) =
            children(info, "CanonicalizationMethod", "SignatureMethod", "Reference")
        algorithm(canonical, SignatureAlgorithms.C14N10)
        algorithm(signature, RSA_SHA1)
        exactAttributes(reference, "URI")
        if (reference.attributes.single().value != expectedUri) {
            reject(NfeSignatureLayoutRejection.REFERENCE)
        }
        val (transforms, method, digestValue) =
            children(reference, "Transforms", "DigestMethod", "DigestValue")
        exactAttributes(transforms)
        val (enveloped, canonicalize) = children(transforms, "Transform", "Transform")
        algorithm(enveloped, SignatureAlgorithms.ENVELOPED)
        algorithm(canonicalize, SignatureAlgorithms.C14N10)
        algorithm(method, SHA1)
        val digest = binary(digestValue, maximumBytes = SHA1_BYTES, maximumText = 128)
        if (digest.size != SHA1_BYTES) reject(NfeSignatureLayoutRejection.BINARY_VALUE)
        return digest
    }

    private fun algorithm(element: XmlElement, expected: String) {
        exactAttributes(element, "Algorithm")
        if (element.attributes.single().value != expected) {
            reject(NfeSignatureLayoutRejection.ALGORITHM)
        }
        children(element)
    }

    private fun children(element: XmlElement, vararg names: String): List<XmlElement> {
        val selected = ArrayList<XmlElement>(names.size)
        for (node in element.children) {
            checkpoint()
            when (node) {
                is XmlElement -> {
                    val name = names.getOrNull(selected.size)
                    if (
                        node.name.localName != name ||
                            node.name.namespaceUri != SignatureAlgorithms.NAMESPACE
                    ) {
                        reject(NfeSignatureLayoutRejection.STRUCTURE)
                    }
                    selected.add(node)
                }
                is XmlText -> {
                    if (node.value.any { it !in " \t\r\n" }) {
                        reject(NfeSignatureLayoutRejection.STRUCTURE)
                    }
                }
                is XmlComment,
                is XmlInstruction -> {}
            }
        }
        if (selected.size != names.size) reject(NfeSignatureLayoutRejection.STRUCTURE)
        return selected
    }

    private fun exactAttributes(element: XmlElement, vararg names: String) {
        if (element.attributes.size != names.size) reject(NfeSignatureLayoutRejection.STRUCTURE)
        for (attribute in element.attributes) {
            checkpoint()
            if (attribute.name.namespaceUri.isNotEmpty() || attribute.name.localName !in names) {
                reject(NfeSignatureLayoutRejection.STRUCTURE)
            }
        }
    }

    private fun binary(element: XmlElement, maximumBytes: Int, maximumText: Int): ByteArray {
        exactAttributes(element)
        val text = buildString {
            for (node in element.children) {
                checkpoint()
                when (node) {
                    is XmlElement -> {
                        reject(NfeSignatureLayoutRejection.STRUCTURE)
                    }
                    is XmlText -> {
                        if (node.value.length > maximumText - length) {
                            reject(NfeSignatureLayoutRejection.BINARY_VALUE)
                        }
                        append(node.value)
                    }
                    is XmlComment,
                    is XmlInstruction -> {}
                }
            }
        }
        val bytes =
            try {
                SignatureBase64.decode(
                    lexical = text,
                    maximumLexicalCharacters = maximumText,
                    maximumDecodedBytes = maximumBytes,
                    checkpoint = checkpoint,
                )
            } catch (_: SignatureOperationException) {
                reject(NfeSignatureLayoutRejection.BINARY_VALUE)
            }
        if (bytes.isEmpty()) reject(NfeSignatureLayoutRejection.BINARY_VALUE)
        return bytes
    }

    private fun reject(reason: NfeSignatureLayoutRejection): Nothing =
        throw NfeSignatureLayoutException(reason)

    private companion object {
        const val SHA1_BYTES = 20
        const val RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
        const val SHA1 = "http://www.w3.org/2000/09/xmldsig#sha1"
    }
}
