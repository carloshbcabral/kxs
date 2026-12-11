package kotlinxmlsigner.internal.soap

import java.security.MessageDigest
import java.security.PublicKey
import java.security.cert.CertificateEncodingException
import java.security.cert.X509Certificate
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceText
import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val OASIS_WSS = "http://docs.oasis-open.org/wss/2004/01/"
private const val WSSE_11 = "http://docs.oasis-open.org/wss/oasis-wss-wssecurity-secext-1.1.xsd"
private const val X509_V3 = OASIS_WSS + "oasis-200401-wss-x509-token-profile-1.0#X509v3"
private const val BASE64_BINARY =
    OASIS_WSS + "oasis-200401-wss-soap-message-security-1.0#Base64Binary"
private const val VALUE_TYPE_ATTRIBUTE = "ValueType"
private const val X509_V3_VERSION = 3
private const val MAXIMUM_TOKEN_TEXT = 24_576

/** Reads the direct local X.509v3 STR form. The caller supplies the authorized certificate. */
internal class SoapX509TokenSelection(private val tree: SignatureTree) {
    fun select(signature: XmlNodeKey, expectedCertificate: X509Certificate): SoapX509Token {
        val security =
            tree.snapshot.record(signature).parent ?: rejectSignature(SignatureRejection.STRUCTURE)
        tree.element(security, localName = "Security", namespace = WSSE)
        val targetId = referenceId(signature)
        val token =
            tree.snapshot.findId(targetId)
                ?: rejectSignature(SignatureRejection.SIGNING_CERTIFICATE_MISMATCH)
        if (tree.snapshot.record(token).parent != security || token.ordinal >= signature.ordinal) {
            rejectSignature(SignatureRejection.SIGNING_CERTIFICATE_MISMATCH)
        }
        checkTokenAttributes(token, targetId)
        val key = pinnedTokenKey(token, expectedCertificate)
        return SoapX509Token(
            snapshot = tree.snapshot,
            signature = signature,
            part = SoapPart(node = token, id = targetId),
            verificationKey = key,
        )
    }

    private fun referenceId(signature: XmlNodeKey): String {
        tree.element(signature, localName = "Signature")
        val keyInfo =
            tree.elements(signature).singleOrNull { tree.isElement(it, localName = "KeyInfo") }
                ?: rejectSignature(SignatureRejection.STRUCTURE)
        tree.attributes(keyInfo, allowed = setOf("Id"))
        val str = requiredChild(keyInfo, "SecurityTokenReference")
        checkStrAttributes(str)
        val reference = requiredChild(str, "Reference")
        val attributes = tree.attributes(reference, allowed = setOf("URI", VALUE_TYPE_ATTRIBUTE))
        if (
            tree.elements(reference).isNotEmpty() ||
                (attributes[VALUE_TYPE_ATTRIBUTE]?.let { it != X509_V3 } == true)
        ) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        val uri = attributes["URI"] ?: rejectSignature(SignatureRejection.STRUCTURE)
        XmlReferenceText.measure(
            text = uri,
            maximum = tree.work.limits.maxUriUtf8Bytes,
            limitReason = XmlReferenceRejection.REFERENCE_LIMIT,
            invalidReason = XmlReferenceRejection.MALFORMED_REFERENCE,
            checkpoint = tree.work::selectionVisit,
        )
        if (!uri.startsWith('#')) rejectSignature(SignatureRejection.STRUCTURE)
        return uri.substring(1).also { tree.requireNcName(it) }
    }

    private fun requiredChild(parent: XmlNodeKey, name: String): XmlNodeKey {
        val child =
            tree.elements(parent).singleOrNull() ?: rejectSignature(SignatureRejection.STRUCTURE)
        tree.element(child, localName = name, namespace = WSSE)
        return child
    }

    private fun checkStrAttributes(str: XmlNodeKey) {
        for (attribute in tree.snapshot.element(str).attributes) {
            tree.work.selectionVisit()
            val name = attribute.name
            when {
                name.namespaceUri == WSU && name.localName == "Id" ->
                    tree.requireNcName(attribute.value)
                name.namespaceUri == WSSE_11 &&
                    name.localName == "TokenType" &&
                    attribute.value == X509_V3 -> Unit
                else -> rejectSignature(SignatureRejection.STRUCTURE)
            }
        }
    }

    private fun checkTokenAttributes(token: XmlNodeKey, expectedId: String) {
        val element = tree.element(token, localName = "BinarySecurityToken", namespace = WSSE)
        var id: String? = null
        var valueType: String? = null
        for (attribute in element.attributes) {
            tree.work.selectionVisit()
            val name = attribute.name
            when {
                name.namespaceUri == WSU && name.localName == "Id" -> id = attribute.value
                name.namespaceUri.isEmpty() && name.localName == VALUE_TYPE_ATTRIBUTE ->
                    valueType = attribute.value
                name.namespaceUri.isEmpty() &&
                    name.localName == "EncodingType" &&
                    attribute.value == BASE64_BINARY -> Unit
                else -> rejectSignature(SignatureRejection.STRUCTURE)
            }
        }
        if (id != expectedId || valueType != X509_V3) rejectSignature(SignatureRejection.STRUCTURE)
    }

    private fun pinnedTokenKey(token: XmlNodeKey, expectedCertificate: X509Certificate): PublicKey {
        val pinned = encodedPin(expectedCertificate)
        val raw =
            SignatureBase64.decode(
                lexical = tree.text(token, MAXIMUM_TOKEN_TEXT),
                maximumLexicalCharacters = MAXIMUM_TOKEN_TEXT,
                maximumDecodedBytes = SigningCertificateInput.MAXIMUM_BYTES,
                checkpoint = tree.work.checkpoint,
            )
        if (!MessageDigest.isEqual(raw, pinned)) {
            rejectSignature(SignatureRejection.SIGNING_CERTIFICATE_MISMATCH)
        }
        // Only bytes identical to the certificate independently provided by the caller reach JCA.
        return SigningCertificateInput.publicKey(raw).also { tree.work.checkpoint() }
    }

    private fun encodedPin(expectedCertificate: X509Certificate): ByteArray {
        if (expectedCertificate.version != X509_V3_VERSION) {
            rejectSignature(SignatureRejection.SIGNING_CERTIFICATE_MISMATCH)
        }
        val encoded =
            try {
                expectedCertificate.encoded
            } catch (_: CertificateEncodingException) {
                rejectSignature(SignatureRejection.MALFORMED_VALUE)
            }
        if (encoded.isEmpty() || encoded.size > SigningCertificateInput.MAXIMUM_BYTES) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        return encoded
    }
}
