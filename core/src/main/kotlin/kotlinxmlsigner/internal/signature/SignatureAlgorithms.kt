package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.CanonicalXmlVersion
import kotlinxmlsigner.internal.c14n.CanonicalSelectionOptions

internal object SignatureAlgorithms {
    const val NAMESPACE: String = "http://www.w3.org/2000/09/xmldsig#"
    const val EXCLUSIVE_NAMESPACE: String = "http://www.w3.org/2001/10/xml-exc-c14n#"
    const val RSA_SHA256: String = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    const val ECDSA_SHA256: String = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
    const val ECDSA_SHA384: String = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
    const val ECDSA_SHA512: String = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"
    const val SHA256: String = "http://www.w3.org/2001/04/xmlenc#sha256"
    const val BASE64: String = "http://www.w3.org/2000/09/xmldsig#base64"
    const val ENVELOPED: String = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
    const val MANIFEST: String = "http://www.w3.org/2000/09/xmldsig#Manifest"
    const val C14N10: String = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
    const val C14N10_COMMENTS: String =
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
    const val C14N11: String = "http://www.w3.org/2006/12/xml-c14n11"
    const val C14N11_COMMENTS: String = "http://www.w3.org/2006/12/xml-c14n11#WithComments"
    const val EXCLUSIVE: String = "http://www.w3.org/2001/10/xml-exc-c14n#"
    const val EXCLUSIVE_COMMENTS: String = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
    const val SHA256_BYTES: Int = 32

    fun canonicalization(uri: String): SignatureCanonicalization? =
        when (uri) {
            C14N10 -> SignatureCanonicalization(uri = uri)
            C14N10_COMMENTS -> SignatureCanonicalization(uri = uri, isIncludingComments = true)
            C14N11 -> SignatureCanonicalization(uri = uri, version = CanonicalXmlVersion.XML_1_1)
            C14N11_COMMENTS ->
                SignatureCanonicalization(
                    uri = uri,
                    version = CanonicalXmlVersion.XML_1_1,
                    isIncludingComments = true,
                )
            EXCLUSIVE -> SignatureCanonicalization(uri = uri, inclusivePrefixes = emptySet())
            EXCLUSIVE_COMMENTS ->
                SignatureCanonicalization(
                    uri = uri,
                    isIncludingComments = true,
                    inclusivePrefixes = emptySet(),
                )
            else -> null
        }
}

/** Null prefixes select inclusive canonicalization; an empty set selects Exclusive 1.0. */
internal data class SignatureCanonicalization(
    val uri: String,
    val version: CanonicalXmlVersion = CanonicalXmlVersion.XML_1_0,
    val isIncludingComments: Boolean = false,
    val inclusivePrefixes: Set<String>? = null,
) {
    fun toCanonicalSelectionOptions(maximumBytes: Int): CanonicalSelectionOptions =
        CanonicalSelectionOptions(
            inclusiveVersion = version,
            isIncludingComments = isIncludingComments,
            inclusiveNamespacePrefixes = inclusivePrefixes,
            maxOutputBytes = maximumBytes,
        )
}
