package kotlinxmlsigner.internal.signature

internal const val SHA384_URI = "http://www.w3.org/2001/04/xmldsig-more#sha384"
internal const val SHA512_URI = "http://www.w3.org/2001/04/xmlenc#sha512"

/** Explicit permission for direct verification. Reference digests are independent of SignedInfo. */
internal enum class SignatureWirePolicy : SignatureWireRules {
    BASE,
    SHA2 {
        override fun signatureMethod(uri: String): SignatureMethod =
            when (uri) {
                SignatureMethod.RSA_SHA384.uri -> SignatureMethod.RSA_SHA384
                SignatureMethod.RSA_SHA512.uri -> SignatureMethod.RSA_SHA512
                else -> SignatureMethod.fromUri(uri)
            }

        override fun referenceDigest(uri: String): ReferenceDigestMethod =
            when (uri) {
                SHA384_URI -> ReferenceDigestMethod.SHA384
                SHA512_URI -> ReferenceDigestMethod.SHA512
                else -> SignatureWireRules.Base.referenceDigest(uri)
            }
    },
}
