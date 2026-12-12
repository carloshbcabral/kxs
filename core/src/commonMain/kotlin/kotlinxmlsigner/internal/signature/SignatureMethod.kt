package kotlinxmlsigner.internal.signature

/** Exact XML signature identifiers. Expanded RSA methods are for opt-in verification only. */
internal enum class SignatureMethod(val uri: String, val isEcdsa: Boolean) {
    RSA_SHA256(SignatureAlgorithms.RSA_SHA256, false),
    ECDSA_SHA256(SignatureAlgorithms.ECDSA_SHA256, true),
    ECDSA_SHA384(SignatureAlgorithms.ECDSA_SHA384, true),
    ECDSA_SHA512(SignatureAlgorithms.ECDSA_SHA512, true),
    RSA_SHA384("http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", false),
    RSA_SHA512("http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", false);

    val isBaseMethod: Boolean
        get() =
            when (this) {
                RSA_SHA256,
                ECDSA_SHA256,
                ECDSA_SHA384,
                ECDSA_SHA512 -> true
                RSA_SHA384,
                RSA_SHA512 -> false
            }

    companion object {
        fun fromUri(uri: String): SignatureMethod =
            entries.firstOrNull { it.isBaseMethod && it.uri == uri }
                ?: rejectSignature(SignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM)
    }
}
