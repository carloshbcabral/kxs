package kotlinxmlsigner.internal.signature

/** Admitted XML signature methods, identified by their exact wire URIs. */
internal enum class SignatureMethod(val uri: String, val isEcdsa: Boolean) {
    RSA_SHA256(SignatureAlgorithms.RSA_SHA256, false),
    ECDSA_SHA256(SignatureAlgorithms.ECDSA_SHA256, true),
    ECDSA_SHA384(SignatureAlgorithms.ECDSA_SHA384, true),
    ECDSA_SHA512(SignatureAlgorithms.ECDSA_SHA512, true);

    companion object {
        fun fromUri(uri: String): SignatureMethod =
            entries.firstOrNull { it.uri == uri }
                ?: rejectSignature(SignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM)
    }
}
