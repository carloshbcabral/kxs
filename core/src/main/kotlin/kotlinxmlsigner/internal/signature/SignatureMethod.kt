package kotlinxmlsigner.internal.signature

/** Exact XML and JCA method binding; no key-driven algorithm selection or fallback. */
internal enum class SignatureMethod(val uri: String, val jcaName: String, val isEcdsa: Boolean) {
    RSA_SHA256(SignatureAlgorithms.RSA_SHA256, "SHA256withRSA", false),
    ECDSA_SHA256(SignatureAlgorithms.ECDSA_SHA256, "SHA256withECDSA", true),
    ECDSA_SHA384(SignatureAlgorithms.ECDSA_SHA384, "SHA384withECDSA", true),
    ECDSA_SHA512(SignatureAlgorithms.ECDSA_SHA512, "SHA512withECDSA", true);

    companion object {
        fun fromUri(uri: String): SignatureMethod =
            entries.firstOrNull { it.uri == uri }
                ?: rejectSignature(SignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM)
    }
}
