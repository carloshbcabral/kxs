package kotlinxmlsigner.evidence.certificate

private const val X509_VERSION_ONE = 1
private const val X509_VERSION_TWO = 2
private const val CRL_SIGN_USAGE_INDEX = 6

/** RFC 10007 section 4 requires the cRLSign usage on v3 CRL issuer certificates. */
internal fun permitsDirectCrlIssuerUsage(version: Int, keyUsage: BooleanArray?): Boolean =
    if (keyUsage == null) {
        version in X509_VERSION_ONE..X509_VERSION_TWO
    } else {
        keyUsage.getOrNull(CRL_SIGN_USAGE_INDEX) == true
    }
