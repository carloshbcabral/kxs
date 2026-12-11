package qualification.crlusage

import kotlinxmlsigner.evidence.certificate.permitsDirectCrlIssuerUsage

private const val VERSION_BELOW_ONE = 0
private const val VERSION_ONE = 1
private const val VERSION_TWO = 2
private const val VERSION_THREE = 3
private const val CRL_SIGN_POSITION = 6
private const val KEY_CERT_SIGN_POSITION = 5
private const val STANDARD_USAGE_WIDTH = 9

internal fun verifyDirectCrlIssuerUsage(observe: (String, () -> Unit) -> Unit) {
    observe("U01-version-one-absent-usage") {
        check(permitsDirectCrlIssuerUsage(version = VERSION_ONE, keyUsage = null))
    }
    observe("U02-version-two-absent-usage") {
        check(permitsDirectCrlIssuerUsage(version = VERSION_TWO, keyUsage = null))
    }
    observe("U03-version-three-absent-usage") {
        check(!permitsDirectCrlIssuerUsage(version = VERSION_THREE, keyUsage = null))
    }
    observe("U04-version-three-empty-usage") {
        check(!permitsDirectCrlIssuerUsage(version = VERSION_THREE, keyUsage = BooleanArray(0)))
    }
    observe("U05-version-three-short-usage") {
        val tooShort = BooleanArray(CRL_SIGN_POSITION) { true }
        check(!permitsDirectCrlIssuerUsage(version = VERSION_THREE, keyUsage = tooShort))
    }
    observe("U06-version-three-digital-signature-only") {
        val digitalSignatureOnly = BooleanArray(STANDARD_USAGE_WIDTH).apply { this[0] = true }
        check(
            !permitsDirectCrlIssuerUsage(version = VERSION_THREE, keyUsage = digitalSignatureOnly),
        )
    }
    observe("U07-version-three-key-cert-sign-only") {
        val keyCertSignOnly =
            BooleanArray(STANDARD_USAGE_WIDTH).apply { this[KEY_CERT_SIGN_POSITION] = true }
        check(!permitsDirectCrlIssuerUsage(version = VERSION_THREE, keyUsage = keyCertSignOnly))
    }
    observe("U08-version-three-crl-sign-only") {
        val crlSignOnly =
            BooleanArray(STANDARD_USAGE_WIDTH).apply { this[CRL_SIGN_POSITION] = true }
        check(permitsDirectCrlIssuerUsage(version = VERSION_THREE, keyUsage = crlSignOnly))
    }
    observe("U09-version-three-combined-usage") {
        val combined =
            BooleanArray(STANDARD_USAGE_WIDTH).apply {
                this[CRL_SIGN_POSITION] = true
                this[KEY_CERT_SIGN_POSITION] = true
            }
        check(permitsDirectCrlIssuerUsage(version = VERSION_THREE, keyUsage = combined))
    }
    observe("U10-version-below-one-absent-usage") {
        check(!permitsDirectCrlIssuerUsage(version = VERSION_BELOW_ONE, keyUsage = null))
    }
}
