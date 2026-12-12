package kotlinxmlsigner.internal.signature

/** Cryptographic integrity only: coverage, signer trust and profile checks are separate. */
internal data class SignatureEngineResult(
    val shape: SignatureShape,
    val signatureState: SignatureCheckState,
    val references: List<SignatureReferenceCheck>,
    val manifest: SignatureManifestResult? = null,
) {
    val integrityState: SignatureCheckState
        get() =
            when {
                signatureState != SignatureCheckState.VALID -> signatureState
                references.any { it.state == SignatureCheckState.INVALID } ->
                    SignatureCheckState.INVALID
                references.any { it.state == SignatureCheckState.NOT_EVALUATED } ->
                    SignatureCheckState.NOT_EVALUATED
                else -> SignatureCheckState.VALID
            }
}
