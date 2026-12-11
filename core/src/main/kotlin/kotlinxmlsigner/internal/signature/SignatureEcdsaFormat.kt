package kotlinxmlsigner.internal.signature

/** Maps bounded format failures at their XML-input or provider-output boundary. */
internal object SignatureEcdsaFormat {
    fun forVerification(
        raw: ByteArray,
        curve: EcdsaSignatureCurve,
        checkpoint: () -> Unit,
    ): ByteArray =
        try {
            EcdsaSignatureFormat.toDer(
                xml = raw,
                curve = curve,
                limits = EcdsaFormatLimits(maxInputBytes = curve.rawBytes),
                checkpoint = checkpoint,
            )
        } catch (failure: EcdsaFormatException) {
            val reason =
                if (failure.reason == EcdsaFormatRejection.NATIVE_FAILURE) {
                    SignatureRejection.PROVIDER_FAILURE
                } else {
                    SignatureRejection.SIGNATURE_ENCODING
                }
            rejectSignature(reason)
        }

    fun forCreation(der: ByteArray, curve: EcdsaSignatureCurve, checkpoint: () -> Unit): ByteArray =
        try {
            EcdsaSignatureFormat.toXml(
                der = der,
                curve = curve,
                limits = EcdsaFormatLimits(maxOutputBytes = curve.rawBytes),
                checkpoint = checkpoint,
            )
        } catch (failure: EcdsaFormatException) {
            rethrowProviderAbort(failure)
            rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
        }
}
