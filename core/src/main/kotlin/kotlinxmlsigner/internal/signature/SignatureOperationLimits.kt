package kotlinxmlsigner.internal.signature

/** Independent finite budgets, shared across all references in one signature operation. */
internal data class SignatureOperationLimits(
    val maxReferences: Int = 16,
    val maxTransformsPerReference: Int = 2,
    val maxSignedInfoBytes: Int = 262_144,
    val maxReferenceBytes: Int = 4_194_304,
    val maxCanonicalBytes: Int = 8_388_608,
    val maxSignatureLexicalCharacters: Int = 8_192,
    val maxSignatureBytes: Int = 1_024,
    val maxDigestLexicalCharacters: Int = 256,
) {
    init {
        require(maxReferences >= 0) { "maxReferences must be non-negative." }
        require(maxTransformsPerReference >= 0) {
            "maxTransformsPerReference must be non-negative."
        }
        require(maxSignedInfoBytes >= 0) { "maxSignedInfoBytes must be non-negative." }
        require(maxReferenceBytes >= 0) { "maxReferenceBytes must be non-negative." }
        require(maxCanonicalBytes >= 0) { "maxCanonicalBytes must be non-negative." }
        require(maxSignatureLexicalCharacters >= 0) {
            "maxSignatureLexicalCharacters must be non-negative."
        }
        require(maxSignatureBytes >= 0) { "maxSignatureBytes must be non-negative." }
        require(maxDigestLexicalCharacters >= 0) {
            "maxDigestLexicalCharacters must be non-negative."
        }
    }
}

internal data class SignatureRsaPolicy(val minimumBits: Int = 2_048, val maximumBits: Int = 8_192) {
    init {
        require(minimumBits >= 0) { "minimumBits must be non-negative." }
        require(maximumBits >= minimumBits) { "maximumBits must not be below minimumBits." }
    }
}
