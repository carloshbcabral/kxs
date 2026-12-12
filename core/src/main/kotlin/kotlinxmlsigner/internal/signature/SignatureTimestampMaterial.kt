package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.internal.collections.snapshotList

/** Operation-owned timestamp inputs shared with verification results. */
internal class SignatureTimestampMaterial(
    val method: SignatureCanonicalization,
    private val input: ByteArray,
    private val tokens: List<ByteArray>,
    val validationData: TimestampValidationDataMaterial?,
) {
    fun copyCanonicalInput(): ByteArray = input.copyOf()

    fun copyTokens(): List<ByteArray> = snapshotList(tokens.map { it.copyOf() })
}
