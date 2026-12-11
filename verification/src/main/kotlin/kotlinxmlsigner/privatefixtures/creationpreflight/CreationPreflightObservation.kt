package kotlinxmlsigner.privatefixtures.creationpreflight

import kotlinxmlsigner.XmlCreatedSignature
import kotlinxmlsigner.XmlSignatureCreation

private const val CUMULATIVE_LIMIT_CODE: String = "SIGNATURE.CANONICAL_BYTES_LIMIT"

internal data class CreationPreflightObservation(
    val id: String,
    val result: XmlSignatureCreation,
    val privateMathReads: Int,
    val privateEncodingReads: Int,
    val privateMetadataReads: Int,
    val isOracleValidated: Boolean = false,
) {
    val expectedCode: String
        get() =
            when (id) {
                "KP-OBS001",
                "KP005" -> "CREATED"
                "KP004",
                "KP006" -> CUMULATIVE_LIMIT_CODE
                else -> error("Unexpected predeclared case.")
            }

    val privateTotalReads: Int
        get() = privateMathReads + privateEncodingReads + privateMetadataReads

    val isPassing: Boolean
        get() =
            when (expectedCode) {
                "CREATED" ->
                    result is XmlCreatedSignature && privateMathReads > 0 && isOracleValidated
                CUMULATIVE_LIMIT_CODE ->
                    creationFailureCode(result = result) == CUMULATIVE_LIMIT_CODE &&
                        privateTotalReads == 0
                else -> error("Unexpected expected code.")
            }
}
