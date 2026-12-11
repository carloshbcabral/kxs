package kotlinxmlsigner.laboratory.ecdsainterop

import java.nio.file.Path

internal const val APPEND_ORIGINAL: String = "ORIGINAL"
internal const val APPEND_A_TAMPER: String = "CONTENT_A_TAMPER"
internal const val APPEND_B_TAMPER: String = "CONTENT_B_TAMPER"
internal const val APPEND_OLD_TAMPER: String = "OLD_SIGNATURE_TAMPER"
internal const val APPEND_NEW_TAMPER: String = "NEW_SIGNATURE_TAMPER"
internal const val APPEND_WRONG_RSA: String = "WRONG_RSA_SLOT"
internal const val APPEND_ENV: String = "urn:envelope"
internal const val APPEND_PAYLOAD: String = "urn:payload"
internal const val APPEND_RSA_ONE: String = "RSA_2048_01"
internal const val APPEND_RSA_TWO: String = "RSA_2048_02"
internal const val APPEND_XML: String = "document.xml"
internal const val APPEND_OLD_KEY: String = "old-public-key.x509"
internal const val APPEND_NEW_KEY: String = "new-public-key.x509"
internal const val APPEND_TARGETS: String = "signatures.tsv"
internal const val APPEND_MAX_NODES: Int = 4096
internal const val APPEND_MAX_DEPTH: Int = 32
internal const val APPEND_SIGNATURES: Int = 2
internal const val APPEND_SCENARIO_COUNT: Int = 6
internal const val APPEND_GOLDEN_FIELDS: Int = 7
internal const val APPEND_ARGUMENT_COUNT: Int = 8
private const val APPEND_RECIPE_HASH_CHOICES: Int = 3
private const val APPEND_LAST_EC_RECIPE: Int = 10

internal val APPEND_SCENARIOS: List<String> =
    listOf(
        APPEND_ORIGINAL,
        APPEND_A_TAMPER,
        APPEND_B_TAMPER,
        APPEND_OLD_TAMPER,
        APPEND_NEW_TAMPER,
        APPEND_WRONG_RSA,
    )
internal val APPEND_GOLDEN_IDS: List<String> = listOf("A01", "A03", "A11", "A19", "A22")

internal data class AppendOracleSigner(
    val role: String,
    val method: String,
    val targets: List<String>,
)

internal data class AppendOracleRecipe(
    val id: String,
    val goldenId: String,
    val signers: List<AppendOracleSigner>,
)

internal data class AppendOracleGolden(
    val xmlHash: String,
    val keyHash: String,
    val signedInfoHash: String,
    val signatureValueHash: String,
)

internal data class AppendOracleCapture(
    val directory: Path,
    val recipe: AppendOracleRecipe,
    val golden: AppendOracleGolden,
    val files: Map<String, ByteArray>,
)

internal data class AppendOracleFacts(
    val fields: List<String>,
    val booleans: Int,
    val warnings: Int,
    val deliveries: Int,
)

internal fun appendOracleRecipes(isPortable: Boolean): List<AppendOracleRecipe> {
    val ids =
        if (isPortable) {
            (1..14).map { "P" + it.toString().padStart(2, '0') } + listOf("Q01", "Q07", "Q08")
        } else {
            listOf("K01")
        }
    return ids.map { id ->
        val ordinal = if (id.startsWith("P")) id.drop(1).toInt() else 1
        val goldenId =
            when (ordinal) {
                11 -> "A03"
                12 -> "A11"
                13 -> "A19"
                14 -> "A22"
                else -> "A01"
            }
        val old = multiRecipe(goldenId)
        val new = appendNewRecipe(ordinal)
        val targets = if (ordinal == 14) listOf("B") else listOf("A", "B")
        AppendOracleRecipe(
            id = id,
            goldenId = goldenId,
            signers =
                listOf(
                    AppendOracleSigner(
                        role = old.first,
                        method = old.second,
                        targets = multiTargetIds(goldenId),
                    ),
                    AppendOracleSigner(
                        role = if (id == "K01") "ANDROID_KEYSTORE" else new.first,
                        method = new.second,
                        targets = targets,
                    ),
                ),
        )
    }
}

private fun appendNewRecipe(ordinal: Int): Pair<String, String> {
    if (ordinal !in 2..APPEND_LAST_EC_RECIPE) return APPEND_RSA_TWO to MULTI_RSA
    val curve = listOf(256, 384, 521)[(ordinal - 2) / APPEND_RECIPE_HASH_CHOICES]
    val hash = listOf(256, 384, 512)[(ordinal - 2) % APPEND_RECIPE_HASH_CHOICES]
    return "EC_${curve}_01" to MULTI_EC + hash
}
