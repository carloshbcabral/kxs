package kotlinxmlsigner.privatefixtures.ecformat

import kotlinxmlsigner.internal.signature.EcdsaFormatRejection
import kotlinxmlsigner.internal.signature.EcdsaSignatureCurve

internal enum class EcOperation {
    PAIR,
    INVALID_PAIR,
    RAW_LENGTH,
    DER_OVERSIZE_MAGNITUDE,
    BUDGET,
    INPUT_SNAPSHOT,
    OUTPUT_OWNERSHIP,
    DER_BLOB,
    CHECKPOINT,
    NATIVE_GUARD,
    LIMIT_CONSTRUCTOR,
    ZERO_LIMIT,
    JCA,
    JCA_LOOKUP_ERROR,
    JCA_INVALID_KEY,
    PROVIDER_MAPPING,
    XML_INTEROP,
}

internal data class EcRecipe(
    val id: String,
    val curve: EcdsaSignatureCurve?,
    val operation: EcOperation,
    val values: List<String>,
    val rejection: EcdsaFormatRejection?,
)

internal val ecRecipes: List<EcRecipe> =
    listOf(
        EcRecipe(
            id = "EF001",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """00000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF002",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """00000000000000000000000000000000000000000000000000000000000000800000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF003",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """00000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000080""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF004",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """00000000000000000000000000000000000000000000000000000000000000800000000000000000000000000000000000000000000000000000000000000080""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF005",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF006",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc6325500000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF007",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """0000000000000000000000000000000000000000000000000000000000000001ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF008",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF009",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF010",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """00000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF011",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc6325510000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF012",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """0000000000000000000000000000000000000000000000000000000000000001ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF013",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc6325520000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF014",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """0000000000000000000000000000000000000000000000000000000000000001ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632552""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF015",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("0"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF016",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("63"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF017",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("65"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF018",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("62"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF019",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("66"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF020",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.DER_OVERSIZE_MAGNITUDE,
            values = listOf("33"),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF021",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_XML, EC_TEXT_EXACT),
            rejection = null,
        ),
        EcRecipe(
            id = "EF022",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_XML, EC_TEXT_INPUT_BELOW),
            rejection = EcdsaFormatRejection.INPUT_LIMIT,
        ),
        EcRecipe(
            id = "EF023",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_XML, EC_TEXT_OUTPUT_BELOW),
            rejection = EcdsaFormatRejection.OUTPUT_LIMIT,
        ),
        EcRecipe(
            id = "EF024",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.INPUT_SNAPSHOT,
            values = listOf(EC_TEXT_TO_XML),
            rejection = null,
        ),
        EcRecipe(
            id = "EF025",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.OUTPUT_OWNERSHIP,
            values = listOf(EC_TEXT_TO_XML),
            rejection = null,
        ),
        EcRecipe(
            id = "EF026",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_DER, EC_TEXT_EXACT),
            rejection = null,
        ),
        EcRecipe(
            id = "EF027",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_DER, EC_TEXT_INPUT_BELOW),
            rejection = EcdsaFormatRejection.INPUT_LIMIT,
        ),
        EcRecipe(
            id = "EF028",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_DER, EC_TEXT_OUTPUT_BELOW),
            rejection = EcdsaFormatRejection.OUTPUT_LIMIT,
        ),
        EcRecipe(
            id = "EF029",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.INPUT_SNAPSHOT,
            values = listOf(EC_TEXT_TO_DER),
            rejection = null,
        ),
        EcRecipe(
            id = "EF030",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.OUTPUT_OWNERSHIP,
            values = listOf(EC_TEXT_TO_DER),
            rejection = null,
        ),
        EcRecipe(
            id = "EF031",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF032",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF033",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF034",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF035",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF036",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF037",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF038",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF039",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF040",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF041",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF042",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF043",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52974000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF044",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52974""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF045",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("0"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF046",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("95"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF047",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("97"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF048",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("94"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF049",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("98"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF050",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.DER_OVERSIZE_MAGNITUDE,
            values = listOf("49"),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF051",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_XML, EC_TEXT_EXACT),
            rejection = null,
        ),
        EcRecipe(
            id = "EF052",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_XML, EC_TEXT_INPUT_BELOW),
            rejection = EcdsaFormatRejection.INPUT_LIMIT,
        ),
        EcRecipe(
            id = "EF053",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_XML, EC_TEXT_OUTPUT_BELOW),
            rejection = EcdsaFormatRejection.OUTPUT_LIMIT,
        ),
        EcRecipe(
            id = "EF054",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.INPUT_SNAPSHOT,
            values = listOf(EC_TEXT_TO_XML),
            rejection = null,
        ),
        EcRecipe(
            id = "EF055",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.OUTPUT_OWNERSHIP,
            values = listOf(EC_TEXT_TO_XML),
            rejection = null,
        ),
        EcRecipe(
            id = "EF056",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_DER, EC_TEXT_EXACT),
            rejection = null,
        ),
        EcRecipe(
            id = "EF057",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_DER, EC_TEXT_INPUT_BELOW),
            rejection = EcdsaFormatRejection.INPUT_LIMIT,
        ),
        EcRecipe(
            id = "EF058",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_DER, EC_TEXT_OUTPUT_BELOW),
            rejection = EcdsaFormatRejection.OUTPUT_LIMIT,
        ),
        EcRecipe(
            id = "EF059",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.INPUT_SNAPSHOT,
            values = listOf(EC_TEXT_TO_DER),
            rejection = null,
        ),
        EcRecipe(
            id = "EF060",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.OUTPUT_OWNERSHIP,
            values = listOf(EC_TEXT_TO_DER),
            rejection = null,
        ),
        EcRecipe(
            id = "EF061",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF062",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF063",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF064",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF065",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF066",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386408000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF067",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000101fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386408""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF068",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.PAIR,
            values =
                listOf(
                    """01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138640801fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386408""",
                ),
            rejection = null,
        ),
        EcRecipe(
            id = "EF069",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF070",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF071",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF072",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000101fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF073",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138640a000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF074",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000101fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138640a""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF075",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("0"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF076",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("131"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF077",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("133"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF078",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("130"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF079",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.RAW_LENGTH,
            values = listOf("134"),
            rejection = EcdsaFormatRejection.INVALID_XML_LENGTH,
        ),
        EcRecipe(
            id = "EF080",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.DER_OVERSIZE_MAGNITUDE,
            values = listOf("67"),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF081",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_XML, EC_TEXT_EXACT),
            rejection = null,
        ),
        EcRecipe(
            id = "EF082",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_XML, EC_TEXT_INPUT_BELOW),
            rejection = EcdsaFormatRejection.INPUT_LIMIT,
        ),
        EcRecipe(
            id = "EF083",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_XML, EC_TEXT_OUTPUT_BELOW),
            rejection = EcdsaFormatRejection.OUTPUT_LIMIT,
        ),
        EcRecipe(
            id = "EF084",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.INPUT_SNAPSHOT,
            values = listOf(EC_TEXT_TO_XML),
            rejection = null,
        ),
        EcRecipe(
            id = "EF085",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.OUTPUT_OWNERSHIP,
            values = listOf(EC_TEXT_TO_XML),
            rejection = null,
        ),
        EcRecipe(
            id = "EF086",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_DER, EC_TEXT_EXACT),
            rejection = null,
        ),
        EcRecipe(
            id = "EF087",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_DER, EC_TEXT_INPUT_BELOW),
            rejection = EcdsaFormatRejection.INPUT_LIMIT,
        ),
        EcRecipe(
            id = "EF088",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.BUDGET,
            values = listOf(EC_TEXT_TO_DER, EC_TEXT_OUTPUT_BELOW),
            rejection = EcdsaFormatRejection.OUTPUT_LIMIT,
        ),
        EcRecipe(
            id = "EF089",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.INPUT_SNAPSHOT,
            values = listOf(EC_TEXT_TO_DER),
            rejection = null,
        ),
        EcRecipe(
            id = "EF090",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.OUTPUT_OWNERSHIP,
            values = listOf(EC_TEXT_TO_DER),
            rejection = null,
        ),
        EcRecipe(
            id = "EF091",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf(""),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF092",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("020101"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF093",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("3000"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF094",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("3003020101"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF095",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("3009020101020101020101"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF096",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("3006040101020101"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF097",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("30082203020101020101"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF098",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("3006020180020101"),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF099",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("30050200020101"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF100",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("300702020001020101"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF101",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("30070202ffff020101"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF102",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("30800201010201010000"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF103",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("308106020101020101"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF104",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("30820006020101020101"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF105",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("300702810101020101"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF106",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("3f1006020101020101"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF107",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("30071f020101020101"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF108",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("300602010102010100"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF109",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("30060201010201013000"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF110",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values = listOf("3007020101020101"),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF111",
            curve = null,
            operation = EcOperation.DER_BLOB,
            values =
                listOf(
                    """000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000""",
                ),
            rejection = EcdsaFormatRejection.INVALID_DER,
        ),
        EcRecipe(
            id = "EF112",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.INVALID_PAIR,
            values =
                listOf(
                    """020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001""",
                ),
            rejection = EcdsaFormatRejection.INVALID_COMPONENT,
        ),
        EcRecipe(
            id = "EF113",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.CHECKPOINT,
            values = listOf(EC_TEXT_TO_XML, "CE"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF114",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.CHECKPOINT,
            values = listOf(EC_TEXT_TO_XML, "ERROR"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF115",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.CHECKPOINT,
            values = listOf(EC_TEXT_TO_XML, EC_TEXT_WRAPPED_CE),
            rejection = null,
        ),
        EcRecipe(
            id = "EF116",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.CHECKPOINT,
            values = listOf(EC_TEXT_TO_XML, EC_TEXT_WRAPPED_ERROR),
            rejection = null,
        ),
        EcRecipe(
            id = "EF117",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.CHECKPOINT,
            values = listOf(EC_TEXT_TO_DER, "CE"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF118",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.CHECKPOINT,
            values = listOf(EC_TEXT_TO_DER, "ERROR"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF119",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.CHECKPOINT,
            values = listOf(EC_TEXT_TO_DER, EC_TEXT_WRAPPED_CE),
            rejection = null,
        ),
        EcRecipe(
            id = "EF120",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.CHECKPOINT,
            values = listOf(EC_TEXT_TO_DER, EC_TEXT_WRAPPED_ERROR),
            rejection = null,
        ),
        EcRecipe(
            id = "EF121",
            curve = null,
            operation = EcOperation.NATIVE_GUARD,
            values = listOf("DIRECT_CE"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF122",
            curve = null,
            operation = EcOperation.NATIVE_GUARD,
            values = listOf("DIRECT_ERROR"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF123",
            curve = null,
            operation = EcOperation.NATIVE_GUARD,
            values = listOf(EC_TEXT_WRAPPED_CE),
            rejection = null,
        ),
        EcRecipe(
            id = "EF124",
            curve = null,
            operation = EcOperation.NATIVE_GUARD,
            values = listOf(EC_TEXT_WRAPPED_ERROR),
            rejection = null,
        ),
        EcRecipe(
            id = "EF125",
            curve = null,
            operation = EcOperation.NATIVE_GUARD,
            values = listOf("CYCLE"),
            rejection = EcdsaFormatRejection.NATIVE_FAILURE,
        ),
        EcRecipe(
            id = "EF126",
            curve = null,
            operation = EcOperation.NATIVE_GUARD,
            values = listOf("CHAIN65"),
            rejection = EcdsaFormatRejection.NATIVE_FAILURE,
        ),
        EcRecipe(
            id = "EF127",
            curve = null,
            operation = EcOperation.NATIVE_GUARD,
            values = listOf("CHAIN64_CE"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF128",
            curve = null,
            operation = EcOperation.NATIVE_GUARD,
            values = listOf("STRUCTURED"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF129",
            curve = null,
            operation = EcOperation.NATIVE_GUARD,
            values = listOf("PLAIN_ARGUMENT"),
            rejection = EcdsaFormatRejection.NATIVE_FAILURE,
        ),
        EcRecipe(
            id = "EF130",
            curve = null,
            operation = EcOperation.LIMIT_CONSTRUCTOR,
            values = listOf("INPUT", "-1"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF131",
            curve = null,
            operation = EcOperation.LIMIT_CONSTRUCTOR,
            values = listOf("OUTPUT", "-1"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF132",
            curve = null,
            operation = EcOperation.LIMIT_CONSTRUCTOR,
            values = listOf("INPUT", "145"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF133",
            curve = null,
            operation = EcOperation.LIMIT_CONSTRUCTOR,
            values = listOf("OUTPUT", "145"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF134",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.ZERO_LIMIT,
            values = listOf(EC_TEXT_TO_XML),
            rejection = EcdsaFormatRejection.INPUT_LIMIT,
        ),
        EcRecipe(
            id = "EF135",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.ZERO_LIMIT,
            values = listOf(EC_TEXT_TO_DER),
            rejection = EcdsaFormatRejection.INPUT_LIMIT,
        ),
        EcRecipe(
            id = "EF136",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.JCA,
            values = listOf("0"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF137",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.JCA,
            values = listOf("1"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF138",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.JCA,
            values = listOf("2"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF139",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.JCA,
            values = listOf("3"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF140",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.JCA,
            values = listOf("4"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF141",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.JCA,
            values = listOf("5"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF142",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.JCA,
            values = listOf("6"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF143",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.JCA,
            values = listOf("7"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF144",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.JCA,
            values = listOf("8"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF145",
            curve = null,
            operation = EcOperation.JCA_LOOKUP_ERROR,
            values = listOf("KotlinXmlSigner.NO_SUCH_ECDSA_ALGORITHM"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF146",
            curve = null,
            operation = EcOperation.JCA_INVALID_KEY,
            values = emptyList(),
            rejection = null,
        ),
        EcRecipe(
            id = "EF147",
            curve = null,
            operation = EcOperation.PROVIDER_MAPPING,
            values = emptyList(),
            rejection = null,
        ),
        EcRecipe(
            id = "EF148",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.XML_INTEROP,
            values = listOf("0"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF149",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.XML_INTEROP,
            values = listOf("1"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF150",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.XML_INTEROP,
            values = listOf("2"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF151",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.XML_INTEROP,
            values = listOf("3"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF152",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.XML_INTEROP,
            values = listOf("4"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF153",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.XML_INTEROP,
            values = listOf("5"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF154",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.XML_INTEROP,
            values = listOf("6"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF155",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.XML_INTEROP,
            values = listOf("7"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF156",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.XML_INTEROP,
            values = listOf("8"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF157",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.XML_INTEROP,
            values = listOf("9"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF158",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.XML_INTEROP,
            values = listOf("10"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF159",
            curve = EcdsaSignatureCurve.P256,
            operation = EcOperation.XML_INTEROP,
            values = listOf("11"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF160",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.XML_INTEROP,
            values = listOf("12"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF161",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.XML_INTEROP,
            values = listOf("13"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF162",
            curve = EcdsaSignatureCurve.P384,
            operation = EcOperation.XML_INTEROP,
            values = listOf("14"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF163",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.XML_INTEROP,
            values = listOf("15"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF164",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.XML_INTEROP,
            values = listOf("16"),
            rejection = null,
        ),
        EcRecipe(
            id = "EF165",
            curve = EcdsaSignatureCurve.P521,
            operation = EcOperation.XML_INTEROP,
            values = listOf("17"),
            rejection = null,
        ),
    )

private const val EC_TEXT_TO_XML: String = "TO_XML"
private const val EC_TEXT_EXACT: String = "EXACT"
private const val EC_TEXT_INPUT_BELOW: String = "INPUT_BELOW"
private const val EC_TEXT_OUTPUT_BELOW: String = "OUTPUT_BELOW"
private const val EC_TEXT_TO_DER: String = "TO_DER"
private const val EC_TEXT_WRAPPED_CE: String = "WRAPPED_CE"
private const val EC_TEXT_WRAPPED_ERROR: String = "WRAPPED_ERROR"
