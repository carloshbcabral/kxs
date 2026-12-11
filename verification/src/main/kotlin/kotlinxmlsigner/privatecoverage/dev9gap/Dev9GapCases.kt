package kotlinxmlsigner.privatecoverage.dev9gap

internal const val GAP_CASE_COUNT: Int = 12
internal const val GAP_MATRIX: String = "dev9-public-gap-contracts-v1"
internal const val GAP_MATRIX_SHA: String =
    "1d5f841c1f1e8fce516c6b3f3e3b5529d56b19e099ae76c2962ff9a60750f945"
internal const val GAP_BASE_UTF16_SHA: String =
    "e8183902a2306bc52d2e03b692c7bd711411652d807fea5d4f1169e03879f112"

internal enum class GapMode {
    CONTROL,
    NON_SIGNATURE,
    MISSING_SELECTION,
    NAMESPACE_QUOTA,
    ID_QUOTA,
    DEPTH_QUOTA,
    URI_HEX,
}

internal enum class GapExpected(val code: String) {
    VALID("VALID_AND_ADMITTED"),
    SIGNATURE_SELECTION("SIGNATURE.SIGNATURE_SELECTION"),
    RECEIPT_EVENT_LIMIT("RECEIPT.EVENT_LIMIT"),
    REFERENCE_ID_LIMIT("REFERENCE.ID_LIMIT"),
    REFERENCE_SELECTION_LIMIT("REFERENCE.SELECTION_LIMIT"),
    REFERENCE_MALFORMED("REFERENCE.MALFORMED_REFERENCE"),
}

internal data class GapSpec(
    val id: String,
    val mode: GapMode,
    val expected: GapExpected,
    val invalidHex: Char? = null,
    val xmlUtf16Sha256: String = GAP_BASE_UTF16_SHA,
)

internal fun dev9GapCases(): List<GapSpec> = selectionCases() + quotaCases() + uriCases()

private fun selectionCases(): List<GapSpec> =
    listOf(
        GapSpec(id = "DG001", mode = GapMode.CONTROL, expected = GapExpected.VALID),
        GapSpec(
            id = "DG002",
            mode = GapMode.NON_SIGNATURE,
            expected = GapExpected.SIGNATURE_SELECTION,
        ),
        GapSpec(
            id = "DG003",
            mode = GapMode.MISSING_SELECTION,
            expected = GapExpected.SIGNATURE_SELECTION,
        ),
    )

private fun quotaCases(): List<GapSpec> =
    listOf(
        GapSpec(
            id = "DG004",
            mode = GapMode.NAMESPACE_QUOTA,
            expected = GapExpected.RECEIPT_EVENT_LIMIT,
        ),
        GapSpec(
            id = "DG005",
            mode = GapMode.ID_QUOTA,
            expected = GapExpected.REFERENCE_ID_LIMIT,
        ),
        GapSpec(
            id = "DG006",
            mode = GapMode.DEPTH_QUOTA,
            expected = GapExpected.REFERENCE_SELECTION_LIMIT,
        ),
    )

private fun uriCases(): List<GapSpec> =
    listOf(
        uriCase(
            id = "DG007",
            invalidHex = '/',
            hash = "d65b9355e033d7466661a2d582955a8d9e9d926c8409ccc7cf0c7fab879e0f28",
        ),
        uriCase(
            id = "DG008",
            invalidHex = ':',
            hash = "e9371faab99b17cb6f99c0445a3d160a357227c41af7153827cefd10a27a1ab0",
        ),
        uriCase(
            id = "DG009",
            invalidHex = '@',
            hash = "8f6d79a369ef0f133d7769392ee33e9a5bc3e34afced59270c102a2c8ce411f5",
        ),
        uriCase(
            id = "DG010",
            invalidHex = 'G',
            hash = "420892d9f089840f9e3a26a288eaf4e082ac865e3db775e8f5e44cb204117b8c",
        ),
        uriCase(
            id = "DG011",
            invalidHex = '\u0060',
            hash = "f90e03a483784e6e537ced42d7c8edd529e7a23d1bfc353e193019d476337682",
        ),
        uriCase(
            id = "DG012",
            invalidHex = 'g',
            hash = "f5e89dbb66adfe8c4d139c7d729f0fcc63c415b4cebd0e469d0650d77af6424b",
        ),
    )

private fun uriCase(id: String, invalidHex: Char, hash: String): GapSpec =
    GapSpec(
        id = id,
        mode = GapMode.URI_HEX,
        expected = GapExpected.REFERENCE_MALFORMED,
        invalidHex = invalidHex,
        xmlUtf16Sha256 = hash,
    )
