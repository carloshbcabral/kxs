package kotlinxmlsigner.privatecoverage.preflightgap

import kotlinxmlsigner.XmlSignatureRejection

private const val DEFAULT_REFERENCE_CAP = 16

internal data class PreflightVector(
    val id: String,
    val expected: XmlSignatureRejection,
    val maxReferences: Int = DEFAULT_REFERENCE_CAP,
)

internal val PREFLIGHT_VECTORS: List<PreflightVector> =
    listOf(
        PreflightVector(id = "NG001", expected = XmlSignatureRejection.STRUCTURE),
        PreflightVector(
            id = "NG002",
            expected = XmlSignatureRejection.UNSUPPORTED_CANONICALIZATION,
        ),
        PreflightVector(id = "NG003", expected = XmlSignatureRejection.UNSUPPORTED_PARAMETERS),
        PreflightVector(id = "NG004", expected = XmlSignatureRejection.UNSUPPORTED_PARAMETERS),
        PreflightVector(id = "NG005", expected = XmlSignatureRejection.STRUCTURE),
        PreflightVector(id = "NG006", expected = XmlSignatureRejection.STRUCTURE),
        PreflightVector(
            id = "NG007",
            expected = XmlSignatureRejection.REFERENCE_COUNT_LIMIT,
            maxReferences = 0,
        ),
        PreflightVector(id = "NG008", expected = XmlSignatureRejection.SIGNATURE_ENCODING),
        PreflightVector(id = "NG009", expected = XmlSignatureRejection.STRUCTURE),
    )
