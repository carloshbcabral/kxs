package kotlinxmlsigner.verification

internal const val XML_SELECTION_BOUNDARY_MATRIX: String = "xml-selection-boundaries-v3"
internal const val XML_SELECTION_BOUNDARY_MATRIX_SHA256: String =
    "3e36e71d24cbb1860349ab65406d9fec340b643a0531de25d6fc6c8fdf9fde06"
internal const val XML_SELECTION_BOUNDARY_CASE_COUNT: Int = 60
internal const val XML_SELECTION_BOUNDARY_ATOM_XML: String = "<r><a/><b/>text</r>"
internal const val XML_SELECTION_BOUNDARY_NAMESPACE_XML: String =
    """<r xmlns:p="urn:p"><x xmlns:q="urn:q"/></r>"""

internal enum class XmlSelectionBoundaryKind {
    CONFIG,
    WORK,
    NAMESPACE,
    ATOMS,
    PRUNE,
    PATH,
    TEXT,
    POLICY,
    ID,
    DOCUMENT,
}

internal enum class XmlSelectionBoundaryExpectedKind {
    ACCEPT,
    ARGUMENT,
    REFERENCE,
    XML,
}

internal data class XmlSelectionBoundaryVector(
    val id: String,
    val kind: XmlSelectionBoundaryKind,
    val variant: String,
    val numbers: List<Int>,
    val utf16CodeUnits: List<Int>,
    val expectedKind: XmlSelectionBoundaryExpectedKind,
    val expectedCode: String,
    val sourceJsonBase64: String,
    val bindingSha256: String,
)

internal fun xmlSelectionBoundaryVectors(): List<XmlSelectionBoundaryVector> =
    xmlSelectionBoundaryVectorsPart01 +
        xmlSelectionBoundaryVectorsPart02 +
        xmlSelectionBoundaryVectorsPart03 +
        xmlSelectionBoundaryVectorsPart04 +
        xmlSelectionBoundaryVectorsPart05
