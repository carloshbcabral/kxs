package kotlinxmlsigner.evidence.certificate

/** Signed CRL chronology at one position of an embedded timestamp's accepted path. */
internal data class EmbeddedTimestampCrlChronology(
    /** The original embedded timestamp path assessment. */
    val assessment: EmbeddedTimestampPathAssessment,
    /** The leaf-first index, excluding the anchor. */
    val pathIndex: Int,
    /** The chronology result, or null when the path was not accepted. */
    val chronology: OfflineCrlChronology?,
)
