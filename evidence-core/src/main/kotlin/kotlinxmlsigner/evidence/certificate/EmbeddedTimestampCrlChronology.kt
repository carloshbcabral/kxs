package kotlinxmlsigner.evidence.certificate

/** Signed CRL chronology at one position of an embedded timestamp's accepted path. */
// Library-owned construction binds the selected certificate and issuer to the assessment.
@Suppress("detekt.UseDataClass")
public class EmbeddedTimestampCrlChronology
internal constructor(
    /** The original embedded timestamp path assessment. */
    public val assessment: EmbeddedTimestampPathAssessment,
    /** The leaf-first index, excluding the anchor. */
    public val pathIndex: Int,
    /** The chronology result, or null when the path was not accepted. */
    public val chronology: OfflineCrlChronology?,
)
