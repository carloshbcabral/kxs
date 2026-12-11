package kotlinxmlsigner.evidence.timestamp.response

/**
 * An authenticated noncritical TSTInfo extension whose semantics were not processed.
 *
 * Recognition of the outer extension schema does not establish its meaning. The complete original
 * TSTInfo/token DER remains available in the response result, and [value] returns a detached copy
 * of the opaque extnValue contents. Unknown critical extensions are rejected rather than returned
 * here.
 */
public class TimestampUnassessedExtension
internal constructor(
    /** Native-decoded canonical extension object identifier. */
    public val oid: String,
    value: ByteArray,
) {
    private val ownedValue: ByteArray

    init {
        if (value.size > TST_INFO_BYTES) {
            rejectResponse(TimestampResponseRejection.TSTINFO_LIMIT)
        }
        ownedValue = value.copyOf()
    }

    /** Caller-owned opaque extnValue contents; no nested schema or interpretation is implied. */
    public val value: ByteArray
        get() = ownedValue.copyOf()

    /** Extension semantics have not been assessed. */
    public val assessment: TimestampAssessment
        get() = TimestampAssessment.NOT_ASSESSED
}
