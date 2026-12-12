package kotlinxmlsigner

/** A resource consumed by an XML timestamp attachment. */
public enum class XmlTimestampBudget {
    /** Strict UTF-8 input bytes read by the relevant operations. */
    INPUT_BYTES,

    /** Visits and copies of admitted XML tree records. */
    TREE_WORK,

    /** UTF-8 bytes emitted by canonical XML operations. */
    CANONICAL_BYTES,

    /** Intermediate and final bytes charged during XML attachment. */
    OUTPUT_WORK,

    /** Bytes admitted for the opaque timestamp token. */
    TOKEN_BYTES,
}

/** A timestamp attachment exhausted its XML resource allowance before delivery. */
public open class XmlTimestampBudgetException
internal constructor(
    /** Identifies the exhausted allowance. */
    public val budget: XmlTimestampBudget,
) : IllegalArgumentException("XML timestamp budget exhausted: ${budget.name}.")
