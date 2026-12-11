package kotlinxmlsigner

import kotlinxmlsigner.internal.xmlwork.XmlCost
import kotlinxmlsigner.internal.xmlwork.XmlWorkPolicy

private const val MAX_TIMESTAMP_DOCUMENT_BYTES = 1_048_576
private const val MAX_TIMESTAMP_TOKEN_BYTES = 65_536
internal const val TIMESTAMP_XML_MAX_TREE_WORK: Long = 1_600_000
internal const val TIMESTAMP_XML_MAX_BYTE_WORK: Long = 8_388_608

/** Optional tighter limits for preparation, structural attachment and final XML verification. */
public class XmlTimestampLimits(
    /** Maximum strict UTF-8 bytes accepted in each parsed document. */
    public val maxInputBytes: Int = MAX_TIMESTAMP_DOCUMENT_BYTES,
    /** Maximum strict UTF-8 bytes returned in the stamped document. */
    public val maxFinalBytes: Int = MAX_TIMESTAMP_DOCUMENT_BYTES,
    /** Maximum bytes in the opaque token before XML attachment. */
    public val maxTokenBytes: Int = MAX_TIMESTAMP_TOKEN_BYTES,
    /** Maximum cumulative owned tree processing visits. */
    public val maxTreeWork: Long = TIMESTAMP_XML_MAX_TREE_WORK,
    /** Maximum cumulative UTF-8 bytes written by canonical operations. */
    public val maxCanonicalBytes: Long = TIMESTAMP_XML_MAX_BYTE_WORK,
) {
    init {
        require(maxInputBytes in 0..MAX_TIMESTAMP_DOCUMENT_BYTES)
        require(maxFinalBytes in 0..MAX_TIMESTAMP_DOCUMENT_BYTES)
        require(maxTokenBytes in 0..MAX_TIMESTAMP_TOKEN_BYTES)
        require(maxTreeWork in 0..TIMESTAMP_XML_MAX_TREE_WORK)
        require(maxCanonicalBytes in 0..TIMESTAMP_XML_MAX_BYTE_WORK)
    }

    internal val xml: XmlLimits = XmlLimits(maxInputBytes = maxInputBytes)

    internal fun workPolicy(): XmlWorkPolicy =
        XmlWorkPolicy(
            aggregate = mapOf(XmlCost.TREE to maxTreeWork, XmlCost.CANONICAL to maxCanonicalBytes),
        )
}
