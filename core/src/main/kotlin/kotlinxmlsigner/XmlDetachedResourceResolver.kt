package kotlinxmlsigner

/**
 * A bounded request issued only after authenticating SignedInfo and matching application intent.
 */
public class XmlDetachedResourceRequest
internal constructor(
    /** Exact admitted logical URI value; never normalized, decoded or opened by the library. */
    public val referenceUri: String,
    /** Maximum accepted response bytes, supplied as a hint and enforced on the actual response. */
    public val maxBytes: Int,
)

/**
 * Explicit application resolution. Null means missing; an empty array is a present empty resource.
 *
 * Keep returned bytes stable during library capture. The library makes an owned bounded copy on its
 * worker; later mutations cannot change verified content. The callback owns its own I/O and
 * allocation policy and should respect the hint. There is no default fetcher or automatic retry.
 * Cancellation propagates, and native/application exception messages are never retained.
 */
public fun interface XmlDetachedResourceResolver {
    /** Supplies stable borrowed bytes for this one authenticated request, or null when missing. */
    public suspend fun resolve(request: XmlDetachedResourceRequest): ByteArray?
}
