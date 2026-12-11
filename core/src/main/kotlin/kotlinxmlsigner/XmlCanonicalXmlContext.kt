package kotlinxmlsigner

import kotlinxmlsigner.internal.c14n.CanonicalProjectedXmlContext
import kotlinxmlsigner.internal.payload.PayloadReadContext

/**
 * One actual output-ancestor XML-attribute frame, nearest first. It is not an effective URI
 * resolver.
 *
 * Canonical values/provenance are preserved. xml:id is never exposed as inherited context. A base
 * value belongs to this emitted frame; it is not joined with another frame or resolved externally.
 */
public class XmlCanonicalXmlContext
internal constructor(
    private val readContext: PayloadReadContext,
    private val projection: CanonicalProjectedXmlContext,
    /**
     * Same-snapshot observed source ancestor position; not independently authenticated ancestry.
     */
    public val observedLocation: XmlElementLocation,
) {
    /** Returns emitted XML-namespace attributes except xml:id, in their actual emission order. */
    public suspend fun attributes(): List<XmlCanonicalAttribute> = readContext.read { work ->
        readContext.xmlAttributes(projection.attributes, work)
    }

    /** Returns the next actual output ancestor frame, or null, under a fresh query budget. */
    public suspend fun enclosing(): XmlCanonicalXmlContext? = readContext.read { work ->
        readContext.xmlContext(projection.enclosing, work)
    }
}
