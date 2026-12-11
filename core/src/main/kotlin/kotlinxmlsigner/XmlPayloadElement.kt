package kotlinxmlsigner

import java.time.Instant
import kotlinxmlsigner.internal.c14n.CanonicalProjectedElement
import kotlinxmlsigner.internal.payload.PayloadReadContext
import kotlinxmlsigner.internal.saml.SamlMetadataEntitySelection

/**
 * Owned immutable canonical projection; source position is observed metadata, not signed ancestry.
 *
 * Potentially large reads run on the borrowed worker dispatcher with a fresh bounded query budget.
 * The instance retains neither a collector/cache nor a parser, native crypto object or mutable DOM.
 */
public class XmlPayloadElement
internal constructor(
    private val readContext: PayloadReadContext,
    private val projection: CanonicalProjectedElement,
    /** Same-snapshot observed location, calculated under the issuing operation/query's budget. */
    public val observedLocation: XmlElementLocation,
) : XmlPayloadContent {
    /** Exact expanded name actually emitted for this element. */
    public val name: XmlExpandedName =
        XmlExpandedName(
            namespaceUri = projection.name.namespaceUri,
            localName = projection.name.localName,
        )

    /** Actual emitted element-name prefix; it does not authenticate unused source declarations. */
    public val prefix: String = projection.name.prefix

    /** Returns owned unmodifiable attributes in actual canonical emission order. */
    public suspend fun attributes(): List<XmlCanonicalAttribute> = readContext.read { work ->
        readContext.attributes(projection.attributes, work)
    }

    /**
     * Returns ordered visible content, hiding/coalescing comments according to the payload policy.
     */
    public suspend fun content(): List<XmlPayloadContent> = readContext.read { work ->
        readContext.content(projection.children, work)
    }

    /**
     * Returns the real output binding, or null when absent; never consults the original axis.
     * Interpreting QName-valued strings additionally requires a declared binding requirement that
     * matched both this output context and the same-snapshot source binding during admission.
     */
    public suspend fun canonicalNamespace(prefix: String): XmlCanonicalNamespace? =
        readContext.read { work ->
            readContext.namespace(projection.namespaces, prefix, work)
        }

    /** Returns owned unmodifiable real output bindings, including explicitly identified seeds. */
    public suspend fun canonicalNamespaces(): List<XmlCanonicalNamespace> =
        readContext.read { work ->
            readContext.namespaces(projection.namespaces, work)
        }

    /**
     * Returns actual emitted ancestor XML context, not recomputed URI or original source context.
     */
    public suspend fun enclosingXmlContext(): XmlCanonicalXmlContext? = readContext.read { work ->
        readContext.xmlContext(projection.enclosingXmlContext, work)
    }

    internal suspend fun selectMetadataEntity(
        entityId: String,
        at: Instant,
    ): XmlSamlMetadataEntitySelection = readContext.read { work ->
        SamlMetadataEntitySelection(readContext, work)
            .select(
                covering = projection,
                location = observedLocation,
                entityId = entityId,
                at = at,
            )
    }
}

/**
 * Admitted complete payload. Only the library factory may issue it after all verification, digest,
 * exact location, comment, namespace and owning-Signature coverage gates have passed.
 */
public class XmlProtectedPayload
internal constructor(
    /** Root of the admitted canonical projection from the same snapshot and chosen Reference. */
    public val root: XmlPayloadElement,
    /** One direct Reference index; no union of partial or differently canonicalized witnesses. */
    public val referenceIndex: Int,
    /** Actual Reference canonicalization method, distinct from SignedInfo's method. */
    public val canonicalization: XmlSignatureCanonicalization,
) {
    init {
        require(referenceIndex >= 0) { "Payload witness index must be non-negative." }
    }
}
