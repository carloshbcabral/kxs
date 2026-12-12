package kotlinxmlsigner

import kotlin.time.Instant
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.internal.c14n.CanonicalProjectedElement
import kotlinxmlsigner.internal.payload.PayloadQueryBudget
import kotlinxmlsigner.internal.payload.PayloadReadContext
import kotlinxmlsigner.internal.saml.SamlMetadataEntitySelection

/** Verification and admission of one directly signed SAML 2.0 metadata descriptor. */
public class XmlSamlMetadataVerification
internal constructor(
    /**
     * Signature, integrity and required-payload outcome. Only its admitted payload is
     * authenticated.
     */
    public val verification: XmlSignatureVerification,
    /**
     * Index in the configured trust list, present only when the descriptor payload was admitted.
     */
    public val trustedKeyIndex: Int?,
) {
    /** Exact admitted descriptor payload, available only after integrity and coverage pass. */
    public val payload: XmlProtectedPayload?
        get() = (verification as? XmlSignatureChecked)?.payload

    init {
        require((trustedKeyIndex != null) == (payload != null)) {
            "A configured key index requires an admitted descriptor payload."
        }
    }

    /**
     * Selects exactly one matching entity from this admitted canonical descriptor.
     *
     * The caller supplies [entityId] and a trusted time [at]. A selected entity must precede every
     * declared validUntil on its covered path. Unsigned ancestor attributes cannot affect the
     * result. Cache duration, role, schema, and feed acceptance remain application policy.
     *
     * @throws XmlPayloadReadException if bounded inspection cannot complete.
     */
    public suspend fun selectEntity(entityId: String, at: Instant): XmlSamlMetadataEntitySelection {
        currentCoroutineContext().ensureActive()
        require(entityId.isNotBlank() && entityId.length <= MAXIMUM_METADATA_ENTITY_ID_LENGTH) {
            "A nonblank bounded entity ID is required."
        }
        val root =
            payload?.root
                ?: return XmlSamlMetadataEntitySelection.Rejected(
                    XmlSamlMetadataEntityRejection.NO_AUTHENTICATED_DESCRIPTOR,
                )
        return root.readProjection(MetadataEntityQuery(entityId, at))
    }
}

private const val MAXIMUM_METADATA_ENTITY_ID_LENGTH = 1_024

private class MetadataEntityQuery(
    private val entityId: String,
    private val at: Instant,
) : PayloadProjectionQuery<XmlSamlMetadataEntitySelection> {
    override fun evaluate(
        context: PayloadReadContext,
        work: PayloadQueryBudget,
        projection: CanonicalProjectedElement,
        location: XmlElementLocation,
    ): XmlSamlMetadataEntitySelection =
        SamlMetadataEntitySelection(context, work)
            .select(covering = projection, location = location, entityId = entityId, at = at)
}
