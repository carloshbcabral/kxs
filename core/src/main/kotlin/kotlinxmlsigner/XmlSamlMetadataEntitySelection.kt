package kotlinxmlsigner

import kotlin.time.Instant

/** A unique entity from an authenticated SAML descriptor, or an admission rejection. */
public sealed interface XmlSamlMetadataEntitySelection {
    /** The selected entity from the exact canonical signature payload. */
    public class Selected
    internal constructor(
        /** Authenticated canonical entity that matched the requested ID. */
        public val entity: XmlPayloadElement,
        /** Observed location of the descriptor whose own signature supplies coverage. */
        public val coveringDescriptor: XmlElementLocation,
        /** How this signature covers the selected entity. */
        public val coverage: XmlSamlMetadataEntityCoverage,
        /** Earliest declared expiry on the covered path, if one was present. */
        public val validUntil: Instant?,
    ) : XmlSamlMetadataEntitySelection

    /** The selection returned no entity. */
    public class Rejected
    internal constructor(
        /** Closed reason for refusing to admit the requested entity. */
        public val reason: XmlSamlMetadataEntityRejection,
    ) : XmlSamlMetadataEntitySelection
}

/** The relationship of the selected entity to the signature that authenticated its content. */
public enum class XmlSamlMetadataEntityCoverage {
    /** A signature whose sole Reference directly covers this entity. */
    DIRECT,

    /** Coverage through the signed canonical view of an ancestor group. */
    INHERITED,
}

/** Reasons for rejecting entity selection. */
public enum class XmlSamlMetadataEntityRejection {
    /** The signature verification operation admitted no descriptor. */
    NO_AUTHENTICATED_DESCRIPTOR,

    /** The authenticated subtree contains no matching entity. */
    NO_MATCH,

    /** More than one covered entity has the requested ID. */
    AMBIGUOUS,

    /** The selected covered ancestry has no unambiguous supported expiry value. */
    INVALID_VALIDITY,

    /** The supplied time is at or past the expiry of a covered descriptor on the path. */
    EXPIRED,
}
