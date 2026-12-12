package kotlinxmlsigner

import kotlin.time.Instant
import kotlinxmlsigner.internal.collections.snapshotList

/** Selected routing and identity fields read from the verified direct ebMS UserMessage. */
public class XmlAs4UserMessageMetadata
internal constructor(
    /** Message identity and creation metadata. */
    public val message: XmlAs4MessageIdentity,
    /** Originating party declarations. */
    public val from: XmlAs4Party,
    /** Destination party declarations. */
    public val to: XmlAs4Party,
    /** Collaboration and dispatch declarations. */
    public val collaboration: XmlAs4Collaboration,
    /** Explicit Message Partition Channel URI, or null when omitted. */
    public val messagePartitionChannel: String?,
)

/** Authenticated ebMS identity claims. Uniqueness and freshness are application obligations. */
public class XmlAs4MessageIdentity
internal constructor(
    /** MessageId in its canonical value. */
    public val messageId: String,
    /** The UTC creation time claimed by the sender. An omitted time zone also denotes UTC. */
    public val timestamp: Instant,
    /** A related MessageId when declared. */
    public val refToMessageId: String?,
)

/** Authenticated party declarations with application-specific authorization semantics. */
public class XmlAs4Party
internal constructor(
    partyIds: List<XmlAs4PartyId>,
    /** Claimed party role. */
    public val role: String,
) {
    /** Ordered party identifiers. The application evaluates their relationship to the signer. */
    public val partyIds: List<XmlAs4PartyId> = snapshotList(partyIds)
}

/** An authenticated PartyId and optional type. */
public class XmlAs4PartyId
internal constructor(
    /** Canonical identifier text. */
    public val value: String,
    /** Explicit identifier type, or null when URI form is used. */
    public val type: String?,
)

/** Authenticated collaboration fields for application-level policy checks. */
public class XmlAs4Collaboration
internal constructor(
    /** Claimed Service. */
    public val service: String,
    /** Explicit Service type when declared. */
    public val serviceType: String?,
    /** Claimed operation within the Service. */
    public val action: String,
    /** Claimed conversation identifier. */
    public val conversationId: String,
    /** Explicit agreement reference when declared. */
    public val agreementRef: String?,
)
