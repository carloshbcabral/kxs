package kotlinxmlsigner

import kotlin.time.Instant

/** Outcome of applying the receiver's clock policy to an authenticated SOAP Timestamp. */
public sealed interface XmlSoapTimestampFreshness {
    /** Exact Body and the UTC instants admitted by the indicated receiver-time check. */
    public class Fresh
    internal constructor(
        /** The exact verified SOAP Body admitted by the policy. */
        public val body: XmlProtectedPayload,
        /** The signed creation instant expressed in UTC. */
        public val createdAt: Instant,
        /** The signed expiration when supplied. */
        public val expiresAt: Instant?,
        /** The trusted receiver time supplied for this evaluation. */
        public val evaluatedAt: Instant,
    ) : XmlSoapTimestampFreshness

    /** Stable policy rejection without a Body or unauthenticated timestamp values. */
    public enum class Rejected : XmlSoapTimestampFreshness {
        /** The signature verifier did not admit the SOAP Body. */
        BODY_NOT_AUTHENTICATED,
        /** The signature verifier did not admit a Timestamp alongside the Body. */
        TIMESTAMP_NOT_AUTHENTICATED,
        /** Bounded inspection of the authenticated Timestamp failed. */
        TIMESTAMP_READ_REJECTED,
        /** The Timestamp contains an unrecognized structure or time representation. */
        UNSUPPORTED_TIMESTAMP_CONTENT,
        /** The policy needs a signed creation instant to enforce its maximum age. */
        CREATION_REQUIRED,
        /** The receiver requires an expiration and the Timestamp did not specify it. */
        EXPIRATION_REQUIRED,
        /** The expiration precedes or equals creation. */
        INVALID_TIME_ORDER,
        /** Creation is later than the receiver time plus the clock tolerance. */
        CREATED_IN_FUTURE,
        /** The elapsed age exceeds the maximum permitted by the receiver. */
        MAXIMUM_AGE_EXCEEDED,
        /** The receiver time has reached the signed expiration plus the clock tolerance. */
        EXPIRED,
    }
}
