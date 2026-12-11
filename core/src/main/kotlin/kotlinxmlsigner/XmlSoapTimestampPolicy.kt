package kotlinxmlsigner

import java.time.Duration
import java.time.Instant
import kotlinxmlsigner.internal.soap.SoapTimestampReader

/**
 * Receiver-selected limits for the signed SOAP Timestamp. Created is required to enforce maximum
 * age. Clock skew applies to future creation and to signed expiration, while maximum age remains an
 * independent upper bound. Timestamp ordering is checked before applying clock tolerance.
 */
public class XmlSoapTimestampPolicy(
    /** Inclusive upper bound on the elapsed time since signed creation. */
    public val maximumAge: Duration,
    /** Tolerance for future creation and past expiration, independent of maximum age. */
    public val clockSkew: Duration,
    /** Whether a signed expiration is required in addition to the age bound. */
    public val isExpirationRequired: Boolean,
) {
    init {
        require(!maximumAge.isNegative && !maximumAge.isZero) { "Maximum age must be positive." }
        require(!clockSkew.isNegative) { "Clock skew must be non-negative." }
    }

    /**
     * Applies this policy at an explicit instant from the receiver's trusted clock. It uses the
     * authenticated Timestamp from [verification] and exposes the verified Body in
     * [XmlSoapTimestampFreshness.Fresh]. Authorization, trusted clock synchronization and replay
     * tracking remain application duties.
     */
    public suspend fun evaluate(
        verification: XmlSoapSignatureVerification,
        receivedAt: Instant,
    ): XmlSoapTimestampFreshness {
        val body = verification.body
        val timestamp = verification.timestamp
        return when {
            body == null -> XmlSoapTimestampFreshness.Rejected.BODY_NOT_AUTHENTICATED
            timestamp == null -> XmlSoapTimestampFreshness.Rejected.TIMESTAMP_NOT_AUTHENTICATED
            else -> evaluateTimestamp(body = body, timestamp = timestamp, receivedAt = receivedAt)
        }
    }

    private suspend fun evaluateTimestamp(
        body: XmlProtectedPayload,
        timestamp: XmlProtectedPayload,
        receivedAt: Instant,
    ): XmlSoapTimestampFreshness =
        try {
            val readings = SoapTimestampReader.read(timestamp.root)
            when {
                readings == null -> XmlSoapTimestampFreshness.Rejected.UNSUPPORTED_TIMESTAMP_CONTENT
                readings.createdAt == null -> XmlSoapTimestampFreshness.Rejected.CREATION_REQUIRED
                else ->
                    evaluateReadings(
                        body = body,
                        createdAt = readings.createdAt,
                        expiresAt = readings.expiresAt,
                        receivedAt = receivedAt,
                    )
            }
        } catch (_: XmlPayloadReadException) {
            XmlSoapTimestampFreshness.Rejected.TIMESTAMP_READ_REJECTED
        }

    private fun evaluateReadings(
        body: XmlProtectedPayload,
        createdAt: Instant,
        expiresAt: Instant?,
        receivedAt: Instant,
    ): XmlSoapTimestampFreshness {
        val rejection =
            rejectTemporalPolicy(
                createdAt = createdAt,
                expiresAt = expiresAt,
                receivedAt = receivedAt,
            )
        return rejection
            ?: XmlSoapTimestampFreshness.Fresh(
                body = body,
                createdAt = createdAt,
                expiresAt = expiresAt,
                evaluatedAt = receivedAt,
            )
    }

    internal fun rejectTemporalPolicy(
        createdAt: Instant,
        expiresAt: Instant?,
        receivedAt: Instant,
    ): XmlSoapTimestampFreshness.Rejected? =
        when {
            expiresAt == null && isExpirationRequired ->
                XmlSoapTimestampFreshness.Rejected.EXPIRATION_REQUIRED
            expiresAt != null && !expiresAt.isAfter(createdAt) ->
                XmlSoapTimestampFreshness.Rejected.INVALID_TIME_ORDER
            Duration.between(receivedAt, createdAt) > clockSkew ->
                XmlSoapTimestampFreshness.Rejected.CREATED_IN_FUTURE
            Duration.between(createdAt, receivedAt) > maximumAge ->
                XmlSoapTimestampFreshness.Rejected.MAXIMUM_AGE_EXCEEDED
            expiresAt != null && Duration.between(expiresAt, receivedAt) >= clockSkew ->
                XmlSoapTimestampFreshness.Rejected.EXPIRED
            else -> null
        }
}
