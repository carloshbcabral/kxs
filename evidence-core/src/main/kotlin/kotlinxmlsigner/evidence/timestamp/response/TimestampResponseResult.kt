package kotlinxmlsigner.evidence.timestamp.response

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm

/** Detached response outcomes; parsing/status handling is distinct from token authentication. */
public sealed interface TimestampResponseResult {
    /** Recognized status; granting does not establish evidence trust. */
    public val status: TimestampResponseStatus

    /** Caller-owned original complete response DER, unchanged. */
    public val responseDer: ByteArray
}

/** Bounded remote status without a token. Messages remain unauthenticated and untrusted. */
public class TimestampRemoteResponse internal constructor(private val payload: RemotePayload) :
    TimestampResponseResult {
    override val status: TimestampResponseStatus
        get() = payload.status

    override val responseDer: ByteArray
        get() = payload.response.copyOf()

    /** Bounded remote strings; returning them does not endorse their contents. */
    public val statusMessages: List<String>
        get() = payload.messages.toList()

    /** Recognized remote failure flags; no local trust conclusion follows. */
    public val failureInfo: Set<TimestampFailureInfo>
        get() = payload.failures.toSet()
}

/**
 * An authenticated and request-bound token from an **untrusted** certificate candidate.
 *
 * The CMS signature, content digest, ESS certificate binding, TSA purpose and request correlation
 * passed. No path, revocation, timeliness, trusted-clock, legal or advanced-profile conclusion is
 * made. Embedded certificates are never promoted to trust anchors. Every byte-array getter returns
 * a detached caller-owned copy; original signed evidence is preserved.
 */
public class AuthenticatedTimestampResponse
internal constructor(private val payload: AuthenticatedPayload) : TimestampResponseResult {
    override val status: TimestampResponseStatus
        get() = payload.status

    override val responseDer: ByteArray
        get() = payload.evidence.response.copyOf()

    /** Complete authenticated CMS token DER. */
    public val tokenDer: ByteArray
        get() = payload.evidence.token.copyOf()

    /** Exact authenticated TSTInfo content DER. */
    public val tstInfoDer: ByteArray
        get() = payload.evidence.tstInfo.copyOf()

    /** Exact ESS-bound signer certificate DER; this certificate is not trusted. */
    public val signerCertificateDer: ByteArray
        get() = payload.evidence.certificate.copyOf()

    /** Message-imprint algorithm, which may differ from the CMS digest. */
    public val algorithm: TimestampDigestAlgorithm
        get() = payload.info.imprint.algorithm

    /** Authenticated opaque message imprint. */
    public val digest: ByteArray
        get() = payload.info.imprint.digest.copyOf()

    /** Authenticated and explicitly requested/accepted policy. */
    public val policy: String
        get() = payload.info.policy

    /** Authenticated unsigned nonce magnitude, or null; matching alone proves no freshness. */
    public val nonce: ByteArray?
        get() = payload.info.optional.nonce?.run { magnitude.copyOf() }

    /** Exact native-decoded serial magnitude without truncation or Java BigInteger exposure. */
    public val serialNumberMagnitude: ByteArray
        get() = payload.info.serial.magnitude.copyOf()

    /** Whether the native serial INTEGER was negative; no unsigned restriction is invented. */
    public val isSerialNumberNegative: Boolean
        get() = payload.info.serial.isNegative

    /** Exact native time assertion plus its explicitly lossy Instant projection. */
    public val generationTime: TimestampGenerationTime
        get() = payload.info.time

    /** Optional authenticated accuracy assertion. */
    public val accuracy: TimestampAccuracy?
        get() = payload.info.accuracy

    /** TSA ordering assertion, not a verified global chronological ordering. */
    public val isOrderingAsserted: Boolean
        get() = payload.info.optional.isOrdered

    /** Authenticated noncritical extension values whose semantics remain explicitly unassessed. */
    public val unassessedExtensions: List<TimestampUnassessedExtension>
        get() = payload.info.optional.extensions.toList()

    /** Certification paths are not validated by this increment. */
    public val pathAssessment: TimestampAssessment
        get() = TimestampAssessment.NOT_ASSESSED

    /** Revocation is not validated by this increment. */
    public val revocationAssessment: TimestampAssessment
        get() = TimestampAssessment.NOT_ASSESSED

    /** Timeliness and trusted-time acceptance are not validated by this increment. */
    public val timeAssessment: TimestampAssessment
        get() = TimestampAssessment.NOT_ASSESSED
}

internal data class RemotePayload(
    val status: TimestampResponseStatus,
    val messages: List<String>,
    val failures: Set<TimestampFailureInfo>,
    val response: ByteArray,
)

internal data class ResponseEvidence(
    val response: ByteArray,
    val token: ByteArray,
    val tstInfo: ByteArray,
    val certificate: ByteArray,
)

internal data class AuthenticatedPayload(
    val status: TimestampResponseStatus,
    val info: ParsedTstInfo,
    val evidence: ResponseEvidence,
)

/**
 * Authentication of a CMS token bound to supplied canonical bytes and an explicit policy.
 *
 * Trust anchors, paths, freshness and the claimed generation time are evaluated separately.
 */
public class AuthenticatedEmbeddedTimestamp
internal constructor(
    private val token: ByteArray,
    private val info: ParsedTstInfo,
    private val certificate: ByteArray,
) {
    /** Exact authenticated CMS token DER, returned as a detached copy. */
    public val tokenDer: ByteArray
        get() = token.copyOf()

    /** Exact authenticated signer-certificate DER, returned as a detached copy. */
    public val signerCertificateDer: ByteArray
        get() = certificate.copyOf()

    /** Exact authenticated time assertion, with its nanosecond projection. */
    public val generationTime: TimestampGenerationTime
        get() = info.time

    /** Optional accuracy assertion from the authenticated TSTInfo. */
    public val accuracy: TimestampAccuracy?
        get() = info.accuracy

    /** One admitted message-imprint algorithm from the authenticated content. */
    public val algorithm: TimestampDigestAlgorithm
        get() = info.imprint.algorithm

    /** Recognized timestamp policy identifier. */
    public val policy: String
        get() = info.policy
}
