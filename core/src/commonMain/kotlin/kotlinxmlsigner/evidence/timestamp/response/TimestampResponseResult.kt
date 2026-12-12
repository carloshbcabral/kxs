package kotlinxmlsigner.evidence.timestamp.response

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm

/** Detached response outcomes; parsing/status handling is distinct from token authentication. */
internal sealed interface TimestampResponseResult {
    /** Recognized status; granting does not establish evidence trust. */
    val status: TimestampResponseStatus

    /** Caller-owned original complete response DER, unchanged. */
    val responseDer: ByteArray
}

/** Bounded remote status without a token. Messages remain unauthenticated and untrusted. */
internal class TimestampRemoteResponse(private val payload: RemotePayload) :
    TimestampResponseResult {
    override val status: TimestampResponseStatus
        get() = payload.status

    override val responseDer: ByteArray
        get() = payload.response.copyOf()

    /** Bounded remote strings; returning them does not endorse their contents. */
    val statusMessages: List<String>
        get() = payload.messages.toList()

    /** Recognized remote failure flags; no local trust conclusion follows. */
    val failureInfo: Set<TimestampFailureInfo>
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
internal class AuthenticatedTimestampResponse(private val payload: AuthenticatedPayload) :
    TimestampResponseResult {
    override val status: TimestampResponseStatus
        get() = payload.status

    override val responseDer: ByteArray
        get() = payload.evidence.response.copyOf()

    /** Complete authenticated CMS token DER. */
    val tokenDer: ByteArray
        get() = payload.evidence.token.copyOf()

    /** Exact authenticated TSTInfo content DER. */
    val tstInfoDer: ByteArray
        get() = payload.evidence.tstInfo.copyOf()

    /** Exact ESS-bound signer certificate DER; this certificate is not trusted. */
    val signerCertificateDer: ByteArray
        get() = payload.evidence.certificate.copyOf()

    /** Message-imprint algorithm, which may differ from the CMS digest. */
    val algorithm: TimestampDigestAlgorithm
        get() = payload.info.imprint.algorithm

    /** Authenticated opaque message imprint. */
    val digest: ByteArray
        get() = payload.info.imprint.digest.copyOf()

    /** Authenticated and explicitly requested/accepted policy. */
    val policy: String
        get() = payload.info.policy

    /** Authenticated unsigned nonce magnitude, or null; matching alone proves no freshness. */
    val nonce: ByteArray?
        get() = payload.info.optional.nonce?.run { magnitude.copyOf() }

    /** Exact native-decoded serial magnitude without truncation or loss of precision. */
    val serialNumberMagnitude: ByteArray
        get() = payload.info.serial.magnitude.copyOf()

    /** Whether the native serial INTEGER was negative; no unsigned restriction is invented. */
    val isSerialNumberNegative: Boolean
        get() = payload.info.serial.isNegative

    /** Exact native time assertion plus its explicitly lossy Instant projection. */
    val generationTime: TimestampGenerationTime
        get() = payload.info.time

    /** Optional authenticated accuracy assertion. */
    val accuracy: TimestampAccuracy?
        get() = payload.info.accuracy

    /** TSA ordering assertion, not a verified global chronological ordering. */
    val isOrderingAsserted: Boolean
        get() = payload.info.optional.isOrdered

    /** Authenticated noncritical extension values whose semantics remain explicitly unassessed. */
    val unassessedExtensions: List<TimestampUnassessedExtension>
        get() = payload.info.optional.extensions.toList()

    /** Certification paths are not validated by this increment. */
    val pathAssessment: TimestampAssessment
        get() = TimestampAssessment.NOT_ASSESSED

    /** Revocation is not validated by this increment. */
    val revocationAssessment: TimestampAssessment
        get() = TimestampAssessment.NOT_ASSESSED

    /** Timeliness and trusted-time acceptance are not validated by this increment. */
    val timeAssessment: TimestampAssessment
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
internal class AuthenticatedEmbeddedTimestamp(
    private val token: ByteArray,
    private val info: ParsedTstInfo,
    private val certificate: ByteArray,
) {
    /** Exact authenticated CMS token DER, returned as a detached copy. */
    val tokenDer: ByteArray
        get() = token.copyOf()

    /** Exact authenticated signer-certificate DER, returned as a detached copy. */
    val signerCertificateDer: ByteArray
        get() = certificate.copyOf()

    /** Exact authenticated time assertion, with its nanosecond projection. */
    val generationTime: TimestampGenerationTime
        get() = info.time

    /** Optional accuracy assertion from the authenticated TSTInfo. */
    val accuracy: TimestampAccuracy?
        get() = info.accuracy

    /** One admitted message-imprint algorithm from the authenticated content. */
    val algorithm: TimestampDigestAlgorithm
        get() = info.imprint.algorithm

    /** Recognized timestamp policy identifier. */
    val policy: String
        get() = info.policy
}
