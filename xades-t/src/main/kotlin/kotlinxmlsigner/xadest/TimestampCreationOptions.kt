package kotlinxmlsigner.xadest

import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.XmlTimestampLimits
import kotlinxmlsigner.evidence.timestamp.TimestampRequestLimits
import kotlinxmlsigner.evidence.timestamp.response.TimestampPolicySelection
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseLimits
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

private const val MAXIMUM_WIRE_NODES: Int = 8_192
private const val MAXIMUM_CANDIDATE_CERTIFICATE_BYTES: Int = 131_072

/** Limits for the request, response and XML phases of one timestamp operation. */
public class TimestampCreationLimits(
    /** Input, structural work, canonicalization and output ceilings for the XML. */
    public val xml: XmlTimestampLimits = XmlTimestampLimits(),
    /** Wire encoding ceilings for the RFC 3161 request. */
    public val request: TimestampRequestLimits = TimestampRequestLimits(),
    /** Per-response ASN.1, certificate and wire-byte ceilings. */
    public val response: TimestampResponseLimits = TimestampResponseLimits(),
    /** Cumulative node allowance for response and embedded-token authentication. */
    public val maximumWireNodes: Int = MAXIMUM_WIRE_NODES,
    /** Cumulative candidate-certificate bytes across the two authentications. */
    public val maximumCandidateCertificateBytes: Int = MAXIMUM_CANDIDATE_CERTIFICATE_BYTES,
) {
    init {
        require(maximumWireNodes in 0..MAXIMUM_WIRE_NODES)
        require(maximumCandidateCertificateBytes in 0..MAXIMUM_CANDIDATE_CERTIFICATE_BYTES)
    }

    internal fun openVerificationSession(
        dispatcher: CoroutineDispatcher,
    ): TimestampResponseAuthenticator =
        TimestampResponseAuthenticator.forVerificationSession(
            maximumWireNodes = maximumWireNodes,
            maximumCandidateCertificateBytes = maximumCandidateCertificateBytes,
            limits = response,
            workerDispatcher = dispatcher,
        )
}

/**
 * Options for timestamping an already signed XAdES document.
 *
 * @property policy requested policy and policies accepted for both authentications.
 * @property requestCertificate requests inclusion of the CMS signer certificate.
 * @param signerCertificates bounded untrusted certificate candidates, copied at construction.
 * @property limits phase-specific and cumulative ceilings for one operation.
 */
public class TimestampCreationOptions(
    /** Requested policy and policies accepted for both authentications. */
    public val policy: TimestampPolicySelection,
    /** Whether the TSA must embed the selected signer certificate within CMS SignedData. */
    // Keep the established certReq getter and named argument used by existing consumers.
    @Suppress("BooleanPropertyNaming") public val requestCertificate: Boolean = true,
    signerCertificates: List<ByteArray> = emptyList(),
    /** Phase-specific and cumulative ceilings for one operation. */
    public val limits: TimestampCreationLimits,
) {
    internal val candidates: List<ByteArray>

    /** XML ceilings retained as a direct accessor for existing consumers. */
    public val xmlLimits: XmlTimestampLimits
        get() = limits.xml

    /** Request ceilings retained as a direct accessor for existing consumers. */
    public val requestLimits: TimestampRequestLimits
        get() = limits.request

    /** Response ceilings retained as a direct accessor for existing consumers. */
    public val responseLimits: TimestampResponseLimits
        get() = limits.response

    /** Cumulative wire-node allowance retained as a direct accessor. */
    public val maximumWireNodes: Int
        get() = limits.maximumWireNodes

    /** Cumulative certificate-byte allowance retained as a direct accessor. */
    public val maximumCandidateCertificateBytes: Int
        get() = limits.maximumCandidateCertificateBytes

    init {
        val certificateLimits = limits.response.certificates
        if (signerCertificates.size > certificateLimits.maxCertificates) rejectCandidates()
        val result = ArrayList<ByteArray>()
        var remaining = certificateLimits.maxTotalCertificateBytes
        for (certificate in signerCertificates) {
            if (
                result.size >= certificateLimits.maxCertificates ||
                    certificate.size > certificateLimits.maxCertificateBytes ||
                    certificate.size > remaining
            ) {
                rejectCandidates()
            }
            remaining -= certificate.size
            result.add(certificate.copyOf())
        }
        candidates = result
    }

    /** Creates request options with the default limits. */
    public constructor(
        policy: TimestampPolicySelection,
        requestCertificate: Boolean = true,
        signerCertificates: List<ByteArray> = emptyList(),
    ) : this(
        policy = policy,
        requestCertificate = requestCertificate,
        signerCertificates = signerCertificates,
        limits = TimestampCreationLimits(),
    )

    /** Creates request options with individually configured limits for existing callers. */
    // private.4 host and Android consumers already use this JVM constructor and default bridge.
    @Suppress("LongParameterList")
    public constructor(
        policy: TimestampPolicySelection,
        requestCertificate: Boolean = true,
        signerCertificates: List<ByteArray> = emptyList(),
        xmlLimits: XmlTimestampLimits = XmlTimestampLimits(),
        requestLimits: TimestampRequestLimits = TimestampRequestLimits(),
        responseLimits: TimestampResponseLimits = TimestampResponseLimits(),
        maximumWireNodes: Int = MAXIMUM_WIRE_NODES,
        maximumCandidateCertificateBytes: Int = MAXIMUM_CANDIDATE_CERTIFICATE_BYTES,
    ) : this(
        policy = policy,
        requestCertificate = requestCertificate,
        signerCertificates = signerCertificates,
        limits =
            TimestampCreationLimits(
                xml = xmlLimits,
                request = requestLimits,
                response = responseLimits,
                maximumWireNodes = maximumWireNodes,
                maximumCandidateCertificateBytes = maximumCandidateCertificateBytes,
            ),
    )

    private fun rejectCandidates(): Nothing =
        throw TimestampResponseException(TimestampResponseRejection.CERTIFICATE_LIMIT)
}
