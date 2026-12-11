package kotlinxmlsigner.evidence.timestamp.response

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.evidence.timestamp.TimestampRequest

/**
 * Bounded offline CMS authentication and correlation of RFC3161 timestamp responses.
 *
 * Awesn1 supplies native DER/scalar handling; platform JCA supplies SHA2, RSA-PKCS1 and ECDSA
 * primitives. This increment accepts ESSCertIDv2, one signer and the documented closed
 * attribute/key profile. PSS, legacy ESS, unsigned attributes and embedded revocation information
 * are explicitly unsupported. TSA GeneralName correspondence currently supports directoryName. RSA
 * keys are bounded to2048..8192bits with an odd exponent at least3 and at most32bits; EC curves are
 * P256/P384/P521.
 *
 * A successful token remains untrusted: no certification path, certificate validity, revocation,
 * freshness or trusted-time acceptance is assessed. No root, system trust store, transport, global
 * provider, key store or network resolver is installed or used. Native/JCA synchronous calls check
 * cancellation at their boundaries; owned loops also check it. [workerDispatcher] must provide
 * worker execution when invoked from Android Main.
 */
public class TimestampResponseAuthenticator
internal constructor(
    private val limits: TimestampResponseLimits,
    private val workerDispatcher: CoroutineDispatcher,
    private val budget: PairedTimestampBudget?,
) {
    public constructor(
        limits: TimestampResponseLimits = TimestampResponseLimits(),
        workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
    ) : this(limits, workerDispatcher, null)

    /**
     * Authenticates one original response against an immutable expected request.
     *
     * Bounded [encodedResponse], [signerCertificates] and [acceptedPolicies] are snapshotted before
     * worker suspension. Supplied certificates are untrusted candidates, never anchors. Their
     * limits include embedded certificates and duplicate encodings. Policy text is limited
     * to128characters and the accepted set to16entries. If the expected request has no policy, a
     * nonempty explicit accepted set is required. A nonempty set also restricts an explicitly
     * requested policy.
     *
     * Remote statuses return [TimestampRemoteResponse] without authenticating their messages.
     * [AuthenticatedTimestampResponse] confirms CMS/ESS/purpose/correlation only, preserving exact
     * signed evidence. Matching nonce values alone prove no entropy or one-time use.
     *
     * @throws TimestampResponseException on DER/schema/profile/binding/budget rejection.
     * @throws kotlinx.coroutines.CancellationException on caller cancellation.
     */
    public suspend fun authenticate(
        encodedResponse: ByteArray,
        expectedRequest: TimestampRequest,
        signerCertificates: List<ByteArray> = emptyList(),
        acceptedPolicies: Set<String> = emptySet(),
    ): TimestampResponseResult {
        val caller = currentCoroutineContext()
        val snapshot =
            ResponseCapture.capture(
                response = encodedResponse,
                request = expectedRequest,
                inputs = ResponseInputs(signerCertificates, acceptedPolicies),
                settings = ResponseCaptureSettings(limits, budget) { caller.ensureActive() },
            )
        return withContext(workerDispatcher) {
            val worker = coroutineContext
            val operation =
                ResponseOperation(
                    limits = limits,
                    checkpoint = { worker.ensureActive() },
                    budget = budget,
                    certificates = snapshot.certificates,
                    expected = snapshot.expected,
                    policies = snapshot.policies,
                )
            operation.checkpoint()
            ResponseProcessor.authenticate(snapshot, operation).also { operation.checkpoint() }
        }
    }

    /**
     * Authenticates one embedded CMS token against exact [canonicalInput] bytes.
     *
     * The caller supplies the bytes selected by its verified XML operation. The token determines
     * the admitted imprint algorithm. [acceptedPolicies] must be explicit and nonempty.
     * [signerCertificates] supplies certificate candidates. No original request is required for
     * this entry point. Token and canonical inputs are captured before worker dispatch. The
     * canonical input limit is 8 MiB, in addition to the existing CMS and certificate budgets.
     *
     * @throws TimestampResponseException on DER, schema, binding, purpose, or budget rejection.
     * @throws kotlinx.coroutines.CancellationException on caller cancellation.
     */
    public suspend fun authenticateEmbedded(
        tokenDer: ByteArray,
        canonicalInput: ByteArray,
        acceptedPolicies: Set<String>,
        signerCertificates: List<ByteArray> = emptyList(),
    ): AuthenticatedEmbeddedTimestamp =
        EmbeddedTimestampAuthenticator(limits, workerDispatcher, budget)
            .authenticateCanonicalInput(
                tokenDer = tokenDer,
                canonicalInput = canonicalInput,
                signerCertificates = signerCertificates,
                acceptedPolicies = acceptedPolicies,
            )

    /** Factories for explicitly bounded timestamp verification sessions. */
    public companion object {
        /**
         * Creates a fresh authenticator with a cumulative allowance for any calls made on it. A
         * typical attachment verifies a correlated response and then verifies its embedded token.
         * Each call also enforces [limits]. Concurrent calls share the remaining allowance. Work
         * consumed before a failure or cancellation remains charged to this instance. Retaining an
         * instance never retains the input documents or keys.
         */
        public fun forVerificationSession(
            maximumWireNodes: Int = PAIRED_TIMESTAMP_WIRE_NODES,
            maximumCandidateCertificateBytes: Int = PAIRED_TIMESTAMP_CERTIFICATE_BYTES,
            limits: TimestampResponseLimits = TimestampResponseLimits(),
            workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
        ): TimestampResponseAuthenticator =
            TimestampResponseAuthenticator(
                limits,
                workerDispatcher,
                PairedTimestampBudget(
                    maximumNodes = maximumWireNodes,
                    maximumCandidateBytes = maximumCandidateCertificateBytes,
                ),
            )
    }
}
