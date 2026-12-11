package kotlinxmlsigner.xadest

import java.security.MessageDigest
import java.security.SecureRandom
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlTimestampTarget
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesSignatureCreation
import kotlinxmlsigner.XmlXadesVerification
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.TimestampRequest
import kotlinxmlsigner.evidence.timestamp.TimestampRequestCodec
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampPolicySelection
import kotlinxmlsigner.evidence.timestamp.response.TimestampRemoteResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseStatus

private const val NONCE_BYTES: Int = 16

/** Caller-owned transport for one DER request and reply. */
public fun interface TimestampExchange {
    /**
     * Submits a detached copy of [request] and returns the response DER within [maximumReplyBytes].
     * The creator propagates exceptions from the transport and lets the caller manage its lifetime.
     */
    public suspend fun exchange(request: ByteArray, maximumReplyBytes: Int): ByteArray
}

/** Outcome of one timestamp attempt for a verified base signature. */
public sealed interface TimestampCreation {
    /**
     * Reopened XML and its correlated CMS token. Path, revocation and clock trust remain
     * unassessed.
     */
    // The library issues this result after reauthentication. A generated copy would bypass
    // issuance.
    @Suppress("UseDataClass")
    public class Created
    internal constructor(
        /** Reopened XML preserving the verified base and incorporating the timestamp. */
        public val xml: String,
        /** Authenticated response and correlation facts for the incorporated token. */
        public val grant: AuthenticatedTimestampResponse,
        /** Verification of the selected base family, certificate, signed references and payload. */
        public val baseVerification: XmlXadesVerification,
    ) : TimestampCreation

    /** The TSA returned a recognized status without an authenticated token. */
    // Keep the outcome library-issued without a generated copy API.
    @Suppress("UseDataClass")
    public class Remote
    internal constructor(
        /** The observed unauthenticated outer status. */
        public val status: TimestampResponseStatus,
    ) : TimestampCreation
}

/** Creates a signature timestamp on the verified output of the corresponding base creator. */
public class OptionalTimestampCreator
private constructor(
    private val drawNonce: (ByteArray) -> Unit,
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    /** Uses platform randomness and the default worker dispatcher. */
    public constructor() : this(drawNonce = { random.nextBytes(it) })

    /**
     * Timestamps a Classic BES [base] with one [requestedPolicy] and default limits. The caller
     * supplies the exact [signer] DER, required [payload], [ids] and [exchange].
     */
    // This overload is called by existing consumers with the six-argument suspend descriptor.
    @Suppress("LongParameterList")
    public suspend fun createClassicT(
        base: XmlXadesSignatureCreation.Created,
        signer: ByteArray,
        payload: XmlPayloadRequirement,
        ids: XmlSignatureIdPolicy,
        requestedPolicy: String,
        exchange: TimestampExchange,
    ): TimestampCreation =
        createClassicT(
            base = base,
            signer = signer,
            payload = payload,
            ids = ids,
            options = TimestampCreationOptions(TimestampPolicySelection(requestedPolicy)),
            exchange = exchange,
        )

    /**
     * Timestamps a Classic BES [base] under [options] through a single caller-owned [exchange].
     * Verification binds the exact [signer] DER and required [payload] using [ids] before dispatch.
     */
    // Preserve the ordinary six-argument suspend descriptor exercised by the archived consumer.
    @Suppress("LongParameterList")
    public suspend fun createClassicT(
        base: XmlXadesSignatureCreation.Created,
        signer: ByteArray,
        payload: XmlPayloadRequirement,
        ids: XmlSignatureIdPolicy,
        options: TimestampCreationOptions,
        exchange: TimestampExchange,
    ): TimestampCreation =
        create(
            target =
                XmlTimestampTarget.fromCreated(
                    base = base,
                    family = XmlXadesProfile.CLASSIC_BES,
                    signerCertificate = signer,
                    requiredPayload = payload,
                    idPolicy = ids,
                    limits = options.limits.xml,
                ),
            options = options,
            exchange = exchange,
        )

    /**
     * Timestamps a Baseline B-B [base] with one [requestedPolicy] and default limits. The caller
     * supplies the exact [signer] DER, required [payload], [ids] and [exchange].
     */
    // This overload is called by existing consumers with the six-argument suspend descriptor.
    @Suppress("LongParameterList")
    public suspend fun createBaselineBt(
        base: XmlXadesSignatureCreation.Created,
        signer: ByteArray,
        payload: XmlPayloadRequirement,
        ids: XmlSignatureIdPolicy,
        requestedPolicy: String,
        exchange: TimestampExchange,
    ): TimestampCreation =
        createBaselineBt(
            base = base,
            signer = signer,
            payload = payload,
            ids = ids,
            options = TimestampCreationOptions(TimestampPolicySelection(requestedPolicy)),
            exchange = exchange,
        )

    /**
     * Timestamps a Baseline B-B [base] under [options] through a single caller-owned [exchange].
     * Verification binds the exact [signer] DER and required [payload] using [ids] before dispatch.
     */
    // Preserve the ordinary six-argument suspend descriptor exercised by the archived consumer.
    @Suppress("LongParameterList")
    public suspend fun createBaselineBt(
        base: XmlXadesSignatureCreation.Created,
        signer: ByteArray,
        payload: XmlPayloadRequirement,
        ids: XmlSignatureIdPolicy,
        options: TimestampCreationOptions,
        exchange: TimestampExchange,
    ): TimestampCreation =
        create(
            target =
                XmlTimestampTarget.fromCreated(
                    base = base,
                    family = XmlXadesProfile.BASELINE_B_B,
                    signerCertificate = signer,
                    requiredPayload = payload,
                    idPolicy = ids,
                    limits = options.limits.xml,
                ),
            options = options,
            exchange = exchange,
        )

    private suspend fun create(
        target: XmlTimestampTarget,
        options: TimestampCreationOptions,
        exchange: TimestampExchange,
    ): TimestampCreation =
        withContext(workerDispatcher) {
            val nonce = ByteArray(NONCE_BYTES)
            do {
                ensureActive()
                drawNonce(nonce)
                ensureActive()
            } while (nonce.all { it == 0.toByte() })
            val hash = MessageDigest.getInstance("SHA-256").digest(target.canonicalSignatureValue())
            ensureActive()
            val request =
                TimestampRequest(
                    algorithm = TimestampDigestAlgorithm.SHA_256,
                    digest = hash,
                    requestedPolicy = options.policy.requestedPolicy,
                    nonce = nonce,
                    requestCertificate = options.requestCertificate,
                )
            val limits = options.limits
            val codec = TimestampRequestCodec(limits.request, workerDispatcher)
            val der = codec.encode(request)
            ensureActive()
            val incoming = exchange.exchange(der.copyOf(), limits.response.maxResponseBytes)
            ensureActive()
            val auth = limits.openVerificationSession(workerDispatcher)
            val policies = options.policy.acceptedPolicies
            when (
                val grant =
                    auth.authenticate(
                        encodedResponse = incoming,
                        expectedRequest = request,
                        signerCertificates = options.candidates,
                        acceptedPolicies = policies,
                    )
            ) {
                is TimestampRemoteResponse -> {
                    TimestampCreation.Remote(grant.status)
                }

                is AuthenticatedTimestampResponse -> {
                    val attached = target.attachUnassessedToken(grant.tokenDer)
                    val token = attached.unassessedToken()
                    val embedded =
                        auth.authenticateEmbedded(
                            tokenDer = token,
                            canonicalInput = attached.canonicalSignatureValue(),
                            acceptedPolicies = policies,
                            signerCertificates = options.candidates,
                        )
                    check(
                        grant.tokenDer.contentEquals(token) &&
                            grant.signerCertificateDer.contentEquals(embedded.signerCertificateDer),
                    )
                    currentCoroutineContext().ensureActive()
                    TimestampCreation.Created(attached.xml, grant, target.baseVerification)
                }
            }
        }

    /** Holds the randomness source used by the public creator. */
    public companion object {
        private val random: SecureRandom by lazy(::SecureRandom)

        @JvmSynthetic
        internal fun withNonceSourceForTest(
            drawNonce: (ByteArray) -> Unit,
        ): OptionalTimestampCreator = OptionalTimestampCreator(drawNonce = drawNonce)
    }
}
