package kotlinxmlsigner.evidence.timestamp.response

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm

/** Expected imprint for a token embedded in a signature, independent of request correlation. */
internal class EmbeddedTimestampImprint(
    val algorithm: TimestampDigestAlgorithm,
    digest: ByteArray,
) {
    init {
        require(digest.size == algorithm.digestLength) { "Timestamp imprint length differs." }
    }

    private val value = digest.copyOf()

    fun copyDigest(): ByteArray = value.copyOf()
}

/** Authenticates one bounded CMS token, imprint and accepted policy. */
internal class EmbeddedTimestampAuthenticator(
    private val limits: TimestampResponseLimits = TimestampResponseLimits(),
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
    private val budget: PairedTimestampBudget? = null,
) {
    suspend fun authenticate(
        tokenDer: ByteArray,
        expectedImprint: EmbeddedTimestampImprint,
        signerCertificates: List<ByteArray>,
        acceptedPolicies: Set<String>,
    ): AuthenticatedEmbeddedTimestamp =
        authenticateToken(tokenDer, signerCertificates, acceptedPolicies) { info, operation ->
            ResponseBinding.checkEmbedded(info, expectedImprint, operation)
        }

    /** Binds authenticated TSTInfo to canonical XML bytes owned by the selected operation. */
    suspend fun authenticateCanonicalInput(
        tokenDer: ByteArray,
        canonicalInput: ByteArray,
        signerCertificates: List<ByteArray>,
        acceptedPolicies: Set<String>,
    ): AuthenticatedEmbeddedTimestamp {
        currentCoroutineContext().ensureActive()
        if (canonicalInput.size > MAXIMUM_CANONICAL_INPUT_BYTES) {
            rejectResponse(TimestampResponseRejection.INPUT_LIMIT)
        }
        val ownedInput = canonicalInput.copyOf()
        return authenticateToken(tokenDer, signerCertificates, acceptedPolicies) { info, operation
            ->
            ResponseBinding.checkEmbeddedCanonicalInput(info, ownedInput, operation)
        }
    }

    private suspend fun authenticateToken(
        tokenDer: ByteArray,
        signerCertificates: List<ByteArray>,
        acceptedPolicies: Set<String>,
        bind: (ParsedTstInfo, ResponseOperation) -> Unit,
    ): AuthenticatedEmbeddedTimestamp {
        val caller = currentCoroutineContext()
        caller.ensureActive()
        if (tokenDer.size > limits.maxTokenBytes) {
            rejectResponse(TimestampResponseRejection.TOKEN_LIMIT)
        }
        val certificates =
            ResponseCapture.certificates(signerCertificates, limits.certificates, budget) {
                caller.ensureActive()
            }
        val policies = ResponseCapture.policies(acceptedPolicies) { caller.ensureActive() }
        val owned = tokenDer.copyOf()
        return withContext(workerDispatcher) {
            val worker = coroutineContext
            val operation =
                ResponseOperation(
                    limits = limits,
                    checkpoint = { worker.ensureActive() },
                    certificates = certificates,
                    budget = budget,
                    expected = null,
                    policies = policies,
                )
            val token =
                ResponseDer.parse(
                    bytes = owned,
                    limits = limits,
                    checkpoint = operation.checkpoint,
                    budget = budget,
                )
            if (!token.derEncoded.contentEquals(owned)) {
                rejectResponse(TimestampResponseRejection.INVALID_DER)
            }
            val (info, _, signer) = ResponseProcessor.authenticateCms(token, operation)
            bind(info, operation)
            worker.ensureActive()
            val detached = info.copy(optional = info.optional.copy(tsa = null))
            AuthenticatedEmbeddedTimestamp(owned, detached, signer.der)
        }
    }

    private companion object {
        const val MAXIMUM_CANONICAL_INPUT_BYTES: Int = 8_388_608
    }
}
