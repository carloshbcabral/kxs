package kotlinxmlsigner.verification

import java.security.Security
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator

internal object TimestampResponseLifecycle {
    suspend fun inputOwnership(vector: TimestampResponseVector): Unit {
        val encoded = responseBytes(vector.encodedBase64)
        val certificate = TimestampResponseCertificates.signer()
        val certificates = mutableListOf(certificate)
        val policies = mutableSetOf("1.2.3.4")
        val hasMutation = AtomicBoolean()
        val worker =
            ResponseProbeWorker(
                onDispatch = {
                    encoded.fill(0)
                    certificate.fill(0)
                    certificates.clear()
                    policies.clear()
                    hasMutation.set(true)
                },
            )
        val actual =
            TimestampResponseAuthenticator(workerDispatcher = worker)
                .authenticate(
                    encodedResponse = encoded,
                    expectedRequest = timestampModel(vector.request),
                    signerCertificates = certificates,
                    acceptedPolicies = policies,
                )
        check(hasMutation.get()) { "Response ownership boundary was not exercised." }
        responseAssertAuth(actual, vector)
    }

    suspend fun outputOwnership(vector: TimestampResponseVector): Unit {
        val actual = responseAuthenticate(vector)
        check(actual is AuthenticatedTimestampResponse)
        actual.responseDer.fill(0)
        actual.tokenDer.fill(0)
        actual.tstInfoDer.fill(0)
        actual.signerCertificateDer.fill(0)
        actual.digest.fill(0)
        checkNotNull(actual.nonce).fill(0)
        actual.serialNumberMagnitude.fill(0)
        responseAssertAuth(actual, vector)
        responseAssertAuth(responseAuthenticate(vector), vector)
    }

    suspend fun workerConcurrency(
        first: TimestampResponseVector,
        second: TimestampResponseVector,
    ): Unit = coroutineScope {
        val providers = Security.getProviders().toList()
        val worker = ResponseProbeWorker()
        val authenticator = TimestampResponseAuthenticator(workerDispatcher = worker)
        val firstResult = async {
            authenticator.authenticate(
                encodedResponse = responseBytes(first.encodedBase64),
                expectedRequest = timestampModel(first.request),
                signerCertificates = listOf(TimestampResponseCertificates.signer()),
                acceptedPolicies = first.acceptedPolicies,
            )
        }
        val secondResult = async {
            authenticator.authenticate(
                encodedResponse = responseBytes(second.encodedBase64),
                expectedRequest = timestampModel(second.request),
                signerCertificates = listOf(TimestampResponseCertificates.signer()),
                acceptedPolicies = second.acceptedPolicies,
            )
        }
        responseAssertAuth(firstResult.await(), first)
        responseAssertAuth(secondResult.await(), second)
        check(worker.calls >= 2) { "Response operations ignored the supplied worker." }
        val currentProviders = Security.getProviders()
        check(
            currentProviders.size == providers.size &&
                providers.indices.all { currentProviders[it] === providers[it] },
        ) {
            "Response authentication changed the provider registry."
        }
    }

    suspend fun preCancellation(vector: TimestampResponseVector): Unit = coroutineScope {
        val hasStarted = AtomicBoolean()
        val hasOutput = AtomicBoolean()
        val operation = async {
            currentCoroutineContext().job.cancel()
            hasStarted.set(true)
            responseAuthenticate(vector)
            hasOutput.set(true)
        }
        operation.join()
        check(hasStarted.get() && operation.isCancelled && !hasOutput.get()) {
            "Response authentication did not propagate pre-cancellation."
        }
    }

    suspend fun workerCancellation(vector: TimestampResponseVector): Unit = coroutineScope {
        val hasReachedWorker = AtomicBoolean()
        val hasOutput = AtomicBoolean()
        val operation = async {
            val operationJob = currentCoroutineContext().job
            val worker =
                ResponseProbeWorker(
                    onDispatch = {
                        hasReachedWorker.set(true)
                        operationJob.cancel()
                    },
                )
            TimestampResponseAuthenticator(workerDispatcher = worker)
                .authenticate(
                    encodedResponse = responseBytes(vector.encodedBase64),
                    expectedRequest = timestampModel(vector.request),
                    signerCertificates = listOf(TimestampResponseCertificates.signer()),
                    acceptedPolicies = vector.acceptedPolicies,
                )
            hasOutput.set(true)
        }
        operation.join()
        check(hasReachedWorker.get() && operation.isCancelled && !hasOutput.get()) {
            "Response worker boundary did not propagate cancellation."
        }
    }
}

internal class ResponseProbeWorker(
    private val delegate: CoroutineDispatcher = Dispatchers.Default,
    private val onDispatch: (() -> Unit)? = null,
) : CoroutineDispatcher() {
    private val counter: AtomicInteger = AtomicInteger()

    val calls: Int
        get() = counter.get()

    override fun dispatch(context: CoroutineContext, block: Runnable): Unit {
        counter.incrementAndGet()
        onDispatch?.invoke()
        delegate.dispatch(context, block)
    }
}
