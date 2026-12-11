package kotlinxmlsigner.internal.signature

import java.math.BigInteger
import java.security.ProviderException
import java.security.SignatureException
import java.security.interfaces.RSAPublicKey
import java.util.concurrent.CancellationException

private const val MARKER: String = "synthetic-provider-marker"
private const val REVIEW_RSA_EXPONENT: Long = 65_537L
private const val ALLOWED_CAUSE_NODES: Int = 32
private const val EXCESSIVE_CAUSE_NODES: Int = 33

internal class FailingRsaKey(private val failure: Throwable) : RSAPublicKey {
    override fun getModulus(): BigInteger = throw failure

    override fun getPublicExponent(): BigInteger = BigInteger.valueOf(REVIEW_RSA_EXPONENT)

    override fun getAlgorithm(): String = "RSA"

    override fun getFormat(): String? = null

    override fun getEncoded(): ByteArray? = null
}

private fun expectSame(expected: Throwable, action: () -> Unit) {
    try {
        action()
    } catch (failure: CancellationException) {
        if (failure !== expected) throw failure
        return
    } catch (failure: AssertionError) {
        if (failure !== expected) throw failure
        return
    }
    error("Expected the exact controlled failure instance.")
}

private fun expectFailure(reason: SignatureRejection, action: () -> Unit) {
    try {
        action()
    } catch (failure: SignatureOperationException) {
        check(failure.reason == reason)
        check(failure.message == "XML signature rejected: ${reason.name}.")
        check(failure.cause == null && failure.suppressed.isEmpty())
        return
    }
    error("Expected the bounded safe processing/provider failure.")
}

private fun expectProviderFailure(action: () -> Unit) =
    expectFailure(reason = SignatureRejection.PROVIDER_FAILURE, action = action)

private fun expectProcessingFailure(action: () -> Unit) =
    expectFailure(reason = SignatureRejection.SIGNATURE_PROCESSING_FAILURE, action = action)

private fun outer(failure: Throwable) {
    JcaSignatureCrypto(SignatureRsaPolicy(), checkpoint = {})
        .verify(
            key = FailingRsaKey(failure),
            signedInfo = byteArrayOf(1),
            signatureValue = ByteArray(MODULUS_BYTES),
            method = SignatureMethod.RSA_SHA256,
        )
}

private fun cyclic(): SignatureException {
    val first = IllegalArgumentException("cycle-a")
    val second = IllegalArgumentException("cycle-b")
    first.initCause(second)
    second.initCause(first)
    return SignatureException(MARKER, first)
}

private fun causeChain(nodes: Int): SignatureException {
    require(nodes >= 1)
    var cause: Throwable? = null
    repeat(nodes - 1) { cause = IllegalArgumentException(MARKER, cause) }
    return SignatureException(MARKER, cause)
}

internal fun providerCases(): List<Pair<String, () -> Unit>> =
    listOf(
        "SR005" to
            {
                val failure = CancellationException(MARKER)
                expectSame(failure) { outer(ProviderException(MARKER, failure)) }
            },
        "SR006" to
            {
                val failure = AssertionError(MARKER)
                expectSame(failure) { outer(ProviderException(MARKER, failure)) }
            },
        "SR007" to { expectProviderFailure { outer(ProviderException(MARKER)) } },
        "SR008" to
            {
                expectProcessingFailure { signatureVerificationFailure(SignatureException(MARKER)) }
            },
        "SR009" to
            {
                val failure = CancellationException(MARKER)
                expectSame(failure) {
                    signatureVerificationFailure(SignatureException(MARKER, failure))
                }
            },
        "SR010" to
            {
                val failure = AssertionError(MARKER)
                expectSame(failure) {
                    signatureVerificationFailure(SignatureException(MARKER, failure))
                }
            },
        "SR011" to { expectProviderFailure { signatureVerificationFailure(cyclic()) } },
        "SR012" to
            {
                expectProviderFailure {
                    signatureVerificationFailure(causeChain(EXCESSIVE_CAUSE_NODES))
                }
            },
        "SR016" to { expectProviderFailure { outer(IllegalStateException(MARKER)) } },
        "SR017" to
            {
                expectProcessingFailure {
                    signatureVerificationFailure(causeChain(ALLOWED_CAUSE_NODES))
                }
            },
    )
