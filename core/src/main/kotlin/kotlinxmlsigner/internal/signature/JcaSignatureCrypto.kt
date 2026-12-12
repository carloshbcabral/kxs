package kotlinxmlsigner.internal.signature

import java.security.InvalidKeyException
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.security.ProviderException
import java.security.PublicKey
import java.security.Signature
import java.security.SignatureException
import java.security.spec.InvalidParameterSpecException
import kotlin.coroutines.cancellation.CancellationException

/** Creates fresh provider state for either signing or verification. */
internal fun SignatureMethod.newJcaSignature(): Signature {
    val algorithm =
        when (this) {
            SignatureMethod.RSA_SHA256 -> "SHA256withRSA"
            SignatureMethod.ECDSA_SHA256 -> "SHA256withECDSA"
            SignatureMethod.ECDSA_SHA384 -> "SHA384withECDSA"
            SignatureMethod.ECDSA_SHA512 -> "SHA512withECDSA"
        }
    return Signature.getInstance(algorithm)
}

/**
 * SignatureException also covers provider state/processing failures, so it cannot prove a mismatch.
 * Only a completed JCA false result establishes the engine's INVALID signature outcome.
 */
internal fun signatureVerificationFailure(failure: SignatureException): Nothing {
    rethrowProviderAbort(failure)
    rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
}

/** Public Android JCA services with fresh state, default providers and cancellation boundaries. */
internal class JcaSignatureCrypto(
    private val rsaPolicy: SignatureRsaPolicy,
    private val checkpoint: () -> Unit,
) : SignatureCrypto {
    override fun verify(
        key: PublicKey,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean {
        checkpoint()
        val shape = providerCall { SignatureKeyParameters.read(key, method, rsaPolicy) }
        val providerValue = providerSignature(signatureValue, shape)
        checkpoint()
        return providerCall {
            val signature = method.newJcaSignature()
            checkpoint()
            signature.initVerify(key)
            checkpoint()
            signature.update(signedInfo)
            checkpoint()
            // JCA exceptions are processing failures; only the completed boolean is an outcome.
            val isValid =
                try {
                    signature.verify(providerValue)
                } catch (failure: SignatureException) {
                    signatureVerificationFailure(failure)
                }
            checkpoint()
            isValid
        }
    }

    override fun digest(canonicalBytes: ByteArray): ByteArray = providerCall {
        checkpoint()
        val digest = MessageDigest.getInstance("SHA-256")
        checkpoint()
        digest.digest(canonicalBytes).also { checkpoint() }
    }

    private fun providerSignature(value: ByteArray, shape: SignatureKeyShape): ByteArray {
        val curve = shape.curve
        if (curve != null) {
            return SignatureEcdsaFormat.forVerification(value, curve, checkpoint)
        }
        if (shape.width != value.size) {
            rejectSignature(SignatureRejection.SIGNATURE_WIDTH)
        }
        return value
    }

    // JCA services and caller-supplied keys may throw arbitrary unchecked implementation failures.
    // Sanitize only this provider boundary after preserving cancellation/fatal causes. Review this
    // local exception whenever the boundary gains a new operation; do not extend it to XML work.
    @Suppress("TooGenericExceptionCaught")
    private fun <T> providerCall(action: () -> T): T =
        try {
            action()
        } catch (failure: NoSuchAlgorithmException) {
            rejectedProvider(failure, SignatureRejection.ALGORITHM_UNAVAILABLE)
        } catch (failure: InvalidKeyException) {
            rejectedProvider(failure, SignatureRejection.KEY_UNUSABLE)
        } catch (failure: InvalidParameterSpecException) {
            rejectedProvider(failure, SignatureRejection.ALGORITHM_UNAVAILABLE)
        } catch (failure: SignatureException) {
            rejectedProvider(failure, SignatureRejection.PROVIDER_FAILURE)
        } catch (failure: ProviderException) {
            rejectedProvider(failure, SignatureRejection.PROVIDER_FAILURE)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: SignatureOperationException) {
            throw failure
        } catch (failure: RuntimeException) {
            // The boundary contains only JCA calls and the required cancellation checks.
            rejectedProvider(failure, SignatureRejection.PROVIDER_FAILURE)
        }

    private fun rejectedProvider(failure: Throwable, reason: SignatureRejection): Nothing {
        rethrowProviderAbort(failure)
        rejectSignature(reason)
    }
}
