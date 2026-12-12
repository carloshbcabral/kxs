package kotlinxmlsigner.internal.creation

import java.security.InvalidKeyException
import java.security.NoSuchAlgorithmException
import java.security.PrivateKey
import java.security.ProviderException
import java.security.PublicKey
import java.security.SignatureException
import java.security.spec.InvalidParameterSpecException
import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.internal.signature.SignatureEcdsaFormat
import kotlinxmlsigner.internal.signature.SignatureKeyParameters
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signature.newJcaSignature
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signature.rethrowProviderAbort

internal typealias JcaCreationBudget = CreationCanonicalBudget<PublicKey>

/** Borrows an opaque private-key handle; JCA owns every cryptographic operation. */
internal class CreationJca(
    private val policy: SignatureRsaPolicy,
    private val method: SignatureMethod,
    private val maximumSignatureBytes: Int,
    private val maximumSignatureLexicalCharacters: Int,
    private val checkpoint: () -> Unit,
) {
    fun sign(privateKey: PrivateKey, publicKey: PublicKey, canonical: ByteArray): ByteArray {
        checkpoint()
        val expectedWidth = signatureWidth(publicKey)
        val shape = providerCall { SignatureKeyParameters.read(publicKey, method, policy) }
        return providerCall {
            val signer = method.newJcaSignature()
            checkpoint()
            signer.initSign(privateKey)
            checkpoint()
            signer.update(canonical)
            checkpoint()
            val native = signer.sign()
            checkpoint()
            val result =
                shape.curve?.let { SignatureEcdsaFormat.forCreation(native, it, checkpoint) }
                    ?: native
            if (result.size != expectedWidth) {
                rejectSignature(SignatureRejection.SIGNATURE_WIDTH)
            }
            result
        }
    }

    /** Admits a bounded callback result before it can enter the serialized signature. */
    fun importSignature(native: ByteArray, publicKey: PublicKey, expectedWidth: Int): ByteArray =
        providerCall {
            checkpoint()
            val shape = SignatureKeyParameters.read(publicKey, method, policy)
            val curve = shape.curve
            if (shape.width != expectedWidth) {
                rejectSignature(SignatureRejection.KEY_UNUSABLE)
            }
            if (curve != null) {
                SignatureEcdsaFormat.forCreation(native, curve, checkpoint)
            } else {
                if (native.size != expectedWidth) {
                    rejectSignature(SignatureRejection.SIGNATURE_WIDTH)
                }
                native.copyOf()
            }
        }

    fun signatureWidth(key: PublicKey): Int {
        val width = providerCall { SignatureKeyParameters.read(key, method, policy).width }.toLong()
        if (width > maximumSignatureBytes) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        val lexicalWidth =
            ((width + DECODED_BLOCK_BYTES - 1) / DECODED_BLOCK_BYTES) * ENCODED_BLOCK_CHARACTERS
        if (lexicalWidth > maximumSignatureLexicalCharacters) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        checkpoint()
        return width.toInt()
    }

    // Caller keys and JCA implementations may throw unchecked failures. This boundary contains
    // only key metadata, JCA calls and cancellation checks. Revisit if any XML work is added.
    @Suppress("TooGenericExceptionCaught")
    private fun <T> providerCall(action: () -> T): T =
        try {
            action()
        } catch (failure: NoSuchAlgorithmException) {
            rejectProvider(failure, SignatureRejection.ALGORITHM_UNAVAILABLE)
        } catch (failure: InvalidKeyException) {
            rejectProvider(failure, SignatureRejection.KEY_UNUSABLE)
        } catch (failure: InvalidParameterSpecException) {
            rejectProvider(failure, SignatureRejection.ALGORITHM_UNAVAILABLE)
        } catch (failure: SignatureException) {
            rejectProvider(failure, SignatureRejection.PROVIDER_FAILURE)
        } catch (failure: ProviderException) {
            rejectProvider(failure, SignatureRejection.PROVIDER_FAILURE)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: SignatureOperationException) {
            throw failure
        } catch (failure: RuntimeException) {
            rejectProvider(failure, SignatureRejection.PROVIDER_FAILURE)
        }

    private fun rejectProvider(failure: Throwable, reason: SignatureRejection): Nothing {
        rethrowProviderAbort(failure)
        rejectSignature(reason)
    }

    private companion object {
        const val DECODED_BLOCK_BYTES: Long = 3
        const val ENCODED_BLOCK_CHARACTERS: Long = 4
    }
}
