package kotlinxmlsigner.internal.signatureapi

import java.security.PublicKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto

/** Bind the Android key type here. Create fresh crypto only when the snapshot is ready. */
internal fun jcaSignatureVerification(
    options: SignatureVerificationOptions,
    workerDispatcher: CoroutineDispatcher,
    checkpoint: () -> Unit,
): SignatureVerificationOperation<PublicKey> =
    SignatureVerificationOperation(options, workerDispatcher, checkpoint) {
        JcaSignatureCrypto(options.rsa, checkpoint)
    }
