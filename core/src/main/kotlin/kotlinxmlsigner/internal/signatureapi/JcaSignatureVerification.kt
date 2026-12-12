package kotlinxmlsigner.internal.signatureapi

import java.security.PublicKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.internal.saml.SamlAssertionTrust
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

/** SAML dispatch owns the coroutine context, so bind its checkpoint on each call. */
internal fun jcaSamlVerification(
    options: SignatureVerificationOptions,
    workerDispatcher: CoroutineDispatcher,
): SamlPayloadVerificationOperation<PublicKey> =
    SamlPayloadVerificationOperation(options, workerDispatcher) { checkpoint ->
        JcaSignatureCrypto(options.rsa, checkpoint)
    }

/** Keep the concrete type check on both passes of the bounded copy, even for erased inputs. */
internal fun jcaSamlTrust(keys: List<PublicKey>): SamlAssertionTrust<PublicKey> =
    SamlAssertionTrust(keys, validate = { _: PublicKey -> })
