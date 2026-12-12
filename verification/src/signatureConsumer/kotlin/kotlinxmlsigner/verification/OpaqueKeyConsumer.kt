package kotlinxmlsigner.verification

import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.internal.signature.VerificationOperations
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOperation
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationSelection
import kotlinxmlsigner.internal.signatureapi.TimestampDiscovery

/** Compile both worker paths with a key that has no platform key supertype. */
internal class OpaqueKeyConsumer(
    options: SignatureVerificationOptions,
    dispatcher: CoroutineDispatcher,
    checkpoint: () -> Unit,
    createCrypto: () -> VerificationOperations<Key>,
) {
    class Key

    private val operation =
        SignatureVerificationOperation(
            options = options,
            workerDispatcher = dispatcher,
            checkpoint = checkpoint,
            createCrypto = createCrypto,
        )

    suspend fun verify(
        xml: String,
        key: Key,
        requirement: XmlPayloadRequirement,
        selection: SignatureVerificationSelection,
    ) =
        operation.verify(
            xml = xml,
            key = key,
            requirement = requirement,
            selection = selection,
            timestampDiscovery = TimestampDiscovery.NONE,
        )

    suspend fun snapshot(
        xml: String,
        key: Key,
        requirement: XmlPayloadRequirement,
        selection: SignatureVerificationSelection,
    ) =
        operation.verifySnapshot(
            xml = xml,
            key = key,
            requirement = requirement,
            selection = selection,
        )
}
