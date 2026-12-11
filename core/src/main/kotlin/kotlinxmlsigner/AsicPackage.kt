package kotlinxmlsigner

import java.security.PublicKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.asic.AsicKind
import kotlinxmlsigner.internal.asic.AsicPackageException
import kotlinxmlsigner.internal.asic.AsicPackageSnapshot
import kotlinxmlsigner.internal.asic.AsicPackageVerifier as RuntimeVerifier
import kotlinxmlsigner.internal.asic.AsicVerificationException
import kotlinxmlsigner.internal.asic.AsicVerificationFault

/** Immutable owned snapshot of an application-supplied ASiC archive. */
public class AsicPackage
internal constructor(
    private val snapshot: AsicPackageSnapshot,
    private val archiveName: String,
    private val verification: RuntimeVerifier,
    private val keyAssignmentLimit: Int,
    private val dispatcher: CoroutineDispatcher,
) {
    /** Container form admitted at opening. */
    public val kind: AsicPackageKind =
        when (snapshot.kind) {
            AsicKind.SIMPLE -> AsicPackageKind.SIMPLE
            AsicKind.EXTENDED -> AsicPackageKind.EXTENDED
        }

    /** Exact payload paths in archive order. These names are available before verification. */
    public fun payloadNames(): List<String> = snapshot.payloadNames()

    /** Exact signature document paths in archive order. */
    public fun signatureDocumentNames(): List<String> = snapshot.signatureDocumentNames()

    /**
     * Checks all signatures with the same independently supplied [key] on the worker dispatcher.
     * Keep the key stable until the call returns. Cancellation discards the incomplete call.
     */
    public suspend fun verify(
        key: PublicKey,
        mode: AsicVerificationMode = AsicVerificationMode.GENERAL,
    ): AsicPackageVerification = withContext(dispatcher) { verifyWithLookup(mode) { _, _ -> key } }

    /**
     * Checks each signature with the caller-configured key for its exact location. An absent key
     * produces a typed result for that signature. Key selection uses only the supplied map. The
     * caller keeps [keys] and its values stable until the call ends.
     */
    public suspend fun verify(
        keys: Map<AsicSignatureLocation, PublicKey>,
        mode: AsicVerificationMode = AsicVerificationMode.GENERAL,
    ): AsicPackageVerification =
        withContext(dispatcher) {
            currentCoroutineContext().ensureActive()
            if (keys.size > keyAssignmentLimit) {
                AsicPackageVerification(AsicVerificationRejection.RESOURCE_LIMIT)
            } else {
                val configured = keys.toMap()
                verifyWithLookup(mode) { path, index ->
                    configured[AsicSignatureLocation(documentPath = path, signatureIndex = index)]
                }
            }
        }

    private suspend fun verifyWithLookup(
        mode: AsicVerificationMode,
        keyForSignature: (String, Int) -> PublicKey?,
    ): AsicPackageVerification {
        val context = currentCoroutineContext()
        val checkpoint: () -> Unit = { context.ensureActive() }
        checkpoint()
        return try {
            val result =
                verification.verify(
                    container = snapshot,
                    keyForSignature = keyForSignature,
                    baselineArchiveName =
                        archiveName.takeIf { mode == AsicVerificationMode.BASELINE_LAYOUT },
                    checkpoint = checkpoint,
                )
            checkpoint()
            AsicResultMapping.verification(result, dispatcher)
        } catch (failure: AsicVerificationException) {
            AsicPackageVerification(AsicResultMapping.rejection(failure.fault))
        } catch (failure: AsicPackageException) {
            val rejection =
                AsicResultMapping.rejection(AsicVerificationFault.Archive(failure.reason))
            AsicPackageVerification(rejection)
        }
    }
}
