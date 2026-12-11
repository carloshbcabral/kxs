package kotlinxmlsigner

import java.io.File
import java.security.PublicKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.OdfPackageVerification.Authenticated
import kotlinxmlsigner.OdfPackageVerification.Member
import kotlinxmlsigner.OdfPackageVerification.PackageRejected
import kotlinxmlsigner.OdfPackageVerification.SignatureRejected
import kotlinxmlsigner.internal.odf.OdfPackageException
import kotlinxmlsigner.internal.odf.OdfPackageReader
import kotlinxmlsigner.internal.odf.OdfPackageRejection
import kotlinxmlsigner.internal.odf.OdfPackageSignatureResult
import kotlinxmlsigner.internal.odf.OdfPackageSignatureResult.Rejected
import kotlinxmlsigner.internal.odf.OdfPackageSignatureVerifier

/**
 * Verifies a bounded OpenDocument 1.4 whole-package document signature. The borrowed [dispatcher]
 * must provide worker execution for local I/O and cryptography.
 */
public class OdfPackageVerifier(
    limits: OdfPackageLimits = OdfPackageLimits(),
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    private val runtimeLimits = limits.runtimeLimits
    private val signatureVerifier = OdfPackageSignatureVerifier()

    /**
     * Verifies an application-owned [file] with a [key] selected by the caller's trust policy. Keep
     * both stable until this returns. XML KeyInfo supplies no trust. Cancellation propagates and
     * successful evidence owns its bytes without retaining the file. There is no resource
     * resolution outside the admitted snapshot.
     */
    public suspend fun verify(file: File, key: PublicKey): OdfPackageVerification =
        withContext(dispatcher) {
            val context = currentCoroutineContext()
            verifyOnWorker(file = file, key = key, checkpoint = { context.ensureActive() })
        }

    private fun verifyOnWorker(
        file: File,
        key: PublicKey,
        checkpoint: () -> Unit,
    ): OdfPackageVerification =
        try {
            val admitted =
                OdfPackageReader.read(file = file, limits = runtimeLimits, checkpoint = checkpoint)
            val verification =
                signatureVerifier.verify(
                    packageSnapshot = admitted,
                    key = key,
                    checkpoint = checkpoint,
                )
            checkpoint()
            when (verification) {
                is OdfPackageSignatureResult.Authenticated -> {
                    val members =
                        verification.covered.map {
                            Member(name = it.name, canonicalizationUri = it.canonicalization)
                        }
                    Authenticated(snapshot = admitted, members = members)
                }
                is Rejected -> {
                    signatureRejection(verification)
                }
            }
        } catch (failure: OdfPackageException) {
            packageRejections.getValue(failure.reason)
        } catch (_: SecurityException) {
            PackageRejected.OPERATION_ACCESS_DENIED
        }
}

// Validate the shared rejection names when the boundary is first used.
private val packageRejections =
    OdfPackageRejection.entries.associateWith { PackageRejected.valueOf(it.name) }

private fun signatureRejection(reason: Rejected): SignatureRejected =
    when (reason) {
        Rejected.MISSING_SIGNATURE -> SignatureRejected.MISSING_SIGNATURE
        Rejected.MULTIPLE_SIGNATURES_UNSUPPORTED ->
            SignatureRejected.MULTIPLE_SIGNATURES_UNSUPPORTED
        Rejected.SIGNATURE_STRUCTURE -> SignatureRejected.SIGNATURE_STRUCTURE
        Rejected.UNSUPPORTED_REFERENCE -> SignatureRejected.UNSUPPORTED_REFERENCE
        Rejected.UNSUPPORTED_TRANSFORM -> SignatureRejected.UNSUPPORTED_TRANSFORM
        Rejected.INCOMPLETE_INVENTORY -> SignatureRejected.INCOMPLETE_INVENTORY
        Rejected.SIGNATURE_MISMATCH -> SignatureRejected.SIGNATURE_MISMATCH
        Rejected.MEMBER_DIGEST_MISMATCH -> SignatureRejected.MEMBER_DIGEST_MISMATCH
        Rejected.MEMBER_INPUT_LIMIT -> SignatureRejected.MEMBER_INPUT_LIMIT
    }
