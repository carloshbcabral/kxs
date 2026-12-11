package kotlinxmlsigner

import java.security.PublicKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.opc.OpcEmbeddedCertificate
import kotlinxmlsigner.internal.opc.OpcEmbeddedCertificateException
import kotlinxmlsigner.internal.opc.OpcManifestException
import kotlinxmlsigner.internal.opc.OpcManifestRejection
import kotlinxmlsigner.internal.opc.OpcMetadataException
import kotlinxmlsigner.internal.opc.OpcPart
import kotlinxmlsigner.internal.opc.OpcSignatureException
import kotlinxmlsigner.internal.opc.OpcSignedPackage

/** An explicitly linked signature candidate bound to its originating [OpcPackage]. */
public class OpcSignatureCandidate internal constructor(internal val part: OpcPart) {
    /** The exact part name as stored in the admitted snapshot, including the leading slash. */
    public val partName: String
        get() = part.name
}

/** An immutable snapshot of a bounded OPC package, usable without reopening the source. */
public class OpcPackage
internal constructor(
    internal val signed: OpcSignedPackage,
    private val dispatcher: CoroutineDispatcher,
) {
    private val candidates = signed.signatureParts().map(::OpcSignatureCandidate)

    /** Linked candidates, in discovery order. An empty list describes an unsigned package. */
    public fun signatures(): List<OpcSignatureCandidate> = candidates.toList()

    /** Part names admitted to this snapshot, including relationship and signature parts. */
    public fun partNames(): List<String> = signed.snapshot.parts().map(OpcPart::name)

    /**
     * Verifies the given [candidate] with a caller-supplied [key] on a worker dispatcher.
     *
     * A candidate belongs to one opened snapshot, even if another archive has the same bytes. The
     * key is used for integrity verification only. The operation does not authenticate the holder
     * or discover a trusted key. The caller keeps the key stable until the operation ends.
     * Cancellation propagates without returning a partial receipt.
     */
    public suspend fun verify(
        candidate: OpcSignatureCandidate,
        key: PublicKey,
    ): OpcPackageVerification =
        verification(candidate) { checkpoint ->
            verifyDiscovered(
                candidate = candidate,
                key = key,
                certificate = null,
                checkpoint = checkpoint,
            )
        }

    /**
     * Verifies with the key in one embedded X.509 certificate. The signature must contain one
     * direct X509Data with one X509Certificate. KeyName and KeyValue are ignored as hints. No
     * certificate is retained on rejection. The document supplies the certificate. Successful
     * integrity does not authenticate its claims, and KeyInfo may not be signed. Assess signer
     * trust independently.
     */
    public suspend fun verifyEmbeddedCertificate(
        candidate: OpcSignatureCandidate,
    ): OpcPackageVerification =
        verification(candidate) { checkpoint ->
            verifyWithCertificate(candidate, checkpoint)
        }

    private suspend fun verification(
        candidate: OpcSignatureCandidate,
        operation: (() -> Unit) -> OpcPackageVerification,
    ): OpcPackageVerification =
        withContext(dispatcher) {
            val context = currentCoroutineContext()
            val checkpoint: () -> Unit = { context.ensureActive() }
            checkpoint()
            if (candidate !in candidates) {
                OpcPackageVerification.rejected(
                    OpcVerificationRejection.FOREIGN_CANDIDATE,
                )
            } else {
                operation(checkpoint)
            }
        }

    private fun verifyWithCertificate(
        candidate: OpcSignatureCandidate,
        checkpoint: () -> Unit,
    ): OpcPackageVerification =
        try {
            val certificate = OpcEmbeddedCertificate.read(candidate.part, checkpoint)
            if (certificate == null) {
                OpcPackageVerification.rejected(
                    OpcVerificationRejection.MISSING_EMBEDDED_CERTIFICATE,
                )
            } else {
                verifyDiscovered(
                    candidate = candidate,
                    key = certificate.certificate.publicKey,
                    certificate = certificate,
                    checkpoint = checkpoint,
                )
            }
        } catch (_: OpcEmbeddedCertificateException) {
            OpcPackageVerification.rejected(OpcVerificationRejection.EMBEDDED_CERTIFICATE_REJECTED)
        }

    private fun verifyDiscovered(
        candidate: OpcSignatureCandidate,
        key: PublicKey,
        certificate: OpcEmbeddedCertificate?,
        checkpoint: () -> Unit,
    ): OpcPackageVerification =
        try {
            OpcPackageVerification.verified(
                signed.verifyForConsumption(candidate.part, key, checkpoint),
                dispatcher,
                certificate,
            )
        } catch (failure: OpcSignatureException) {
            val reason =
                if (failure.isIntegrityMismatch) {
                    OpcVerificationRejection.SIGNATURE_INTEGRITY_MISMATCH
                } else {
                    OpcVerificationRejection.SIGNATURE_REJECTED
                }
            OpcPackageVerification.rejected(reason)
        } catch (failure: OpcManifestException) {
            val reason =
                if (failure.reason == OpcManifestRejection.DIGEST_MISMATCH) {
                    OpcVerificationRejection.PART_DIGEST_MISMATCH
                } else {
                    OpcVerificationRejection.MANIFEST_REJECTED
                }
            OpcPackageVerification.rejected(reason)
        } catch (_: OpcMetadataException) {
            OpcPackageVerification.rejected(OpcVerificationRejection.PACKAGE_METADATA_REJECTED)
        }
}
