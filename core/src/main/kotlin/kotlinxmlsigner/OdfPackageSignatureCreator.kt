package kotlinxmlsigner

import java.io.File
import java.io.IOException
import java.security.PrivateKey
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.odf.ODF_DOCUMENT_SIGNATURES
import kotlinxmlsigner.internal.odf.OdfArchiveOutput
import kotlinxmlsigner.internal.odf.OdfPackageException
import kotlinxmlsigner.internal.odf.OdfPackageReader
import kotlinxmlsigner.internal.odf.OdfPackageSnapshot
import kotlinxmlsigner.internal.odf.OdfSignatureCreation
import kotlinxmlsigner.internal.odf.OdfSignatureCreation.GeneratedSignature
import kotlinxmlsigner.internal.odf.OdfSignatureException

/** A category of failure while creating an OpenDocument signature. */
public enum class OdfPackageSigningRejection {
    /** The input is outside the supported OpenDocument package scope. */
    SOURCE_REJECTED,
    /** The input already contains a document signature part. */
    ALREADY_SIGNED,
    /** The keys, certificate, signing bounds, or generated signature were rejected. */
    SIGNING_REJECTED,
    /** An archive could not be written or committed within the requested bounds. */
    OUTPUT_IO,
}

/** A creation failure with no provider, certificate, path, or package contents in its message. */
public class OdfPackageSigningException
internal constructor(
    /** The condition that stopped creation. */
    public val reason: OdfPackageSigningRejection,
) : IllegalArgumentException("OpenDocument signature creation rejected: ${reason.name}.")

/**
 * Creates a single, whole-package RSA-SHA256 XMLDSig signature for an unsigned ODF 1.4 text or
 * spreadsheet package.
 */
public class OdfPackageSignatureCreator(
    limits: OdfPackageLimits = OdfPackageLimits(),
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    private val runtimeLimits = limits.runtimeLimits

    /**
     * Signs a local [source] using an Android/JCA [privateKey] and its matching [certificate]. Keep
     * the inputs stable until this returns. Certificate trust and validity are caller policy. The
     * app-owned [outputDirectory] receives a unique child directory with a new `signed.odt` for
     * text or `signed.ods` for spreadsheets. Ownership passes to the caller on successful return.
     * Regular entries retain their exact contents. ZIP encoding and directory records are outside
     * the signature inventory. A cleanup failure adds a suppressed [OdfPackageSigningException]
     * with [OdfPackageSigningRejection.OUTPUT_IO].
     */
    // Cleanup must also run when withContext drops a committed result on prompt cancellation.
    @Suppress("SuspendFunSwallowedCancellation")
    public suspend fun create(
        source: File,
        outputDirectory: File,
        privateKey: PrivateKey,
        certificate: X509Certificate,
    ): File {
        val committed = AtomicReference<File?>()
        return try {
            withContext(workerDispatcher) {
                val context = currentCoroutineContext()
                val checkpoint: () -> Unit = { context.ensureActive() }
                val snapshot = admit(source, checkpoint)
                val signing =
                    sign(
                        snapshot = snapshot,
                        privateKey = privateKey,
                        certificate = certificate,
                        checkpoint = checkpoint,
                    )
                write(
                        snapshot = snapshot,
                        signing = signing,
                        outputDirectory = outputDirectory,
                        checkpoint = checkpoint,
                    )
                    .also(committed::set)
            }
        } catch (cancelled: CancellationException) {
            committed.get()?.let { discard(it, cancelled) }
            throw cancelled
        }
    }

    private fun admit(source: File, checkpoint: () -> Unit): OdfPackageSnapshot {
        val snapshot =
            try {
                OdfPackageReader.read(source, runtimeLimits, checkpoint)
            } catch (_: OdfPackageException) {
                reject(OdfPackageSigningRejection.SOURCE_REJECTED)
            } catch (_: SecurityException) {
                reject(OdfPackageSigningRejection.SOURCE_REJECTED)
            }
        val names = snapshot.partNames()
        if (
            (snapshot.mediaType != ODF_TEXT_MEDIA_TYPE &&
                snapshot.mediaType != OdfArchiveOutput.SPREADSHEET_MEDIA_TYPE) ||
                "content.xml" !in names
        ) {
            reject(OdfPackageSigningRejection.SOURCE_REJECTED)
        }
        if (ODF_DOCUMENT_SIGNATURES in names) {
            reject(OdfPackageSigningRejection.ALREADY_SIGNED)
        }
        return snapshot
    }

    private fun sign(
        snapshot: OdfPackageSnapshot,
        privateKey: PrivateKey,
        certificate: X509Certificate,
        checkpoint: () -> Unit,
    ): GeneratedSignature =
        try {
            OdfSignatureCreation.create(
                snapshot = snapshot,
                privateKey = privateKey,
                certificate = certificate,
                packageLimits = runtimeLimits,
                checkpoint = checkpoint,
            )
        } catch (_: CertificateException) {
            reject(OdfPackageSigningRejection.SIGNING_REJECTED)
        } catch (_: IllegalArgumentException) {
            reject(OdfPackageSigningRejection.SIGNING_REJECTED)
        }

    private fun write(
        snapshot: OdfPackageSnapshot,
        signing: GeneratedSignature,
        outputDirectory: File,
        checkpoint: () -> Unit,
    ): File =
        try {
            OdfArchiveOutput.write(
                source = snapshot,
                signing = signing,
                destination = outputDirectory,
                limits = runtimeLimits,
                checkpoint = checkpoint,
            )
        } catch (failure: OdfPackageException) {
            rejectOutput(OdfPackageSigningRejection.OUTPUT_IO, failure)
        } catch (failure: IOException) {
            rejectOutput(OdfPackageSigningRejection.OUTPUT_IO, failure)
        } catch (failure: SecurityException) {
            rejectOutput(OdfPackageSigningRejection.OUTPUT_IO, failure)
        } catch (failure: OdfSignatureException) {
            rejectOutput(OdfPackageSigningRejection.SIGNING_REJECTED, failure)
        }

    private suspend fun discard(file: File, cancelled: CancellationException) {
        withContext(NonCancellable + workerDispatcher) {
            try {
                OdfArchiveOutput.discard(file)
            } catch (cleanup: OdfPackageSigningException) {
                cancelled.addSuppressed(cleanup)
            }
        }
    }

    private companion object {
        const val ODF_TEXT_MEDIA_TYPE = "application/vnd.oasis.opendocument.text"
    }
}

private fun rejectOutput(reason: OdfPackageSigningRejection, failure: Exception): Nothing {
    val rejection = OdfPackageSigningException(reason)
    val hasCleanupFailure =
        failure.suppressed.any {
            it is OdfPackageSigningException && it.reason == OdfPackageSigningRejection.OUTPUT_IO
        }
    if (hasCleanupFailure) {
        rejection.addSuppressed(OdfPackageSigningException(OdfPackageSigningRejection.OUTPUT_IO))
    }
    throw rejection
}

private fun reject(reason: OdfPackageSigningRejection): Nothing =
    throw OdfPackageSigningException(reason)
