package kotlinxmlsigner

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import java.security.cert.CertificateException
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.opc.OpcPackageSigner
import kotlinxmlsigner.internal.opc.OpcPackageSigningRequest
import kotlinxmlsigner.internal.opc.OpcPackageSnapshot
import kotlinxmlsigner.internal.opc.OpcPart
import kotlinxmlsigner.internal.opc.OpcSignaturePartRequest
import kotlinxmlsigner.internal.opc.OpcSigningRelationships
import kotlinxmlsigner.internal.opc.OpcWrittenPackage

/** A category of failure during OPC signature creation or preservation. */
public enum class OpcPackageSigningRejection {
    /** A requested part does not match a part of this snapshot. */
    PART_SELECTION,
    /** The keys do not correspond exactly to the existing signature candidates. */
    PRESERVATION_KEYS,
    /** The selected inputs, keys, or generated package were rejected. */
    SIGNING_REJECTED,
    /** The new archive could not be written to the application-owned directory. */
    OUTPUT_IO,
}

/** A sanitized creation failure without provider or package data. */
public class OpcPackageSigningException
internal constructor(
    /** The condition that stopped creation. */
    public val reason: OpcPackageSigningRejection,
) : IllegalArgumentException("OPC signature creation rejected: ${reason.name}.")

/** An archive committed after verification of its new and preserved signatures. */
public class OpcPackageSignatureCreation
internal constructor(
    /** The caller owns the resulting file and its enclosing operation directory. */
    public val file: File,
    /** The exact part name of the added signature. */
    public val signaturePartName: String,
)

/** Creates bounded RSA-SHA256 OPC signatures with caller-owned Android/JCA keys. */
public class OpcPackageSignatureCreator(
    limits: OpcPackageLimits = OpcPackageLimits(),
    workerDispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    private val limits = limits.runtimeLimits
    private val workerDispatcher = workerDispatcher

    /**
     * Creates a new archive from the opened [source]. The [outputDirectory] must be app-owned. The
     * source is never modified. A unique child directory receives the independently verified
     * archive. Keep both keys and any certificate stable until the operation returns.
     *
     * All existing signatures are checked with their caller-supplied keys before and after writing.
     * Private-key export is not required. Existing and new signer trust are unassessed.
     */
    // A committed result dropped by prompt cancellation must be removed before propagating it.
    @Suppress("SuspendFunSwallowedCancellation")
    public suspend fun create(
        source: OpcPackage,
        outputDirectory: File,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        options: OpcPackageSigningOptions,
    ): OpcPackageSignatureCreation {
        val written = AtomicReference<OpcWrittenPackage?>()
        return try {
            withContext(workerDispatcher) {
                val context = currentCoroutineContext()
                val checkpoint: () -> Unit = { context.ensureActive() }
                val request =
                    prepare(
                        source = source,
                        keys = KeyPair(publicKey, privateKey),
                        options = options,
                        checkpoint = checkpoint,
                    )
                val result =
                    write(
                        snapshot = source.signed.snapshot,
                        outputDirectory = outputDirectory,
                        request = request,
                        checkpoint = checkpoint,
                    )
                written.set(result)
                OpcPackageSignatureCreation(result.file, result.signatureName)
            }
        } catch (cancelled: CancellationException) {
            written.get()?.let { committed -> discardCommitted(committed, cancelled) }
            throw cancelled
        }
    }

    private suspend fun discardCommitted(
        committed: OpcWrittenPackage,
        cancelled: CancellationException,
    ) {
        withContext(NonCancellable) {
            withContext(workerDispatcher) {
                try {
                    Files.deleteIfExists(committed.file.toPath())
                    Files.deleteIfExists(checkNotNull(committed.file.parentFile).toPath())
                } catch (_: IOException) {
                    cancelled.addSuppressed(outputFailure())
                } catch (_: SecurityException) {
                    cancelled.addSuppressed(outputFailure())
                }
            }
        }
    }

    private fun prepare(
        source: OpcPackage,
        keys: KeyPair,
        options: OpcPackageSigningOptions,
        checkpoint: () -> Unit,
    ): OpcPackageSigningRequest {
        checkpoint()
        if (
            source.signatures().map(OpcSignatureCandidate::partName).toSet() !=
                options.existingKeys.keys
        ) {
            throw OpcPackageSigningException(OpcPackageSigningRejection.PRESERVATION_KEYS)
        }
        val snapshot = source.signed.snapshot
        val partsByName = snapshot.parts().associateBy(OpcPart::name)
        val parts =
            options.parts.map { name ->
                checkpoint()
                selected(partsByName, name)
            }
        val relationships =
            options.relationshipSelections.map { selection ->
                checkpoint()
                OpcSigningRelationships(
                    part = selected(partsByName, selection.partName),
                    ids = selection.ids,
                    types = selection.types,
                )
            }
        return OpcPackageSigningRequest(
            signature =
                OpcSignaturePartRequest(
                    parts = parts,
                    keyPair = keys,
                    claimedEpochSeconds = options.claimedEpochSeconds,
                    relationships = relationships,
                    certificate = options.certificate,
                ),
            existingKeys = options.existingKeys,
            limits = limits,
        )
    }

    private fun selected(parts: Map<String, OpcPart>, name: String): OpcPart =
        parts[name] ?: throw OpcPackageSigningException(OpcPackageSigningRejection.PART_SELECTION)

    private fun write(
        snapshot: OpcPackageSnapshot,
        outputDirectory: File,
        request: OpcPackageSigningRequest,
        checkpoint: () -> Unit,
    ): OpcWrittenPackage =
        try {
            OpcPackageSigner.write(
                snapshot = snapshot,
                outputDirectory = outputDirectory,
                request = request,
                checkpoint = checkpoint,
            )
        } catch (_: IllegalArgumentException) {
            throw OpcPackageSigningException(OpcPackageSigningRejection.SIGNING_REJECTED)
        } catch (_: CertificateException) {
            throw OpcPackageSigningException(OpcPackageSigningRejection.SIGNING_REJECTED)
        } catch (_: IOException) {
            throw outputFailure()
        } catch (_: SecurityException) {
            throw outputFailure()
        }

    private fun outputFailure(): OpcPackageSigningException =
        OpcPackageSigningException(OpcPackageSigningRejection.OUTPUT_IO)
}
