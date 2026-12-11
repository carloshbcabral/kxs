package kotlinxmlsigner

import java.io.File
import java.io.FileNotFoundException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.asic.AsicKind
import kotlinxmlsigner.internal.asic.AsicPackageException
import kotlinxmlsigner.internal.asic.AsicPackageReader
import kotlinxmlsigner.internal.asic.AsicPackageRejection
import kotlinxmlsigner.internal.asic.AsicPackageVerifier as RuntimeVerifier

/** ASiC container form supplied by the caller. */
public enum class AsicPackageKind {
    /** ASiC-S with one root payload. */
    SIMPLE,
    /** ASiC-E with one or more payloads. */
    EXTENDED,
}

/** A category of failure before an ASiC snapshot could be opened. */
public enum class AsicPackageOpenRejection {
    /** The source file could not be opened. */
    SOURCE_IO,
    /** An archive, part, count, or expansion limit was exceeded. */
    RESOURCE_LIMIT,
    /** ZIP structure or the required ASiC part layout was rejected. */
    ARCHIVE_REJECTED,
    /** The archive uses a ZIP layout or compression method outside the supported profile. */
    UNSUPPORTED_ZIP,
    /** The archive contains a deferred signature or evidence format. */
    UNSUPPORTED_SIGNATURE_FORMAT,
    /** The archive contains deferred metadata. */
    UNSUPPORTED_METADATA,
}

/** A sanitized package open failure. */
public class AsicPackageOpenException
internal constructor(
    /** The condition that stopped package admission. */
    public val reason: AsicPackageOpenRejection,
) : IllegalArgumentException("ASiC package could not be opened: ${reason.name}.")

/** Opens owned ASiC XAdES snapshots on Android using borrowed worker dispatchers. */
public class AsicPackageVerifier(
    limits: AsicPackageLimits = AsicPackageLimits(),
    xmlLimits: XmlLimits = XmlLimits(),
    verificationLimits: AsicPackageVerificationLimits = AsicPackageVerificationLimits(),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val verificationDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    private val archiveLimits = limits.runtime
    private val keyAssignmentLimit = verificationLimits.maxSignatures
    private val verification =
        RuntimeVerifier(xmlLimits = xmlLimits, limits = verificationLimits.runtime)

    /**
     * Opens a bounded application-owned [file] on the I/O dispatcher. Keep the file stable until
     * opening returns. The snapshot keeps only owned bytes and the filename used by layout checks.
     *
     * @throws AsicPackageOpenException if the requested [kind] could not be admitted.
     */
    public suspend fun open(file: File, kind: AsicPackageKind): AsicPackage =
        withContext(ioDispatcher) {
            val context = currentCoroutineContext()
            val checkpoint: () -> Unit = { context.ensureActive() }
            checkpoint()
            val snapshot =
                try {
                    AsicPackageReader.read(
                        file = file,
                        kind = kind.runtimeKind(),
                        limits = archiveLimits,
                        checkpoint = checkpoint,
                    )
                } catch (failure: AsicPackageException) {
                    throw AsicPackageOpenException(openRejection(failure))
                } catch (_: SecurityException) {
                    throw AsicPackageOpenException(AsicPackageOpenRejection.SOURCE_IO)
                }
            checkpoint()
            AsicPackage(
                snapshot = snapshot,
                archiveName = file.name,
                verification = verification,
                keyAssignmentLimit = keyAssignmentLimit,
                dispatcher = verificationDispatcher,
            )
        }
}

private fun AsicPackageKind.runtimeKind(): AsicKind =
    when (this) {
        AsicPackageKind.SIMPLE -> AsicKind.SIMPLE
        AsicPackageKind.EXTENDED -> AsicKind.EXTENDED
    }

private fun openRejection(failure: AsicPackageException): AsicPackageOpenRejection {
    if (failure.cause is FileNotFoundException) return AsicPackageOpenRejection.SOURCE_IO
    return when (failure.reason) {
        AsicPackageRejection.WIRE_LIMIT,
        AsicPackageRejection.ENTRY_LIMIT,
        AsicPackageRejection.PART_LIMIT,
        AsicPackageRejection.TOTAL_LIMIT -> AsicPackageOpenRejection.RESOURCE_LIMIT
        AsicPackageRejection.UNSUPPORTED_ZIP_LAYOUT,
        AsicPackageRejection.UNSUPPORTED_COMPRESSION -> AsicPackageOpenRejection.UNSUPPORTED_ZIP
        AsicPackageRejection.UNSUPPORTED_SIGNATURE_FORMAT ->
            AsicPackageOpenRejection.UNSUPPORTED_SIGNATURE_FORMAT
        AsicPackageRejection.UNSUPPORTED_METADATA -> AsicPackageOpenRejection.UNSUPPORTED_METADATA
        AsicPackageRejection.INVALID_ZIP,
        AsicPackageRejection.INVALID_NAME,
        AsicPackageRejection.CONFLICTING_NAMES,
        AsicPackageRejection.INCONSISTENT_ENTRY,
        AsicPackageRejection.INVALID_MIMETYPE,
        AsicPackageRejection.CONFLICTING_MIMETYPE,
        AsicPackageRejection.MISSING_SIGNATURE_DOCUMENT,
        AsicPackageRejection.INVALID_PAYLOAD_STRUCTURE,
        AsicPackageRejection.INVALID_SIGNATURE_ENVELOPE,
        AsicPackageRejection.UNSUPPORTED_SIGNATURE_ENVELOPE,
        AsicPackageRejection.BASELINE_LAYOUT_REQUIRED,
        AsicPackageRejection.INVALID_REFERENCE,
        AsicPackageRejection.MISSING_REFERENCE_TARGET -> AsicPackageOpenRejection.ARCHIVE_REJECTED
    }
}
