package kotlinxmlsigner

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.opc.OpcMetadataException
import kotlinxmlsigner.internal.opc.OpcPackageException
import kotlinxmlsigner.internal.opc.OpcPackageRejection
import kotlinxmlsigner.internal.opc.OpcSignatureDiscoveryException
import kotlinxmlsigner.internal.opc.OpcSignedPackage
import kotlinxmlsigner.internal.opc.OpcStreamException

/** A category of failure before an OPC snapshot could be opened. */
public enum class OpcPackageOpenRejection {
    /** The provided URI is outside the supported content-provider scheme. */
    UNSUPPORTED_URI,
    /** The source or private staging storage could not be accessed. */
    SOURCE_IO,
    /** A compressed, entry, part, or expanded size bound was exceeded. */
    RESOURCE_LIMIT,
    /** The ZIP package is malformed or uses unsupported features. */
    ARCHIVE_REJECTED,
    /** The package metadata or signature discovery graph was rejected. */
    METADATA_REJECTED,
}

/** Structured package admission failure with no source path, URI or provider diagnostic. */
public class OpcPackageOpenException
internal constructor(
    /** The condition that stopped package admission. */
    public val reason: OpcPackageOpenRejection,
) : IllegalArgumentException("OPC package could not be opened: ${reason.name}.")

/**
 * Opens bounded OPC snapshots and discovers explicitly linked signature candidates on Android. Both
 * dispatchers are borrowed and must provide worker execution.
 */
public class OpcPackageVerifier(
    limits: OpcPackageLimits = OpcPackageLimits(),
    ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    verificationDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    private val limits = limits.runtimeLimits
    private val ioDispatcher = ioDispatcher
    private val verificationDispatcher = verificationDispatcher

    /**
     * Opens an application-owned [file] on an I/O dispatcher. Keep it stable until opening returns.
     * The resulting snapshot retains no file handle.
     *
     * @throws OpcPackageOpenException if the package could not be admitted.
     */
    public suspend fun open(file: File): OpcPackage = openSnapshot { checkpoint ->
        OpcSignedPackage.read(file, limits, checkpoint)
    }

    /**
     * Opens a `content:` [uri] using the caller's existing permissions in [context]. The stream is
     * closed and the bounded copy in application cache is removed before success. Cancellation is
     * cooperative between I/O calls. A blocked content provider can delay it.
     *
     * @throws OpcPackageOpenException if the URI or package could not be admitted.
     */
    public suspend fun open(context: Context, uri: Uri): OpcPackage = openSnapshot { checkpoint ->
        if (uri.scheme != ContentResolver.SCHEME_CONTENT) {
            throw OpcPackageOpenException(OpcPackageOpenRejection.UNSUPPORTED_URI)
        }
        OpcSignedPackage.readWithInput(
            withInput = { consume ->
                context.contentResolver.openInputStream(uri).use { input ->
                    consume(input ?: throw IOException("The provider returned no stream."))
                }
            },
            scratchDirectory = context.cacheDir,
            limits = limits,
            checkpoint = checkpoint,
        )
    }

    private suspend fun openSnapshot(read: (() -> Unit) -> OpcSignedPackage): OpcPackage =
        withContext(ioDispatcher) {
            val context = currentCoroutineContext()
            val checkpoint: () -> Unit = { context.ensureActive() }
            checkpoint()
            val snapshot =
                try {
                    read(checkpoint)
                } catch (expectedArchiveFailure: OpcPackageException) {
                    // ZIP exceptions can contain source paths or attacker-controlled names.
                    throw OpcPackageOpenException(archiveRejection(expectedArchiveFailure.reason))
                } catch (_: OpcMetadataException) {
                    throw OpcPackageOpenException(OpcPackageOpenRejection.METADATA_REJECTED)
                } catch (_: OpcSignatureDiscoveryException) {
                    throw OpcPackageOpenException(OpcPackageOpenRejection.METADATA_REJECTED)
                } catch (_: OpcStreamException) {
                    throw OpcPackageOpenException(OpcPackageOpenRejection.SOURCE_IO)
                } catch (_: SecurityException) {
                    throw OpcPackageOpenException(OpcPackageOpenRejection.SOURCE_IO)
                }
            OpcPackage(snapshot, verificationDispatcher)
        }

    private fun archiveRejection(reason: OpcPackageRejection): OpcPackageOpenRejection =
        when (reason) {
            OpcPackageRejection.PACKAGE_LIMIT,
            OpcPackageRejection.ENTRY_LIMIT,
            OpcPackageRejection.PART_LIMIT,
            OpcPackageRejection.TOTAL_LIMIT -> OpcPackageOpenRejection.RESOURCE_LIMIT
            OpcPackageRejection.INVALID_ZIP,
            OpcPackageRejection.UNSUPPORTED_COMPRESSION,
            OpcPackageRejection.UNSUPPORTED_INTERLEAVING,
            OpcPackageRejection.UNSUPPORTED_INTERNATIONAL_NAME,
            OpcPackageRejection.INVALID_PART_NAME,
            OpcPackageRejection.EQUIVALENT_PARTS,
            OpcPackageRejection.PART_PREFIX_CONFLICT,
            OpcPackageRejection.MISSING_MEDIA_TYPES,
            OpcPackageRejection.INCONSISTENT_PART -> OpcPackageOpenRejection.ARCHIVE_REJECTED
        }
}
