package kotlinxmlsigner.internal.odf

internal const val ODF_MANIFEST = "META-INF/manifest.xml"
internal const val ODF_DOCUMENT_SIGNATURES = "META-INF/documentsignatures.xml"
internal const val ODF_MIMETYPE = "mimetype"
internal const val ODF_METADATA_DIRECTORY = "META-INF/"

private const val DEFAULT_WIRE_BYTES = 33_554_432L
private const val DEFAULT_ENTRY_COUNT = 4_096
private const val DEFAULT_FILE_BYTES = 8_388_608
private const val DEFAULT_TOTAL_BYTES = 33_554_432L

internal data class OdfPackageLimits(
    val wireBytes: Long = DEFAULT_WIRE_BYTES,
    val entries: Int = DEFAULT_ENTRY_COUNT,
    val partBytes: Int = DEFAULT_FILE_BYTES,
    val totalBytes: Long = DEFAULT_TOTAL_BYTES,
) {
    init {
        require(wireBytes > 0 && entries > 0 && partBytes >= 0 && totalBytes >= 0) {
            "Invalid OpenDocument package limits."
        }
    }
}

internal enum class OdfPackageRejection {
    WIRE_LIMIT,
    ENTRY_LIMIT,
    PART_LIMIT,
    TOTAL_LIMIT,
    INVALID_ARCHIVE,
    UNSUPPORTED_COMPRESSION,
    UNSUPPORTED_PART_NAME,
    CONFLICTING_PART_NAMES,
    INCONSISTENT_PART_DATA,
    MISSING_MANIFEST,
    INVALID_METADATA_XML,
    INVALID_MANIFEST,
    UNSUPPORTED_MANIFEST_VERSION,
    MANIFEST_MEMBERSHIP,
    ENCRYPTION_UNSUPPORTED,
    INVALID_MIMETYPE,
    MIMETYPE_MISMATCH,
    UNSUPPORTED_METADATA_ENTRY,
    INVALID_SIGNATURE_CONTAINER,
    UNSUPPORTED_SIGNATURE_VERSION,
}

internal class OdfPackageException(val reason: OdfPackageRejection, cause: Exception? = null) :
    IllegalArgumentException("OpenDocument package rejected: ${reason.name}.", cause)

internal fun rejectOdf(reason: OdfPackageRejection): Nothing = throw OdfPackageException(reason)

/** Owned archive bytes after package admission. Membership uses exact case-sensitive ZIP names. */
internal class OdfPackageSnapshot(
    val mediaType: String?,
    private val parts: Map<String, ByteArray>,
) {
    fun partNames(): List<String> = parts.keys.toList()

    /**
     * Returns a copy of an exact ZIP entry. IRI interpretation belongs to the signature profile.
     */
    fun copyPart(name: String): ByteArray? = parts[name]?.copyOf()

    fun copyDocumentSignatures(): ByteArray? = copyPart(ODF_DOCUMENT_SIGNATURES)
}
