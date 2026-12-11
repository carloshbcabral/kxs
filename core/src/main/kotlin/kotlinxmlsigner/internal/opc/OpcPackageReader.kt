package kotlinxmlsigner.internal.opc

import java.io.File
import java.io.IOException
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipException
import java.util.zip.ZipFile

internal enum class OpcPackageRejection {
    PACKAGE_LIMIT,
    ENTRY_LIMIT,
    PART_LIMIT,
    TOTAL_LIMIT,
    INVALID_ZIP,
    UNSUPPORTED_COMPRESSION,
    UNSUPPORTED_INTERLEAVING,
    UNSUPPORTED_INTERNATIONAL_NAME,
    INVALID_PART_NAME,
    EQUIVALENT_PARTS,
    PART_PREFIX_CONFLICT,
    MISSING_MEDIA_TYPES,
    INCONSISTENT_PART,
}

internal class OpcPackageException(val reason: OpcPackageRejection, cause: IOException? = null) :
    IllegalArgumentException("OPC package rejected: " + reason.name, cause)

private const val DEFAULT_WIRE_LIMIT_BYTES = 33_554_432L
private const val DEFAULT_PART_LIMIT_BYTES = 8_388_608
private const val DEFAULT_TOTAL_LIMIT_BYTES = 33_554_432L

internal data class OpcPackageLimits(
    val wireBytes: Long = DEFAULT_WIRE_LIMIT_BYTES,
    val entries: Int = 4_096,
    val partBytes: Int = DEFAULT_PART_LIMIT_BYTES,
    val totalBytes: Long = DEFAULT_TOTAL_LIMIT_BYTES,
) {
    init {
        require(wireBytes > 0 && entries > 0 && partBytes >= 0 && totalBytes >= 0)
    }
}

internal enum class OpcPartKind {
    CONTENT,
    RELATIONSHIPS,
}

internal class OpcPart
internal constructor(
    val name: String,
    val kind: OpcPartKind,
    private val content: ByteArray,
) {
    val size: Int
        get() = content.size

    fun copyContent(): ByteArray = content.copyOf()
}

/** Eager, bounded snapshot of non-interleaved ASCII OPC parts. */
internal class OpcPackageSnapshot
internal constructor(
    private val mediaTypes: ByteArray,
    private val partsByName: Map<String, OpcPart>,
) {
    fun copyMediaTypes(): ByteArray = mediaTypes.copyOf()

    fun parts(): List<OpcPart> = partsByName.values.toList()

    fun find(name: String): OpcPart? = partsByName[asciiPartKey(validatePartName(name))]
}

internal object OpcPackageReader {
    private const val MEDIA_TYPES = "[Content_Types].xml"
    private const val READ_CHUNK_BYTES = 16_384
    private val piece = Regex("""\[[0-9]+](?:\.last)?\.piece""", RegexOption.IGNORE_CASE)

    fun read(
        file: File,
        limits: OpcPackageLimits = OpcPackageLimits(),
        checkpoint: () -> Unit = {},
    ): OpcPackageSnapshot {
        checkpoint()
        if (file.length() > limits.wireBytes) reject(OpcPackageRejection.PACKAGE_LIMIT)
        return try {
            ZipFile(file, Charsets.UTF_8).use { zip -> snapshot(zip, limits, checkpoint) }
        } catch (failure: ZipException) {
            throw OpcPackageException(OpcPackageRejection.INVALID_ZIP, failure)
        } catch (failure: IOException) {
            throw OpcPackageException(OpcPackageRejection.INVALID_ZIP, failure)
        }
    }

    private fun snapshot(
        zip: ZipFile,
        limits: OpcPackageLimits,
        checkpoint: () -> Unit,
    ): OpcPackageSnapshot {
        if (zip.size() > limits.entries) reject(OpcPackageRejection.ENTRY_LIMIT)
        val entries = collectEntries(zip, limits, checkpoint)
        requireNoPrefixConflicts(entries.items, checkpoint)
        val mediaTypesBytes = readPart(zip, entries.mediaTypes, checkpoint)
        val parts = LinkedHashMap<String, OpcPart>()
        for ((key, entry) in entries.items) {
            checkpoint()
            val name = "/" + entry.name
            val leaf = key.substringAfterLast('/')
            val parent = key.substringBeforeLast('/').substringAfterLast('/')
            val kind =
                if (parent == "_rels" && leaf.endsWith(".rels")) {
                    OpcPartKind.RELATIONSHIPS
                } else {
                    OpcPartKind.CONTENT
                }
            parts[key] = OpcPart(name, kind, readPart(zip, entry, checkpoint))
        }
        return OpcPackageSnapshot(mediaTypesBytes, parts)
    }

    // ZIP entries belong to the open archive, with no value equality or printable data contract.
    @Suppress("detekt.UseDataClass")
    private class PackageEntries(val mediaTypes: ZipEntry, val items: Map<String, ZipEntry>)

    private fun collectEntries(
        zip: ZipFile,
        limits: OpcPackageLimits,
        checkpoint: () -> Unit,
    ): PackageEntries {
        val items = LinkedHashMap<String, ZipEntry>()
        val physicalNames = HashSet<String>()
        var mediaTypes: ZipEntry? = null
        var remaining = limits.totalBytes

        for (entry in zip.entries()) {
            checkpoint()
            if (!physicalNames.add(entry.name)) reject(OpcPackageRejection.EQUIVALENT_PARTS)
            if (entry.isDirectory) {
                validateDirectory(entry)
                continue
            }
            if (piece.matches(entry.name.substringAfterLast('/'))) {
                reject(OpcPackageRejection.UNSUPPORTED_INTERLEAVING)
            }
            validateSize(entry, limits, remaining)
            remaining -= entry.size
            if (entry.name == MEDIA_TYPES) {
                mediaTypes = entry
            } else {
                val key = asciiPartKey(validatePartName("/" + entry.name))
                if (items.putIfAbsent(key, entry) != null) {
                    reject(OpcPackageRejection.EQUIVALENT_PARTS)
                }
            }
        }

        val stream = mediaTypes ?: reject(OpcPackageRejection.MISSING_MEDIA_TYPES)
        return PackageEntries(stream, items)
    }

    private fun validateDirectory(entry: ZipEntry) {
        validatePartName("/" + entry.name.removeSuffix("/"))
        if (entry.size != 0L) reject(OpcPackageRejection.INCONSISTENT_PART)
    }

    private fun requireNoPrefixConflicts(items: Map<String, ZipEntry>, checkpoint: () -> Unit) {
        for (key in items.keys) {
            checkpoint()
            var separator = key.lastIndexOf('/')
            while (separator > 0) {
                if (key.substring(startIndex = 0, endIndex = separator) in items) {
                    reject(OpcPackageRejection.PART_PREFIX_CONFLICT)
                }
                separator = key.lastIndexOf('/', separator - 1)
            }
        }
    }

    private fun validateSize(entry: ZipEntry, limits: OpcPackageLimits, remaining: Long) {
        if (entry.method != ZipEntry.STORED && entry.method != ZipEntry.DEFLATED) {
            reject(OpcPackageRejection.UNSUPPORTED_COMPRESSION)
        }
        if (entry.size < 0 || entry.compressedSize < 0 || entry.crc < 0) {
            reject(OpcPackageRejection.INVALID_ZIP)
        }
        if (entry.size > limits.partBytes) reject(OpcPackageRejection.PART_LIMIT)
        if (entry.size > remaining) reject(OpcPackageRejection.TOTAL_LIMIT)
    }

    private fun readPart(zip: ZipFile, entry: ZipEntry, checkpoint: () -> Unit): ByteArray {
        val content = ByteArray(entry.size.toInt())
        val crc = CRC32()
        val input = zip.getInputStream(entry) ?: reject(OpcPackageRejection.INCONSISTENT_PART)
        input.use { stream ->
            var offset = 0
            while (offset < content.size) {
                checkpoint()
                val count =
                    stream.read(
                        content,
                        offset,
                        minOf(a = READ_CHUNK_BYTES, b = content.size - offset),
                    )
                if (count <= 0) reject(OpcPackageRejection.INCONSISTENT_PART)
                crc.update(content, offset, count)
                offset += count
            }
            checkpoint()
            if (stream.read() != -1 || crc.value != entry.crc) {
                reject(OpcPackageRejection.INCONSISTENT_PART)
            }
        }
        return content
    }
}

private const val MAX_NAME_CHARACTERS = 1024
private const val ASCII_LIMIT = 0x80
private const val ASCII_DELETE = 0x7f
private const val ASCII_SPACE = 0x20
private const val HEX_RADIX = 16
private const val ESCAPE_LENGTH = 3
private const val HEX_DIGITS = "0123456789abcdefABCDEF"
private const val PART_NAME_PUNCTUATION = "!$&'()*+,;=:@"

internal fun validatePartName(value: String): String {
    if (value.length !in 2..MAX_NAME_CHARACTERS || value.first() != '/') {
        reject(OpcPackageRejection.INVALID_PART_NAME)
    }
    for (segment in value.substring(1).split('/')) {
        validatePartSegment(segment)
    }
    return value
}

private fun validatePartSegment(segment: String) {
    if (segment.isEmpty() || segment.last() == '.') {
        reject(OpcPackageRejection.INVALID_PART_NAME)
    }
    var index = 0
    while (index < segment.length) {
        val current = segment[index]
        if (current == '%') {
            validateEscapedOctet(segment, index)
            index += ESCAPE_LENGTH
        } else {
            if (current.code >= ASCII_LIMIT) {
                reject(OpcPackageRejection.UNSUPPORTED_INTERNATIONAL_NAME)
            }
            if (!unreserved(current) && current !in PART_NAME_PUNCTUATION) {
                reject(OpcPackageRejection.INVALID_PART_NAME)
            }
            index++
        }
    }
}

private fun validateEscapedOctet(segment: String, index: Int) {
    val end = index + ESCAPE_LENGTH
    if (end > segment.length) reject(OpcPackageRejection.INVALID_PART_NAME)
    val digits = segment.substring(startIndex = index + 1, endIndex = end)
    if (!digits.all { it in HEX_DIGITS }) reject(OpcPackageRejection.INVALID_PART_NAME)
    val octet = digits.toInt(HEX_RADIX)
    if (octet >= ASCII_LIMIT) reject(OpcPackageRejection.UNSUPPORTED_INTERNATIONAL_NAME)
    val decoded = octet.toChar()
    if (unreserved(decoded) || decoded in "/\\" || isAsciiControl(octet)) {
        reject(OpcPackageRejection.INVALID_PART_NAME)
    }
}

private fun isAsciiControl(octet: Int): Boolean = octet < ASCII_SPACE || octet == ASCII_DELETE

private fun unreserved(value: Char): Boolean =
    value in 'a'..'z' || value in 'A'..'Z' || value in '0'..'9' || value in "-._~"

internal fun asciiPartKey(value: String): String =
    buildString(value.length) {
        for (character in value) {
            append(if (character in 'A'..'Z') character + ('a' - 'A') else character)
        }
    }

private fun reject(reason: OpcPackageRejection): Nothing = throw OpcPackageException(reason)
