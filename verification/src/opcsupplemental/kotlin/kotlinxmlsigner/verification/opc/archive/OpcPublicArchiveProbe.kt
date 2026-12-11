package kotlinxmlsigner.verification.opc.archive

import java.io.File
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.OpcPackageLimits
import kotlinxmlsigner.OpcPackageOpenException
import kotlinxmlsigner.OpcPackageOpenRejection
import kotlinxmlsigner.OpcPackageVerifier

private const val DOCUMENT = "part.xml"
private const val ARCHIVE_EPOCH = 1_780_315_200_000L
private const val MEDIA_NAME = "[Content_Types].xml"
private const val MEDIA_XML =
    """<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>"""
private const val PART_XML = "<part/>"

/** Executes the public archive admission matrix in a fresh directory. */
internal fun runArchiveAdmission(directory: File): Unit = runBlocking {
    check(directory.mkdir())
    checkBoundaryPackages(directory)
    checkArchiveRejections(directory)
}

private suspend fun checkBoundaryPackages(directory: File) {
    val file =
        archive(
            directory,
            "stored-and-deflated",
            listOf(
                Entry(name = MEDIA_NAME, content = MEDIA_XML),
                Entry(name = "dir/", content = ""),
                Entry(name = "dir/Book%20Data.xml", content = PART_XML, isStored = true),
                Entry(name = "dir/empty.xml", content = ""),
            ),
        )
    val original = file.readBytes()
    val exactBytes =
        (MEDIA_XML.encodeToByteArray().size + PART_XML.encodeToByteArray().size).toLong()
    val exactLimits =
        OpcPackageLimits(
            maxArchiveBytes = original.size.toLong(),
            maxEntries = 4,
            maxPartBytes = MEDIA_XML.encodeToByteArray().size,
            maxExpandedBytes = exactBytes,
        )
    val snapshot = OpcPackageVerifier(exactLimits).open(file)
    check(snapshot.partNames().toSet() == setOf("/dir/Book%20Data.xml", "/dir/empty.xml"))
    check(snapshot.signatures().isEmpty())
    check(file.readBytes().contentEquals(original))
    pass("exact-directory-stored-deflated")

    val limits =
        linkedMapOf(
            "compressed-byte-limit" to OpcPackageLimits(maxArchiveBytes = original.size - 1L),
            "entry-count-limit" to OpcPackageLimits(maxEntries = 3),
            "part-byte-limit" to OpcPackageLimits(maxPartBytes = exactLimits.maxPartBytes - 1),
            "expanded-byte-limit" to OpcPackageLimits(maxExpandedBytes = exactBytes - 1),
        )
    for ((id, budget) in limits) {
        checkRejection(
            verifier = OpcPackageVerifier(budget),
            file = file,
            id = id,
            reason = OpcPackageOpenRejection.RESOURCE_LIMIT,
        )
    }
}

private suspend fun checkArchiveRejections(directory: File) {
    val media = Entry(name = MEDIA_NAME, content = MEDIA_XML)
    val fixtures =
        linkedMapOf(
            "missing-media-types" to listOf(Entry(name = DOCUMENT, content = PART_XML)),
            "equivalent-part-names" to
                listOf(
                    media,
                    Entry(name = DOCUMENT, content = PART_XML),
                    Entry(name = "PART.xml", content = ""),
                ),
            "part-prefix-conflict" to
                listOf(
                    media,
                    Entry(name = "dir", content = ""),
                    Entry(name = "dir/$DOCUMENT", content = PART_XML),
                ),
            "nonempty-directory" to listOf(media, Entry(name = "dir/", content = PART_XML)),
            "trailing-dot-segment" to
                listOf(media, Entry(name = "dir./$DOCUMENT", content = PART_XML)),
            "incomplete-percent-encoding" to
                listOf(media, Entry(name = "part%2.xml", content = PART_XML)),
            "noncanonical-percent-encoding" to
                listOf(media, Entry(name = "part%41.xml", content = PART_XML)),
            "international-part-outside-profile" to
                listOf(media, Entry(name = "part%C3%A9.xml", content = PART_XML)),
            "interleaving-outside-profile" to
                listOf(media, Entry(name = "$DOCUMENT/[0].last.piece", content = PART_XML)),
        )
    val verifier = OpcPackageVerifier()
    for ((id, entries) in fixtures) {
        checkRejection(
            verifier = verifier,
            file = archive(directory, id, entries),
            id = id,
            reason = OpcPackageOpenRejection.ARCHIVE_REJECTED,
        )
    }
    val plainText = File(directory, "plain-text.package").apply { writeText("Not a ZIP archive.") }
    checkRejection(
        verifier = verifier,
        file = plainText,
        id = "plain-text",
        reason = OpcPackageOpenRejection.ARCHIVE_REJECTED,
    )
}

private data class Entry(val name: String, val content: String, val isStored: Boolean = false)

private fun archive(directory: File, id: String, entries: List<Entry>): File {
    val file = File(directory, "$id.package")
    check(!file.exists())
    file.outputStream().use { output ->
        ZipOutputStream(output).use { zip ->
            for (entry in entries) writeEntry(zip, entry)
        }
    }
    return file
}

private fun writeEntry(zip: ZipOutputStream, entry: Entry) {
    val bytes = entry.content.encodeToByteArray()
    val zipEntry = ZipEntry(entry.name).apply { time = ARCHIVE_EPOCH }
    if (entry.isStored) {
        zipEntry.method = ZipEntry.STORED
        zipEntry.size = bytes.size.toLong()
        zipEntry.compressedSize = zipEntry.size
        zipEntry.crc = CRC32().apply { update(bytes) }.value
    }
    zip.putNextEntry(zipEntry)
    zip.write(bytes)
    zip.closeEntry()
}

private suspend fun checkRejection(
    verifier: OpcPackageVerifier,
    file: File,
    id: String,
    reason: OpcPackageOpenRejection,
) {
    try {
        verifier.open(file)
        error("Unexpected package admission for $id.")
    } catch (failure: OpcPackageOpenException) {
        check(failure.reason == reason) { "Unexpected rejection for $id: " + failure.reason }
    }
    pass(id)
}

private fun pass(id: String) = System.out.println("PASS opc-public-archive-$id")
