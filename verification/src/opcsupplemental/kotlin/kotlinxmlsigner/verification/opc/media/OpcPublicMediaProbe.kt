package kotlinxmlsigner.verification.opc.media

import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.OpcPackageOpenException
import kotlinxmlsigner.OpcPackageOpenRejection
import kotlinxmlsigner.OpcPackageVerifier

private const val TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"
private const val RELS_MEDIA = "application/vnd.openxmlformats-package.relationships+xml"
private const val FIXTURE_TIME = 1_780_315_200_000L

/** Exercises public OPC admission for media types with parameters. */
internal fun runMediaAdmission(directory: File): Unit = runBlocking {
    check(directory.mkdir())
    val verifier = OpcPackageVerifier()
    val accepted =
        linkedMapOf(
            "token-parameters" to "Application/+XML; charset=utf-8;revision=v2",
            "quoted-parameters" to ("""application/xml; label="first item"; empty=""" + "\"\""),
            "escaped-parameters" to ("""application/xml; label="a\"b\\c""" + '"'),
            "latin1-quoted" to "application/xml; label=\"caf\u00e9\"",
            "tab-separators" to "application/xml\t;\tcharset=utf-8",
        )
    for ((id, media) in accepted) {
        val opened = verifier.open(fixture(directory, id, media))
        check(opened.partNames() == listOf("/part.xml") && opened.signatures().isEmpty())
        pass(id)
    }
    val rejected =
        linkedMapOf(
            "missing-subtype" to "application/",
            "non-token-type" to "appli cation/xml",
            "missing-semicolon" to "application/xml charset=utf-8",
            "missing-parameter-name" to "application/xml;=utf-8",
            "missing-equals" to "application/xml;charset",
            "missing-parameter-value" to "application/xml;charset=",
            "duplicate-parameter" to "application/xml;charset=utf-8;CHARSET=ascii",
            "unterminated-quoted" to "application/xml;label=\"first",
            "dangling-escape" to "application/xml;label=\"first\\",
            "outside-quoted-profile" to "application/xml;label=\"\u0100\"",
            "outside-escaped-profile" to ("""application/xml;label="\é""" + '"'),
            "trailing-parameter-delimiter" to "application/xml;",
            "relationship-type-on-document" to RELS_MEDIA,
            "relationship-type-with-parameter" to "$RELS_MEDIA; x=y",
        )
    for ((id, media) in rejected) {
        reject(verifier, fixture(directory, id, media), id)
    }
}

private fun fixture(root: File, id: String, media: String): File {
    val result = File(root, "$id.package")
    check(!result.exists())
    val attribute =
        media
            .replace(oldValue = "&", newValue = "&amp;")
            .replace(oldValue = "\"", newValue = "&quot;")
            .replace(oldValue = "\t", newValue = "&#9;")
    val declaration =
        """<Types xmlns="$TYPES"><Default Extension="xml" ContentType="$attribute"/></Types>"""
    val entries = mapOf("[Content_Types].xml" to declaration, "part.xml" to "<payload/>")
    result.outputStream().use { output ->
        ZipOutputStream(output).use { zip ->
            for ((name, text) in entries) {
                zip.putNextEntry(ZipEntry(name).apply { time = FIXTURE_TIME })
                zip.write(text.encodeToByteArray())
                zip.closeEntry()
            }
        }
    }
    return result
}

private suspend fun reject(verifier: OpcPackageVerifier, input: File, id: String) {
    try {
        verifier.open(input)
        error("Unexpected media declaration acceptance for $id.")
    } catch (failure: OpcPackageOpenException) {
        check(failure.reason == OpcPackageOpenRejection.METADATA_REJECTED) {
            "Unexpected media declaration result for $id: " + failure.reason
        }
    }
    pass(id)
}

private fun pass(id: String) = System.out.println("PASS opc-public-media-$id")
