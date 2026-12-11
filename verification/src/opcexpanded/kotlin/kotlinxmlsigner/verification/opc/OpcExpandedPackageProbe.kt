package kotlinxmlsigner.verification.opc

import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.OpcPackageOpenException
import kotlinxmlsigner.OpcPackageOpenRejection
import kotlinxmlsigner.OpcPackageVerifier

private const val TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"
private const val RELS = "http://schemas.openxmlformats.org/package/2006/relationships"
private const val XML_DEFAULT = """<Default Extension="xml" ContentType="application/xml"/>"""
private const val ZIP_TIME = 1_780_315_200_000L
private const val DOCUMENT = "part.xml"
private const val PAYLOAD_XML = "<payload/>"
private val payload = mapOf(DOCUMENT to PAYLOAD_XML)

internal object OpcExpandedPackageProbe {
    @JvmStatic
    fun main(arguments: Array<String>) {
        OpcPackageProbe.main(arguments)
        val root = ownedChild(File(arguments.single()), "metadata")
        runBlocking {
            val verifier = OpcPackageVerifier()
            checkPositivePackages(root, verifier)
            checkMediaRejections(root, verifier)
            checkRelationshipRejections(root, verifier)
        }
    }
}

private suspend fun checkPositivePackages(root: File, verifier: OpcPackageVerifier) {
    val formats =
        listOf(
            Triple(
                first = "OPC014",
                second = "word/document.xml",
                third = "wordprocessingml.document",
            ),
            Triple(first = "OPC015", second = "xl/workbook.xml", third = "spreadsheetml.sheet"),
            Triple(
                first = "OPC016",
                second = "ppt/presentation.xml",
                third = "presentationml.presentation",
            ),
        )
    for ((id, part, media) in formats) {
        val mime = "application/vnd.openxmlformats-officedocument.$media.main+xml"
        val declaration = XML_DEFAULT + """<Override PartName="/$part" ContentType="$mime"/>"""
        val packageFile =
            fixture(
                root = root,
                id = id,
                media = types(declaration).encodeToByteArray(),
                parts = mapOf(part to PAYLOAD_XML, "_rels/.rels" to relationships(link(part))),
            )
        val snapshot = verifier.open(packageFile)
        check(snapshot.signatures().isEmpty())
        check("/$part" in snapshot.partNames())
        pass(id)
    }
    val utf16 =
        ("\uFEFF" + """<?xml version="1.0" encoding="UTF-16"?>""" + types(XML_DEFAULT)).toByteArray(
            Charsets.UTF_16LE,
        )
    val encoded = verifier.open(fixture(root, "OPC017", utf16))
    check(encoded.partNames() == listOf("/part.xml"))
    pass("OPC017")
}

private suspend fun checkMediaRejections(root: File, verifier: OpcPackageVerifier) {
    val declarations =
        linkedMapOf(
            "OPC018" to "<Unexpected/>",
            "OPC019" to "",
            "OPC020" to """<Default Extension="xml"/>""",
            "OPC021" to """<Default Extension="xml" ContentType="invalid"/>""",
            "OPC022" to """<Default ContentType="text/xml"/>""",
            "OPC023" to (XML_DEFAULT + """<Default Extension="XML" ContentType="text/xml"/>"""),
            "OPC024" to
                (XML_DEFAULT +
                    """<Override PartName="/part.xml" ContentType="text/xml"/>""" +
                    """<Override PartName="/PART.xml" ContentType="text/plain"/>"""),
            "OPC025" to
                (XML_DEFAULT + """<Override PartName="/missing.xml" ContentType="text/xml"/>"""),
            "OPC026" to (XML_DEFAULT + """<Override ContentType="text/xml"/>"""),
            "OPC027" to """<Default Extension="xml" ContentType="text/xml" Extra="value"/>""",
        )
    for ((id, declaration) in declarations) {
        checkRejection(verifier, fixture(root, id, types(declaration).encodeToByteArray()), id)
    }
    val missingMedia = fixture(root, "OPC028", parts = mapOf("part.bin" to "binary"))
    checkRejection(verifier, missingMedia, "OPC028")
    val malformed = fixture(root, "OPC029", "<Types".encodeToByteArray())
    checkRejection(verifier, malformed, "OPC029")
}

private suspend fun checkRelationshipRejections(root: File, verifier: OpcPackageVerifier) {
    val declarations =
        linkedMapOf(
            "OPC030" to link(DOCUMENT) + link(DOCUMENT),
            "OPC031" to link("missing.xml"),
            "OPC032" to link(target = DOCUMENT, extra = " TargetMode=\"Other\""),
        )
    for ((id, declaration) in declarations) {
        val parts = payload + ("_rels/.rels" to relationships(declaration))
        checkRejection(verifier, fixture(root, id, parts = parts), id)
    }
    val missingSource =
        payload + ("word/_rels/document.xml.rels" to relationships(link("/part.xml")))
    checkRejection(verifier, fixture(root, "OPC033", parts = missingSource), "OPC033")
}

private fun types(children: String): String = """<Types xmlns="$TYPES">$children</Types>"""

private fun relationships(children: String): String =
    """<Relationships xmlns="$RELS">$children</Relationships>"""

private fun link(target: String, extra: String = ""): String =
    """<Relationship Id="rId1" Type="urn:kxs:opc:document" Target="$target"$extra/>"""

private fun fixture(
    root: File,
    id: String,
    media: ByteArray = types(XML_DEFAULT).encodeToByteArray(),
    parts: Map<String, String> = payload,
): File {
    val file = File(root, "$id.package")
    check(!file.exists())
    val entries =
        mapOf("[Content_Types].xml" to media) + parts.mapValues { it.value.encodeToByteArray() }
    file.outputStream().use { output ->
        ZipOutputStream(output).use { zip ->
            for ((name, bytes) in entries) {
                zip.putNextEntry(ZipEntry(name).apply { time = ZIP_TIME })
                zip.write(bytes)
                zip.closeEntry()
            }
        }
    }
    return file
}

private suspend fun checkRejection(verifier: OpcPackageVerifier, file: File, id: String) {
    try {
        verifier.open(file)
        error("Unexpected package admission for $id.")
    } catch (failure: OpcPackageOpenException) {
        check(failure.reason == OpcPackageOpenRejection.METADATA_REJECTED) {
            "Unexpected package admission result for $id: " + failure.reason
        }
    }
    pass(id)
}

private fun pass(id: String) = System.out.println("PASS $id")
