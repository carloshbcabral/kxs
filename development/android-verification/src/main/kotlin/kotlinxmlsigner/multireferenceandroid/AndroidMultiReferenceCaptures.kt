package kotlinxmlsigner.multireferenceandroid

import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Base64
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinxmlsigner.privatefixtures.multireference.MultiCapture
import kotlinxmlsigner.privatefixtures.multireference.MultiCapturePlan
import kotlinxmlsigner.privatefixtures.multireference.MultiTotals
import org.json.JSONArray
import org.json.JSONObject

/** Only public artifacts are exported; portable and opaque origins remain separate. */
internal class AndroidMultiReferenceCaptures(private val keys: MultiReferencePairedKeys) {
    private val portable = MultiReferencePublicArchive(MultiTotals.CAPTURES * FILES_PER_CAPTURE)
    private val opaque = MultiReferencePublicArchive(FILES_PER_CAPTURE)
    private var position = 0
    private var references = 0
    private var isOpaqueCaptured = false

    fun append(value: MultiCapture): Unit {
        val selected =
            if (value.isOpaque) {
                check(
                    !isOpaqueCaptured && value.id == "K01" && position == MultiCapturePlan.ids.size,
                )
                isOpaqueCaptured = true
                opaque
            } else {
                check(
                    position < MultiCapturePlan.ids.size &&
                        value.id == MultiCapturePlan.ids[position],
                )
                position++
                references += value.targets.size
                portable
            }
        check(value.targets.map { it.id } == MultiCapturePlan.targets(value.id))
        val recipe = MultiCapturePlan.recipe(value.id)
        check(value.algorithm == recipe.algorithm)
        val encoded = value.publicKey.encoded
        if (!value.isOpaque) {
            check(MessageDigest.isEqual(encoded, keys.pair(recipe.role).public.encoded))
        }
        selected.append("${value.id}/document.xml", value.xml.encodeToByteArray())
        selected.append("${value.id}/public-key.x509", encoded)
        selected.append("${value.id}/targets.tsv", targets(value).encodeToByteArray())
    }

    fun finish(): JSONObject {
        check(position == MultiTotals.CAPTURES && references == MultiTotals.PORTABLE_REFERENCES)
        check(isOpaqueCaptured)
        return JSONObject()
            .put("schema", "multireference-android-generated-public-fixtures-v1")
            .put("portable", portable.finish())
            .put("opaque", opaque.finish())
            .put("originalCaptures", position)
            .put("opaqueSupplements", 1)
            .put("portableReferences", references)
            .put("opaqueReferences", 2)
            .put("privateKeyMaterialIncluded", false)
            .put("independentFullXmlVerification", "PENDING")
    }

    private fun targets(value: MultiCapture): String = buildString {
        append("same-document-multireference-targets-v1\n")
        append("signatureAlgorithm\t${value.algorithm.uri}\n")
        value.targets.forEachIndexed { index, target ->
            val location = target.location
            val parent = checkNotNull(location.expectedParentName)
            val fields =
                listOf(
                    index.toString(),
                    "#${target.id}",
                    location.elementPath.joinToString("."),
                    location.expectedName.namespaceUri,
                    location.expectedName.localName,
                    parent.namespaceUri,
                    parent.localName,
                )
            check(fields.none { it.any { character -> character in "\t\r\n" } })
            append(fields.joinToString("\t"))
            append('\n')
        }
    }
}

private class MultiReferencePublicArchive(private val expectedEntries: Int) {
    private val output = ByteArrayOutputStream()
    private val archive = ZipOutputStream(output)
    private val names: MutableSet<String> = linkedSetOf()
    private val entries = JSONArray()

    fun append(name: String, bytes: ByteArray): Unit {
        check(bytes.isNotEmpty() && bytes.size <= ENTRY_CAP)
        check(names.add(name) && names.size <= expectedEntries)
        archive.putNextEntry(ZipEntry(name).also { it.time = 0L })
        archive.write(bytes)
        archive.closeEntry()
        entries.put(
            JSONObject()
                .put("name", name)
                .put("bytes", bytes.size)
                .put("sha256", multiReferenceDigest(bytes)),
        )
    }

    fun finish(): JSONObject {
        archive.close()
        check(names.size == expectedEntries)
        val bytes = output.toByteArray()
        check(bytes.size <= ZIP_CAP)
        return JSONObject()
            .put("count", names.size)
            .put("bytes", bytes.size)
            .put("sha256", multiReferenceDigest(bytes))
            .put("entries", entries)
            .put("zipBase64", Base64.getEncoder().encodeToString(bytes))
    }
}

private const val FILES_PER_CAPTURE: Int = 3
private const val ENTRY_CAP: Int = 65_536
private const val ZIP_CAP: Int = 262_144
