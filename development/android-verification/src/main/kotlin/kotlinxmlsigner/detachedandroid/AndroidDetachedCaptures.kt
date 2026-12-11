package kotlinxmlsigner.detachedandroid

import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinxmlsigner.privatefixtures.detached.DETACHED_URI
import kotlinxmlsigner.privatefixtures.detached.DetachedBody
import kotlinxmlsigner.privatefixtures.detached.DetachedCapture
import org.json.JSONArray
import org.json.JSONObject

/** Separate bounded archives contain public captures only; empty raw resources are preserved. */
internal class AndroidDetachedCaptures {
    private val portable = DetachedPublicArchive(expectedEntries = PORTABLE_ENTRIES)
    private val opaque = DetachedPublicArchive(expectedEntries = OPAQUE_ENTRIES)
    private val captured: MutableSet<Int> = linkedSetOf()

    fun append(value: DetachedCapture): Unit {
        check(value.id.matches(Regex("DD[0-9]{3}")) && value.referenceUri == DETACHED_URI)
        val number = value.id.removePrefix("DD").toInt()
        check(number in 1..ORIGINALS || number == OPAQUE_ID)
        check(captured.add(number))
        val body =
            if (number == OPAQUE_ID) {
                DetachedBody.ALL256
            } else {
                DetachedBody.entries[(number - 1) % BODY_COUNT]
            }
        check(value.content.size == body.size && detachedDigest(value.content) == body.sha256)
        val selected = if (number == OPAQUE_ID) opaque else portable
        selected.append(name = "${value.id}/document.xml", bytes = value.xml.encodeToByteArray())
        selected.append(name = "${value.id}/public-key.x509", bytes = value.publicKey.encoded)
        selected.append(name = "${value.id}/resource.bin", bytes = value.content)
        selected.append(
            name = "${value.id}/reference-uri.txt",
            bytes = value.referenceUri.encodeToByteArray(),
        )
    }

    fun finish(): JSONObject {
        check(captured == (1..ORIGINALS).toSet() + OPAQUE_ID)
        return JSONObject()
            .put("schema", "detached-android-generated-public-fixtures-v1")
            .put("portable", portable.finish())
            .put("opaque", opaque.finish())
            .put("originalCaptures", ORIGINALS)
            .put("opaqueSupplements", 1)
            .put("privateKeyMaterialIncluded", false)
            .put("independentFullXmlVerification", "PENDING")
    }

    private companion object {
        const val ORIGINALS: Int = 40
        const val OPAQUE_ID: Int = 192
        const val BODY_COUNT: Int = 4
        const val PORTABLE_ENTRIES: Int = 160
        const val OPAQUE_ENTRIES: Int = 4
    }
}

private class DetachedPublicArchive(private val expectedEntries: Int) {
    private val output = ByteArrayOutputStream()
    private val archive = ZipOutputStream(output)
    private val names: MutableSet<String> = linkedSetOf()
    private val entries = JSONArray()

    fun append(name: String, bytes: ByteArray): Unit {
        check(bytes.size <= MAXIMUM_ENTRY_BYTES)
        check(bytes.isNotEmpty() || name.endsWith("/resource.bin"))
        check(names.add(name) && names.size <= expectedEntries)
        archive.putNextEntry(ZipEntry(name).also { it.time = 0L })
        archive.write(bytes)
        archive.closeEntry()
        entries.put(
            JSONObject()
                .put("name", name)
                .put("bytes", bytes.size)
                .put("sha256", detachedDigest(bytes)),
        )
    }

    fun finish(): JSONObject {
        archive.close()
        check(names.size == expectedEntries)
        val bytes = output.toByteArray()
        check(bytes.size <= MAXIMUM_ZIP_BYTES)
        return JSONObject()
            .put("count", names.size)
            .put("sha256", detachedDigest(bytes))
            .put("bytes", bytes.size)
            .put("entries", entries)
            .put("zipBase64", Base64.getEncoder().encodeToString(bytes))
    }

    private companion object {
        const val MAXIMUM_ENTRY_BYTES: Int = 65_536
        const val MAXIMUM_ZIP_BYTES: Int = 262_144
    }
}
