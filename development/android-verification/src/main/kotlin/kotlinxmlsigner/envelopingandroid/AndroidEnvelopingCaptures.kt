package kotlinxmlsigner.envelopingandroid

import java.io.ByteArrayOutputStream
import java.security.PublicKey
import java.util.Base64
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.json.JSONArray
import org.json.JSONObject

/**
 * Bounded return transport contains generated XML and public keys, never the fixture private keys.
 */
internal class AndroidEnvelopingCaptures {
    private val output = ByteArrayOutputStream()
    private val archive = ZipOutputStream(output)
    private val names = linkedSetOf<String>()
    private val entries = JSONArray()

    fun append(id: String, xml: String, publicKey: PublicKey): Unit {
        require(id.matches(Regex("EE(?:00[1-9]|01[0-9]|020)")))
        appendBytes("$id/document.xml", xml.toByteArray(Charsets.UTF_8))
        appendBytes("$id/public-key.x509", publicKey.encoded)
    }

    fun finish(): JSONObject {
        archive.close()
        check(names.size == ENTRIES)
        val bytes = output.toByteArray()
        check(bytes.size <= MAXIMUM_ZIP_BYTES)
        return JSONObject()
            .put("schema", "enveloping-android-generated-public-fixtures-v1")
            .put("count", names.size)
            .put("originalCaptures", ENTRIES / 2)
            .put("sha256", envelopingDigest(bytes))
            .put("bytes", bytes.size)
            .put("entries", entries)
            .put("zipBase64", Base64.getEncoder().encodeToString(bytes))
            .put("privateKeyMaterialIncluded", false)
            .put("independentFullXmlVerification", "PENDING")
    }

    private fun appendBytes(name: String, bytes: ByteArray): Unit {
        check(bytes.size in 1..MAXIMUM_ENTRY_BYTES)
        check(names.add(name) && names.size <= ENTRIES)
        archive.putNextEntry(ZipEntry(name).also { it.time = 0L })
        archive.write(bytes)
        archive.closeEntry()
        entries.put(
            JSONObject()
                .put("name", name)
                .put("bytes", bytes.size)
                .put("sha256", envelopingDigest(bytes)),
        )
    }

    private companion object {
        const val ENTRIES: Int = 40
        const val MAXIMUM_ENTRY_BYTES: Int = 65_536
        const val MAXIMUM_ZIP_BYTES: Int = 131_072
    }
}
