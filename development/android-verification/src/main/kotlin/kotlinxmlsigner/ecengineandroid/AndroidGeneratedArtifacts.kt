package kotlinxmlsigner.ecengineandroid

import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.json.JSONArray
import org.json.JSONObject

/** Only generated synthetic XML and public X.509 keys are returned for independent host checks. */
internal class AndroidGeneratedArtifacts {
    private val bytes = ByteArrayOutputStream()
    private val archive = ZipOutputStream(bytes)
    private val names = linkedSetOf<String>()
    private val manifest = JSONArray()

    fun append(name: String, value: ByteArray): Unit {
        require(name.matches(Regex("EI[0-9]{3}/(?:document.xml|public-key.x509)")))
        require(value.size <= MAXIMUM_ENTRY_BYTES)
        check(names.add(name) && names.size <= EXPECTED_COUNT)
        archive.putNextEntry(ZipEntry(name).also { it.time = 0L })
        archive.write(value)
        archive.closeEntry()
        manifest.put(
            JSONObject().put("name", name).put("bytes", value.size).put("sha256", digest(value)),
        )
    }

    fun finish(): JSONObject {
        archive.close()
        check(names.size == EXPECTED_COUNT)
        val output = bytes.toByteArray()
        check(output.size <= MAXIMUM_ZIP_BYTES)
        return JSONObject()
            .put("schema", "ecdsa-android-generated-public-fixtures-v1")
            .put("count", names.size)
            .put("sha256", digest(output))
            .put("bytes", output.size)
            .put("entries", manifest)
            .put("zipBase64", Base64.getEncoder().encodeToString(output))
            .put("privateKeyMaterialIncluded", false)
            .put("independentFullXmlVerification", "PENDING")
    }
}

private const val EXPECTED_COUNT: Int = 240
private const val MAXIMUM_ZIP_BYTES: Int = 262_144
private const val MAXIMUM_ENTRY_BYTES: Int = 65_536
