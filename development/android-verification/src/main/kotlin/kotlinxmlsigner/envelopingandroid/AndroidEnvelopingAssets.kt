package kotlinxmlsigner.envelopingandroid

import android.content.Context
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.zip.ZipFile
import org.json.JSONObject

/**
 * Exact test-APK asset inventory; synthetic fixture keys are read only through their bound names.
 */
internal class AndroidEnvelopingAssets(private val context: Context) {
    private var hashes: JSONObject? = null

    fun verify(expectedHash: String): JSONObject {
        val bytes = readBounded("runtime-binding.json", BINDING_CAP)
        check(envelopingDigest(bytes) == expectedHash)
        val binding = JSONObject(bytes.decodeToString(throwOnInvalidSequence = true))
        check(binding.getString("schema") == "enveloping-android-runtime-v1")
        check(binding.getString("profile") == "Enveloping")
        val bound = binding.getJSONObject("assetSha256")
        val names = bound.keys().asSequence().toSet()
        check(names.size == EXPECTED_BOUND_ASSETS)
        check(inventory() == names + "runtime-binding.json")
        for (name in names) {
            check(name.matches(Regex(ASSET_NAME_PATTERN)))
            check(envelopingDigest(readBounded(name, BINDING_CAP)) == bound.getString(name))
        }
        hashes = bound
        return binding
    }

    fun data(name: String): ByteArray {
        require(name.matches(Regex(ASSET_NAME_PATTERN)))
        val bytes = readBounded(name, DATA_CAP)
        check(envelopingDigest(bytes) == checkNotNull(hashes).getString(name))
        return bytes
    }

    fun text(name: String): String = data(name).decodeToString(throwOnInvalidSequence = true)

    private fun inventory(): Set<String> =
        ZipFile(context.applicationInfo.sourceDir).use { archive ->
            val names = linkedSetOf<String>()
            val allNames = hashSetOf<String>()
            val entries = archive.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                check(allNames.add(entry.name))
                if (!entry.isDirectory && entry.name.startsWith("assets/")) {
                    check(names.add(entry.name.removePrefix("assets/")))
                    check(names.size <= EXPECTED_BOUND_ASSETS + 1)
                }
            }
            names
        }

    private fun readBounded(name: String, maximum: Int): ByteArray =
        context.assets.open(name).use { input ->
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(4096)
            var count = input.read(buffer)
            while (count >= 0) {
                check(output.size().toLong() + count <= maximum.toLong())
                output.write(buffer, 0, count)
                count = input.read(buffer)
            }
            output.toByteArray()
        }
}

internal fun envelopingDigest(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()

private const val EXPECTED_BOUND_ASSETS: Int = 18
private const val BINDING_CAP: Int = 131_072
private const val DATA_CAP: Int = 8192
private const val ASSET_NAME_PATTERN: String =
    "(?:enveloping/(?:a[.]xml|b[.]xml|observations[.]tsv)|paired/(?:SYNTHETIC-KEYS[.]tsv|(?:EC_[0-9]{3}|RSA_[0-9]{4})_[0-9]{2}[.](?:public[.]x509|SYNTHETIC[.]private[.]pk8)))"
