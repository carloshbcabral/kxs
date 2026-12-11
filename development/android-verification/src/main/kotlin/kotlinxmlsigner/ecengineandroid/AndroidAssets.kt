package kotlinxmlsigner.ecengineandroid

import android.content.Context
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.zip.ZipFile
import org.json.JSONObject

/** Exact own-APK inventory and bounded reads; shared platform AssetManager listings are unused. */
internal class AndroidAssets(private val context: Context) {
    private var hashes: JSONObject? = null

    fun verify(expectedBindingHash: String): JSONObject {
        val bytes = readBounded("runtime-binding.json", BINDING_CAP)
        check(digest(bytes) == expectedBindingHash)
        val binding = JSONObject(bytes.decodeToString(throwOnInvalidSequence = true))
        check(binding.getString("schema") == "ecdsa-engine-android-runtime-v1")
        check(
            binding
                .getString("coordinate")
                .matches(Regex("[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+")),
        )
        val checkedHashes = binding.getJSONObject("assetSha256")
        val expected = checkedHashes.keys().asSequence().toSet()
        check(expected.size == EXPECTED_BOUND_ASSETS)
        check(inventory() == expected + "runtime-binding.json")
        for (name in expected) {
            check(name.matches(Regex(ASSET_NAME_PATTERN)))
            check(digest(readBounded(name, BINDING_CAP)) == checkedHashes.getString(name))
        }
        hashes = checkedHashes
        return binding
    }

    fun interop(name: String): ByteArray {
        require(
            name.matches(
                Regex(
                    "IR[0-9]{3}/(?:signedinfo.c14n|signature.xml-raw|signature.der|public-key.x509)",
                ),
            ),
        )
        val path = "interop/$name"
        val bytes = readBounded(path, INTEROP_CAP)
        check(digest(bytes) == checkNotNull(hashes).getString(path))
        return bytes
    }

    private fun inventory(): Set<String> =
        ZipFile(context.applicationInfo.sourceDir).use { archive ->
            val allNames = hashSetOf<String>()
            val names = linkedSetOf<String>()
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

    private fun readBounded(name: String, cap: Int): ByteArray =
        context.assets.open(name).use { input ->
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(4096)
            var count = input.read(buffer)
            while (count >= 0) {
                check(output.size().toLong() + count <= cap.toLong())
                output.write(buffer, 0, count)
                count = input.read(buffer)
            }
            output.toByteArray()
        }
}

internal fun digest(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()

private const val EXPECTED_BOUND_ASSETS: Int = 75
private const val BINDING_CAP: Int = 131_072
private const val INTEROP_CAP: Int = 8192
private const val ASSET_NAME_PATTERN: String =
    "(?:interop/IR[0-9]{3}/(?:signedinfo[.]c14n|signature[.]xml-raw|signature[.]der|public-key[.]x509)|(?:android|codec|engine)-matrix[.]json)"
