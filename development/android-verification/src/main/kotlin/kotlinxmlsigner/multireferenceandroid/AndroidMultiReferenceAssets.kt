package kotlinxmlsigner.multireferenceandroid

import android.content.Context
import java.io.ByteArrayOutputStream
import java.security.KeyFactory
import java.security.KeyPair
import java.security.MessageDigest
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.zip.ZipFile
import org.json.JSONObject

/** Exact bound assets; all key material is synthetic and independently publicly declared. */
internal class AndroidMultiReferenceAssets(private val context: Context) {
    private var hashes: JSONObject? = null

    fun verify(expectedHash: String): JSONObject {
        require(expectedHash.matches(Regex("[a-f0-9]{64}")))
        val bytes = readBounded("runtime-binding.json")
        check(multiReferenceDigest(bytes) == expectedHash)
        val binding = JSONObject(bytes.decodeToString(throwOnInvalidSequence = true))
        check(binding.getString("schema") == "multireference-android-runtime-v1")
        check(binding.getString("profile") == "MultiReference")
        val bound = binding.getJSONObject("assetSha256")
        val names = bound.keys().asSequence().toSet()
        check(names == expectedNames() && names.size == BOUND_ASSETS)
        ZipFile(context.applicationInfo.sourceDir).use { archive ->
            val all = hashSetOf<String>()
            val assets = linkedSetOf<String>()
            val entries = archive.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                check(all.add(entry.name))
                if (!entry.isDirectory && entry.name.startsWith("assets/")) {
                    check(assets.add(entry.name.removePrefix("assets/")))
                    check(assets.size <= BOUND_ASSETS + 1)
                }
            }
            check(assets == names + "runtime-binding.json")
        }
        for (name in names) {
            check(multiReferenceDigest(readBounded(name)) == bound.getString(name))
        }
        hashes = bound
        return binding
    }

    fun data(name: String): ByteArray {
        require(name.matches(Regex(ASSET_NAME_PATTERN)) && name in expectedNames())
        val bytes = readBounded(name)
        check(multiReferenceDigest(bytes) == checkNotNull(hashes).getString(name))
        return bytes
    }

    fun text(name: String): String = data(name).decodeToString(throwOnInvalidSequence = true)

    private fun readBounded(name: String): ByteArray =
        context.assets.open(name).use { input ->
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(4096)
            var count = input.read(buffer)
            while (count >= 0) {
                check(output.size().toLong() + count <= ASSET_CAP.toLong())
                output.write(buffer, 0, count)
                count = input.read(buffer)
            }
            output.toByteArray().also { check(it.isNotEmpty()) }
        }

    private fun expectedNames(): Set<String> =
        setOf(
            "assets/concurrent-first.xml",
            "assets/concurrent-second.xml",
            "assets/default.xml",
            "assets/duplicate-id.xml",
            "assets/existing-signature.xml",
            "assets/flat16.xml",
            "assets/flat17.xml",
            "assets/foreign-prefix.xml",
            "assets/manifest.xml",
            "goldens/manifest.json",
            "goldens/output-placeholder.xml",
            "goldens/reference-A.xml",
            "goldens/reference-B.xml",
            "goldens/signed-info.xml",
            "matrix.json",
            "host-observations.tsv",
            "public-fixture-declaration.tsv",
            "paired/SYNTHETIC-KEYS.tsv",
        ) +
            multiReferenceRoles.flatMap { role ->
                listOf("paired/$role.public.x509", "paired/$role.SYNTHETIC.private.pk8")
            }
}

/** Checks the existing seven-role declaration before the first product operation. */
internal class MultiReferencePairedKeys(private val assets: AndroidMultiReferenceAssets) {
    private val pairs: Map<String, KeyPair> = load()

    fun pair(role: String): KeyPair = checkNotNull(pairs[role])

    fun usage(): String =
        (listOf(
                "manifestSha256\t${multiReferenceDigest(assets.data("paired/SYNTHETIC-KEYS.tsv"))}",
            ) + multiReferenceRoles.map { "key\t$it" })
            .joinToString("\n", postfix = "\n")

    private fun load(): Map<String, KeyPair> {
        val manifest =
            assets
                .text("paired/SYNTHETIC-KEYS.tsv")
                .lineSequence()
                .filter { it.isNotEmpty() }
                .toList()
        check(manifest.size == multiReferenceRoles.size)
        val result = linkedMapOf<String, KeyPair>()
        for ((index, line) in manifest.withIndex()) {
            val fields = line.split('\t')
            check(fields.size == KEY_MANIFEST_FIELDS && fields[0] == multiReferenceRoles[index])
            val role = fields[0]
            check(role.startsWith("${fields[1]}_${fields[2]}_"))
            val publicBytes = assets.data("paired/$role.public.x509")
            val privateBytes = assets.data("paired/$role.SYNTHETIC.private.pk8")
            check(multiReferenceDigest(publicBytes) == fields[KEY_MANIFEST_PUBLIC_HASH_INDEX])
            check(multiReferenceDigest(privateBytes) == fields[KEY_MANIFEST_PRIVATE_HASH_INDEX])
            val factory = KeyFactory.getInstance(fields[1])
            result[role] =
                KeyPair(
                    factory.generatePublic(X509EncodedKeySpec(publicBytes)),
                    factory.generatePrivate(PKCS8EncodedKeySpec(privateBytes)),
                )
        }
        val declaration = assets.text("public-fixture-declaration.tsv")
        check(declaration.endsWith("\n") && !declaration.endsWith("\n\n"))
        val rows = declaration.dropLast(1).split('\n')
        check(rows.size == PUBLIC_DECLARATION_LINES && rows[0] == "kxs-detached-public-fixture-v2")
        check(
            rows[1] ==
                "sourceSyntheticManifestSha256\t${multiReferenceDigest(assets.data("paired/SYNTHETIC-KEYS.tsv"))}",
        )
        for ((index, role) in multiReferenceRoles.withIndex()) {
            val fields = rows[index + 2].split('\t')
            val encoded = checkNotNull(result[role]).public.encoded
            val parts = role.split('_')
            check(
                fields.size == PUBLIC_DECLARATION_FIELDS &&
                    fields[0] == role &&
                    fields[1] == parts[0] &&
                    fields[2] == parts[1],
            )
            check(
                fields[PUBLIC_CURVE_INDEX] == if (parts[0] == "EC") "secp${parts[1]}r1" else "NONE",
            )
            check(
                fields[PUBLIC_LENGTH_INDEX] == encoded.size.toString() &&
                    fields[PUBLIC_HASH_INDEX] == multiReferenceDigest(encoded),
            )
            check(fields[PUBLIC_BASE64_INDEX] == Base64.getEncoder().encodeToString(encoded))
        }
        return result
    }
}

internal fun multiReferenceDigest(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()

private val multiReferenceRoles: List<String> =
    listOf(
        "EC_256_01",
        "EC_384_01",
        "EC_521_01",
        "RSA_2048_01",
        "EC_256_02",
        "RSA_2048_02",
        "EC_256_03",
    )
private const val BOUND_ASSETS: Int = 32
private const val ASSET_CAP: Int = 131_072

private const val ASSET_NAME_PATTERN: String =
    "(?:assets/(?:concurrent-first|concurrent-second|default|duplicate-id|existing-signature|flat16|flat17|foreign-prefix|manifest)[.]xml|goldens/(?:manifest[.]json|(?:output-placeholder|reference-A|reference-B|signed-info)[.]xml)|matrix[.]json|host-observations[.]tsv|public-fixture-declaration[.]tsv|paired/(?:SYNTHETIC-KEYS[.]tsv|(?:EC_[0-9]{3}|RSA_[0-9]{4})_[0-9]{2}[.](?:public[.]x509|SYNTHETIC[.]private[.]pk8)))"

private const val KEY_MANIFEST_FIELDS: Int = 5
private const val KEY_MANIFEST_PUBLIC_HASH_INDEX: Int = 3
private const val KEY_MANIFEST_PRIVATE_HASH_INDEX: Int = 4
private const val PUBLIC_DECLARATION_LINES: Int = 9
private const val PUBLIC_DECLARATION_FIELDS: Int = 7
private const val PUBLIC_CURVE_INDEX: Int = 3
private const val PUBLIC_LENGTH_INDEX: Int = 4
private const val PUBLIC_HASH_INDEX: Int = 5
private const val PUBLIC_BASE64_INDEX: Int = 6
