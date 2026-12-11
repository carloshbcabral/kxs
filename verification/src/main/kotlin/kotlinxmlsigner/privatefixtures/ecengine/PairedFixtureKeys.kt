package kotlinxmlsigner.privatefixtures.ecengine

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyPair
import java.security.MessageDigest
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.HexFormat

/** Private synthetic test keys shared byte-for-byte by both native coverage workloads. */
internal object PairedFixtureKeys {
    private val root: Path =
        Path.of(checkNotNull(System.getProperty("kxs.ecengine.pairedFixtureRoot")))
            .toAbsolutePath()
            .normalize()
    private val entries: List<FixtureKeyEntry> =
        Files.readAllLines(root.resolve("SYNTHETIC-KEYS.tsv"), StandardCharsets.UTF_8)
            .map { line ->
                val fields = line.split('\t')
                require(fields.size == FIXTURE_FIELD_COUNT)
                FixtureKeyEntry(
                    id = fields[0],
                    algorithm = fields[1],
                    bits = fields[2].toInt(),
                    publicSha256 = fields[PUBLIC_HASH_COLUMN],
                    privateSha256 = fields[PRIVATE_HASH_COLUMN],
                )
            }
            .also { require(it.size == expectedKeyUses.size) }
    private val counts: MutableMap<String, Int> = HashMap()
    private val used: MutableList<String> = ArrayList()

    @Synchronized
    fun next(algorithm: String, bits: Int): KeyPair {
        val identity = "${algorithm}_$bits"
        val ordinal = (counts[identity] ?: 0) + 1
        counts[identity] = ordinal
        val id = identity + "_" + ordinal.toString().padStart(2, '0')
        check(used.size < expectedKeyUses.size && id == expectedKeyUses[used.size])
        val entry = entries.single { it.id == id }
        check(entry.algorithm == algorithm && entry.bits == bits)
        val publicBytes =
            readKey(id = id, suffix = ".public.x509", expectedHash = entry.publicSha256)
        val privateBytes =
            readKey(id = id, suffix = ".SYNTHETIC.private.pk8", expectedHash = entry.privateSha256)
        val factory = KeyFactory.getInstance(algorithm)
        val result =
            KeyPair(
                factory.generatePublic(X509EncodedKeySpec(publicBytes)),
                factory.generatePrivate(PKCS8EncodedKeySpec(privateBytes)),
            )
        used.add(id)
        return result
    }

    @Synchronized
    fun writeUsage(path: Path): Unit {
        check(used == expectedKeyUses)
        val manifestHash = pairedKeyHash(Files.readAllBytes(root.resolve("SYNTHETIC-KEYS.tsv")))
        val lines = listOf("manifestSha256\t$manifestHash") + used.map { "key\t$it" }
        check(!Files.exists(path))
        Files.writeString(path, lines.joinToString("\n", postfix = "\n"), StandardCharsets.UTF_8)
    }

    private fun readKey(id: String, suffix: String, expectedHash: String): ByteArray {
        require(id.matches(Regex("(?:EC|RSA)_[0-9]{3,4}_[0-9]{2}")))
        val path = root.resolve(id + suffix).normalize()
        check(path.startsWith(root) && Files.size(path) in 1..MAXIMUM_KEY_BYTES)
        return Files.readAllBytes(path).also { bytes ->
            check(pairedKeyHash(bytes) == expectedHash)
        }
    }
}

internal data class FixtureKeyEntry(
    val id: String,
    val algorithm: String,
    val bits: Int,
    val publicSha256: String,
    val privateSha256: String,
)

internal fun pairedKeyHash(bytes: ByteArray): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

internal val expectedKeyUses: List<String> =
    listOf(
        "EC_256_01",
        "EC_384_01",
        "EC_521_01",
        "RSA_2048_01",
        "EC_256_02",
        "RSA_2048_02",
        "EC_256_03",
    )

private const val FIXTURE_FIELD_COUNT: Int = 5
private const val PUBLIC_HASH_COLUMN: Int = 3
private const val PRIVATE_HASH_COLUMN: Int = 4
private const val MAXIMUM_KEY_BYTES: Long = 8192
