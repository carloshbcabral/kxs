package kotlinxmlsigner.verification.certificate

import java.io.DataInputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.security.MessageDigest
import kotlinx.coroutines.runBlocking

private const val MATRIX = "embedded-revocation-offline"
private const val EXPECTED_ROWS = 20
private const val CASE_ID_WIDTH = 3
private const val MANIFEST_COLUMNS = 3
private const val MANIFEST_LIMIT = 2_048
private const val FIXTURE_LIMIT = 16_384
private val inputOrder =
    listOf(
        "CANONICAL_INPUT.xml",
        "TSA.der",
        "ISSUER.der",
        "ROOT.der",
        "OCSP_GOOD.der",
        "TIMESTAMP_TOKEN.der",
        "CRL_EMPTY.der",
        "INTERMEDIATE_CRL_EMPTY.der",
        "CRL_REVOKED.der",
    )

internal object RunEmbeddedRevocationContracts {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == 2) { "Supply the corpus directory and manifest digest." }
        val root = Path.of(arguments[0]).toAbsolutePath().normalize()
        val rows = observeEmbeddedRevocation(readFixtures(root, expectedManifest = arguments[1]))
        check(rows.size == EXPECTED_ROWS)
        val json =
            rows
                .mapIndexed { index, observation ->
                    val id = "ECRV" + (index + 1).toString().padStart(CASE_ID_WIDTH, '0')
                    check(observation.matches(Regex("[A-Z][A-Z0-9_]+")))
                    """{"id":"$id","status":"PASS","observation":"$observation"}"""
                }
                .joinToString(",")
        System.out.println(
            """{"completed":true,"allPassed":true,"matrix":"$MATRIX","cases":[$json]}""",
        )
    }
}

private fun readFixtures(root: Path, expectedManifest: String): Map<String, ByteArray> {
    val manifest = readFixture(root.resolve("PUBLIC-CORPUS.tsv"), MANIFEST_LIMIT)
    check(hashFixture(manifest) == expectedManifest) { "Embedded revocation manifest differs." }
    val lines =
        manifest.decodeToString(throwOnInvalidSequence = true).lines().filter { it.isNotEmpty() }
    check(lines.firstOrNull() == "id\tbytes\tsha256") {
        "Embedded revocation manifest schema differs."
    }
    val rows = lines.drop(1).map { it.split('\t') }
    check(rows.all { it.size == MANIFEST_COLUMNS } && rows.map { it.first() } == inputOrder) {
        "Embedded revocation fixture membership or order differs."
    }
    return rows.associate { (name, length, hash) ->
        val bytes = readFixture(root.resolve(name), FIXTURE_LIMIT)
        check(bytes.size == length.toInt() && hashFixture(bytes) == hash) {
            "Embedded revocation fixture differs."
        }
        name to bytes
    }
}

private fun readFixture(path: Path, limit: Int): ByteArray {
    check(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
    val size = Files.size(path)
    check(size in 1..limit.toLong())
    val bytes = ByteArray(size.toInt())
    DataInputStream(Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)).use { stream ->
        stream.readFully(bytes)
        check(stream.read() == -1) {
            "Embedded revocation fixture changed during its bounded read."
        }
    }
    return bytes
}

private fun hashFixture(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
