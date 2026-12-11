package kotlinxmlsigner.verification.certificate

import java.io.DataInputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.security.MessageDigest
import kotlinx.coroutines.runBlocking

private const val MATRIX = "crl-embedded-chronology"
private const val EXPECTED_ROWS = 21
private const val ARGUMENT_COUNT = 4
private const val CANONICAL_FIXTURE = 0
private const val TSA_FIXTURE = 1
private const val TOKEN_FIXTURE = 4
private const val CASE_ID_WIDTH = 3
private const val MANIFEST_COLUMNS = 3
private const val MANIFEST_LIMIT = 2_048
private const val BASE_MANIFEST_LIMIT = 4_096
private const val FIXTURE_LIMIT = 16_384
private val inputOrder =
    listOf(
        "CANONICAL_INPUT.xml",
        "TSA.der",
        "ISSUER.der",
        "ROOT.der",
        "TIMESTAMP_TOKEN.der",
        "CRL_EMPTY.der",
        "INTERMEDIATE_CRL_EMPTY.der",
        "CRL_REVOKED.der",
    )

internal object RunEmbeddedCrlChronologyContracts {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == ARGUMENT_COUNT) {
            "Supply the chronology and direct CRL corpus directories and manifest digests."
        }
        val root = Path.of(arguments[0]).toAbsolutePath().normalize()
        val fixtures = readFixtures(root, expectedManifest = arguments[1])
        val baseRoot = Path.of(arguments[2]).toAbsolutePath().normalize()
        val unrelatedAnchor = readUnrelatedAnchor(baseRoot, expectedManifest = arguments[3])
        val rows =
            observeEmbeddedCrlChronology(fixtures) +
                observeEmbeddedTimestampInputs(
                    canonical = fixtures[CANONICAL_FIXTURE],
                    token = fixtures[TOKEN_FIXTURE],
                    certificate = fixtures[TSA_FIXTURE],
                ) +
                observeEmbeddedCrlPath(inputOrder.zip(fixtures).toMap(), unrelatedAnchor) +
                observeTimestampBudgets(
                    canonical = fixtures[CANONICAL_FIXTURE],
                    token = fixtures[TOKEN_FIXTURE],
                    certificate = fixtures[TSA_FIXTURE],
                )
        check(rows.size == EXPECTED_ROWS)
        val json =
            rows
                .mapIndexed { index, observation ->
                    val id = "ECRL" + (index + 1).toString().padStart(CASE_ID_WIDTH, '0')
                    check(observation.matches(Regex("[A-Z][A-Z0-9_]+")))
                    """{"id":"$id","status":"PASS","observation":"$observation"}"""
                }
                .joinToString(",")
        System.out.println(
            """{"completed":true,"allPassed":true,"matrix":"$MATRIX","cases":[$json]}""",
        )
    }
}

private fun readFixtures(root: Path, expectedManifest: String): List<ByteArray> {
    val manifest = readFixture(root.resolve("PUBLIC-CORPUS.tsv"), MANIFEST_LIMIT)
    check(hashFixture(manifest) == expectedManifest) { "Embedded chronology manifest differs." }
    val lines =
        manifest.decodeToString(throwOnInvalidSequence = true).lines().filter { it.isNotEmpty() }
    check(lines.firstOrNull() == "id\tbytes\tsha256") {
        "Embedded chronology manifest schema differs."
    }
    val rows = lines.drop(1).map { it.split('\t') }
    check(rows.all { it.size == MANIFEST_COLUMNS } && rows.map { it.first() } == inputOrder) {
        "Embedded chronology fixture membership or order differs."
    }
    return rows.map { (name, length, hash) ->
        val bytes = readFixture(root.resolve(name), FIXTURE_LIMIT)
        check(bytes.size == length.toInt() && hashFixture(bytes) == hash) {
            "Embedded chronology fixture differs."
        }
        bytes
    }
}

private fun readUnrelatedAnchor(root: Path, expectedManifest: String): ByteArray {
    val manifest = readFixture(root.resolve("PUBLIC-CORPUS.tsv"), BASE_MANIFEST_LIMIT)
    check(hashFixture(manifest) == expectedManifest) { "Direct CRL manifest differs." }
    val lines = manifest.decodeToString(throwOnInvalidSequence = true).lines()
    check(lines.firstOrNull() == "id\tbytes\tsha256") { "Direct CRL manifest schema differs." }
    val name = "OTHER_CA.der"
    val record = lines.single { it.startsWith("$name\t") }.split('\t')
    check(record.size == MANIFEST_COLUMNS) { "Shared CA fixture record differs." }
    val bytes = readFixture(root.resolve(name), FIXTURE_LIMIT)
    check(bytes.size == record[1].toInt() && hashFixture(bytes) == record[2]) {
        "Shared CA fixture differs."
    }
    return bytes
}

private fun readFixture(path: Path, limit: Int): ByteArray {
    check(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
    val size = Files.size(path)
    check(size in 1..limit.toLong())
    val bytes = ByteArray(size.toInt())
    DataInputStream(Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)).use { stream ->
        stream.readFully(bytes)
        check(stream.read() == -1) {
            "Embedded chronology fixture changed during its bounded read."
        }
    }
    return bytes
}

private fun hashFixture(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
