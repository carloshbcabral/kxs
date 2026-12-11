package kotlinxmlsigner.verification.certificate

import java.io.DataInputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.security.MessageDigest
import kotlinx.coroutines.runBlocking

private const val MATRIX = "crl-direct-offline"
private const val EXPECTED_ROWS = 43
private const val CASE_ID_WIDTH = 3
private const val MANIFEST_COLUMNS = 3
private const val MANIFEST_LIMIT = 4_096
private const val CERTIFICATE_LIMIT = 16_384
private const val CRL_LIMIT = 131_072
private val fixtureLimits =
    linkedMapOf(
        "DIRECT_COMPLETE.der" to CRL_LIMIT,
        "ISSUER.der" to CERTIFICATE_LIMIT,
        "LISTED.der" to CERTIFICATE_LIMIT,
        "UNLISTED.der" to CERTIFICATE_LIMIT,
        "FOREIGN.der" to CERTIFICATE_LIMIT,
        "DIRECT_EMPTY.der" to CRL_LIMIT,
        "DIRECT_REVOKED_WITHOUT_REASON.der" to CRL_LIMIT,
        "OTHER_CA.der" to CERTIFICATE_LIMIT,
        "NO_NEXT_UPDATE_LISTED.der" to CRL_LIMIT,
        "NO_NEXT_UPDATE_EMPTY.der" to CRL_LIMIT,
        "CRL_BOUNDARY_ISSUER.der" to CERTIFICATE_LIMIT,
        "CRL_BOUNDARY_TARGET.der" to CERTIFICATE_LIMIT,
        "UTC_TO_GENERALIZED.der" to CRL_LIMIT,
        "GENERALIZED_CRL_NUMBER.der" to CRL_LIMIT,
        "CRL_RSA_ISSUER.der" to CERTIFICATE_LIMIT,
        "CRL_RSA_TARGET.der" to CERTIFICATE_LIMIT,
        "CRL_RSA_RENEWED_ISSUER.der" to CERTIFICATE_LIMIT,
        "CRL_EC_ISSUER.der" to CERTIFICATE_LIMIT,
        "CRL_EC_TARGET.der" to CERTIFICATE_LIMIT,
        "CRL_CERTIFICATE_HOLD.der" to CRL_LIMIT,
        "CRL_DELTA.der" to CRL_LIMIT,
        "CRL_FRESHEST.der" to CRL_LIMIT,
        "CRL_ONLY_USER_CERTIFICATES.der" to CRL_LIMIT,
        "CRL_RSA_SHA384.der" to CRL_LIMIT,
        "CRL_ECDSA_SHA256.der" to CRL_LIMIT,
    )

internal object RunOfflineCrlContracts {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == 2) { "Supply the public corpus directory and manifest digest." }
        val root = Path.of(arguments[0]).toAbsolutePath().normalize()
        val fixtures = readCrlFixtures(root, expectedManifest = arguments[1])
        val rows =
            OfflineCrlPublicCases(fixtures::getValue).observe() +
                OfflineCrlOptionalCases(fixtures::getValue).observe() +
                OfflineCrlBoundaryCases(fixtures::getValue).observe() +
                OfflineCrlIssuerCases(fixtures::getValue).observe() +
                OfflineCrlHoldCases(fixtures::getValue).observe() +
                observeDirectCrlPrecedence(fixtures::getValue)
        check(rows.size == EXPECTED_ROWS)
        val json =
            rows
                .mapIndexed { index, observation ->
                    val id = "CRL" + (index + 1).toString().padStart(CASE_ID_WIDTH, '0')
                    check(observation.matches(Regex("[A-Z][A-Z0-9_]+")))
                    """{"id":"$id","status":"PASS","observation":"$observation"}"""
                }
                .joinToString(",")
        System.out.println(
            """{"completed":true,"allPassed":true,"matrix":"$MATRIX","cases":[$json]}""",
        )
    }
}

private fun readCrlFixtures(root: Path, expectedManifest: String): Map<String, ByteArray> {
    val manifest = readBoundedCrlFixture(root.resolve("PUBLIC-CORPUS.tsv"), MANIFEST_LIMIT)
    check(hashCrlFixture(manifest) == expectedManifest) { "CRL corpus manifest differs." }
    val lines =
        manifest.decodeToString(throwOnInvalidSequence = true).lines().filter { it.isNotEmpty() }
    check(lines.firstOrNull() == "id\tbytes\tsha256") { "CRL manifest schema differs." }
    val rows = lines.drop(1).map { it.split('\t') }
    check(
        rows.all { it.size == MANIFEST_COLUMNS } &&
            rows.map { it.first() } == fixtureLimits.keys.toList(),
    ) {
        "CRL fixture membership or order differs."
    }
    return rows.associate { (name, length, sha256) ->
        val bytes = readBoundedCrlFixture(root.resolve(name), fixtureLimits.getValue(name))
        check(bytes.size == length.toInt() && hashCrlFixture(bytes) == sha256) {
            "CRL fixture differs."
        }
        name to bytes
    }
}

private fun readBoundedCrlFixture(path: Path, limit: Int): ByteArray {
    check(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
    val size = Files.size(path)
    check(size in 1..limit.toLong()) { "CRL fixture size exceeds its bounds." }
    val bytes = ByteArray(size.toInt())
    DataInputStream(Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)).use { stream ->
        stream.readFully(bytes)
        check(stream.read() == -1) { "CRL fixture changed during its bounded read." }
    }
    return bytes
}

private fun hashCrlFixture(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
