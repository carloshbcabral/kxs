package kotlinxmlsigner.verification.certificate

import java.io.DataInputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.security.MessageDigest
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.evidence.certificate.OcspRequestCodec
import kotlinxmlsigner.evidence.certificate.OcspRequestException
import kotlinxmlsigner.evidence.certificate.OcspRequestRejection

private const val MATRIX = "ocsp-request-sha256"
private const val MANIFEST_COLUMNS = 3
private const val MANIFEST_LIMIT = 2048
private const val CERTIFICATE_LIMIT = 16_384
private const val WAIT_SECONDS = 5L
private const val WAIT_MILLIS = WAIT_SECONDS * 1000
private const val EXPECTED_ROWS = 34
private const val ROOT = "ROOT.der"
private const val INTERMEDIATE = "INTERMEDIATE.der"
private const val TIMESTAMP = "TIMESTAMP.der"
private const val ROOT_REQUEST = "ROOT_INTERMEDIATE_REQUEST.der"
private const val TIMESTAMP_REQUEST = "INTERMEDIATE_TIMESTAMP_REQUEST.der"
private const val DEPTH_AT = "DEPTH_AT.der"
private const val DEPTH_OVER = "DEPTH_OVER.der"
private const val NODES_AT = "NODES_AT.der"
private const val NODES_OVER = "NODES_OVER.der"
private const val LAYOUT_V1 = "LAYOUT_V1.der"
private const val SERIAL_WIDE = "SERIAL_21_OCTETS.der"
private const val SERIAL_ZERO = "SERIAL_ZERO.der"
private const val SERIAL_NEGATIVE = "SERIAL_NEGATIVE.der"
private const val OUTER_SIGNATURE_TYPE = "OUTER_SIGNATURE_TYPE.der"
private const val OUTER_ALGORITHM_TYPE = "OUTER_ALGORITHM_TYPE.der"
private const val SPKI_EXTRA = "SPKI_EXTRA_FIELD.der"
private const val SPKI_ALGORITHM = "SPKI_ALGORITHM_TYPE.der"
private const val SPKI_EMPTY_KEY = "SPKI_EMPTY_KEY.der"
private const val SPKI_PADDED_KEY = "SPKI_PADDED_KEY.der"
private const val TRAILING_OCTET = "TRAILING_OCTET.der"

internal object RunOcspRequestContracts {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == 2) { "Supply the public corpus directory and manifest digest." }
        val root = Path.of(arguments[0]).toAbsolutePath().normalize()
        val fixtures = readOcspFixtures(root, expectedManifest = arguments[1])
        val codec = OcspRequestCodec()
        val rows =
            observeCanonicalRequests(codec, fixtures) +
                observeInputBounds(codec, fixtures) +
                observeStructureBounds(codec, fixtures) +
                observeRequestLifecycle(fixtures) +
                observeSchemaConformance(codec, fixtures)
        check(rows.size == EXPECTED_ROWS)
        val json =
            rows.joinToString(",") { (id, observation) ->
                """{"id":"$id","status":"PASS","observation":"$observation"}"""
            }
        System.out.println(
            """{"completed":true,"allPassed":true,"matrix":"$MATRIX","cases":[$json]}""",
        )
    }
}

private suspend fun observeCanonicalRequests(
    codec: OcspRequestCodec,
    fixtures: Map<String, ByteArray>,
): List<Pair<String, String>> {
    val root = fixtures.getValue(ROOT)
    val intermediate = fixtures.getValue(INTERMEDIATE)
    val timestamp = fixtures.getValue(TIMESTAMP)
    val expected = fixtures.getValue(ROOT_REQUEST)
    val first = codec.encodeSha256(targetCertificateDer = intermediate, issuerCertificateDer = root)
    check(first.contentEquals(expected))
    val second =
        codec.encodeSha256(targetCertificateDer = timestamp, issuerCertificateDer = intermediate)
    check(second.contentEquals(fixtures.getValue(TIMESTAMP_REQUEST)))
    val repeated =
        codec.encodeSha256(targetCertificateDer = intermediate, issuerCertificateDer = root)
    check(first !== repeated)
    first.fill(0)
    check(repeated.contentEquals(expected))
    return listOf(
        "O001" to "ROOT_INTERMEDIATE_DER_MATCH",
        "O002" to "INTERMEDIATE_TIMESTAMP_DER_MATCH",
        "O003" to "RESULT_OWNERSHIP",
    )
}

private suspend fun observeInputBounds(
    codec: OcspRequestCodec,
    fixtures: Map<String, ByteArray>,
): List<Pair<String, String>> {
    val empty = byteArrayOf()
    val emptySequence = byteArrayOf(0x30, 0)
    val atLimit = ByteArray(CERTIFICATE_LIMIT)
    val overLimit = ByteArray(CERTIFICATE_LIMIT + 1)
    val invalid = OcspRequestRejection.INVALID_CERTIFICATE
    val limit = OcspRequestRejection.INPUT_LIMIT
    val target = fixtures.getValue(INTERMEDIATE)
    val issuer = fixtures.getValue(ROOT)
    expectRejection(codec = codec, inputTarget = empty, inputIssuer = issuer, expected = invalid)
    expectRejection(codec = codec, inputTarget = target, inputIssuer = empty, expected = invalid)
    expectRejection(
        codec = codec,
        inputTarget = emptySequence,
        inputIssuer = issuer,
        expected = invalid,
    )
    expectRejection(
        codec = codec,
        inputTarget = target,
        inputIssuer = emptySequence,
        expected = invalid,
    )
    expectRejection(codec = codec, inputTarget = atLimit, inputIssuer = issuer, expected = invalid)
    expectRejection(codec = codec, inputTarget = target, inputIssuer = atLimit, expected = invalid)
    val gated = OcspRequestCodec(workerDispatcher = ForbiddenOcspDispatch)
    expectRejection(codec = gated, inputTarget = overLimit, inputIssuer = issuer, expected = limit)
    expectRejection(codec = gated, inputTarget = target, inputIssuer = overLimit, expected = limit)
    return listOf(
        "O004" to "TARGET_EMPTY",
        "O005" to "ISSUER_EMPTY",
        "O006" to "TARGET_EMPTY_DER_SEQUENCE",
        "O007" to "ISSUER_EMPTY_DER_SEQUENCE",
        "O008" to "TARGET_AT_BYTE_LIMIT",
        "O009" to "ISSUER_AT_BYTE_LIMIT",
        "O010" to "TARGET_OVER_BYTE_LIMIT",
        "O011" to "ISSUER_OVER_BYTE_LIMIT",
    )
}

private suspend fun observeStructureBounds(
    codec: OcspRequestCodec,
    fixtures: Map<String, ByteArray>,
): List<Pair<String, String>> {
    val target = fixtures.getValue(INTERMEDIATE)
    val issuer = fixtures.getValue(ROOT)
    val invalid = OcspRequestRejection.INVALID_CERTIFICATE
    val limit = OcspRequestRejection.STRUCTURE_LIMIT
    val depthAt = fixtures.getValue(DEPTH_AT)
    val depthOver = fixtures.getValue(DEPTH_OVER)
    val nodesAt = fixtures.getValue(NODES_AT)
    val nodesOver = fixtures.getValue(NODES_OVER)
    expectRejection(codec = codec, inputTarget = depthAt, inputIssuer = issuer, expected = invalid)
    expectRejection(codec = codec, inputTarget = target, inputIssuer = depthAt, expected = invalid)
    expectRejection(codec = codec, inputTarget = depthOver, inputIssuer = issuer, expected = limit)
    expectRejection(codec = codec, inputTarget = target, inputIssuer = depthOver, expected = limit)
    expectRejection(codec = codec, inputTarget = nodesAt, inputIssuer = issuer, expected = invalid)
    expectRejection(codec = codec, inputTarget = target, inputIssuer = nodesAt, expected = invalid)
    expectRejection(codec = codec, inputTarget = nodesOver, inputIssuer = issuer, expected = limit)
    expectRejection(codec = codec, inputTarget = target, inputIssuer = nodesOver, expected = limit)
    return listOf(
        "O012" to "TARGET_AT_DEPTH_LIMIT",
        "O013" to "ISSUER_AT_DEPTH_LIMIT",
        "O014" to "TARGET_OVER_DEPTH_LIMIT",
        "O015" to "ISSUER_OVER_DEPTH_LIMIT",
        "O016" to "TARGET_AT_NODE_LIMIT",
        "O017" to "ISSUER_AT_NODE_LIMIT",
        "O018" to "TARGET_OVER_NODE_LIMIT",
        "O019" to "ISSUER_OVER_NODE_LIMIT",
    )
}

private suspend fun expectRejection(
    codec: OcspRequestCodec,
    inputTarget: ByteArray,
    inputIssuer: ByteArray,
    expected: OcspRequestRejection,
) {
    try {
        codec.encodeSha256(targetCertificateDer = inputTarget, issuerCertificateDer = inputIssuer)
    } catch (failure: OcspRequestException) {
        check(failure.reason == expected && failure.cause == null) {
            "Expected typed OCSP rejection $expected, observed ${failure.reason}."
        }
        return
    }
    error("Expected typed OCSP rejection $expected.")
}

private suspend fun observeRequestLifecycle(
    fixtures: Map<String, ByteArray>,
): List<Pair<String, String>> = coroutineScope {
    val worker = OcspGateDispatcher()
    val codec = OcspRequestCodec(workerDispatcher = worker)
    val target = fixtures.getValue(INTERMEDIATE).copyOf()
    val issuer = fixtures.getValue(ROOT).copyOf()
    val request =
        async(start = CoroutineStart.UNDISPATCHED) {
            codec.encodeSha256(targetCertificateDer = target, issuerCertificateDer = issuer)
        }
    target.fill(0)
    issuer.fill(0)
    worker.release()
    check(request.await().contentEquals(fixtures.getValue(ROOT_REQUEST)))

    val cancelled =
        async(start = CoroutineStart.UNDISPATCHED) {
            codec.encodeSha256(
                targetCertificateDer = fixtures.getValue(INTERMEDIATE),
                issuerCertificateDer = fixtures.getValue(ROOT),
            )
        }
    cancelled.cancel()
    worker.release()
    cancelled.join()
    check(cancelled.isCancelled)

    val entry =
        async(start = CoroutineStart.UNDISPATCHED) {
            currentCoroutineContext().cancel()
            codec.encodeSha256(
                targetCertificateDer = fixtures.getValue(INTERMEDIATE),
                issuerCertificateDer = fixtures.getValue(ROOT),
            )
        }
    entry.join()
    check(entry.isCancelled && worker.isEmpty())
    listOf(
        "O020" to "OWNED_WORKER_SNAPSHOT",
        "O021" to "CANCELLED_BEFORE_WORKER",
        "O022" to "CANCELLED_AT_ENTRY",
    )
}

private data class CertificateSchemaCase(
    val id: String,
    val observation: String,
    val fixture: String,
)

private val targetSchemaRejections =
    listOf(
        CertificateSchemaCase(
            id = "O025",
            observation = "TARGET_SERIAL_OVER_WIDTH",
            fixture = SERIAL_WIDE,
        ),
        CertificateSchemaCase(
            id = "O026",
            observation = "TARGET_ZERO_SERIAL",
            fixture = SERIAL_ZERO,
        ),
        CertificateSchemaCase(
            id = "O027",
            observation = "TARGET_NEGATIVE_SERIAL",
            fixture = SERIAL_NEGATIVE,
        ),
        CertificateSchemaCase(
            id = "O028",
            observation = "TARGET_OUTER_SIGNATURE_FIELD_TYPE",
            fixture = OUTER_SIGNATURE_TYPE,
        ),
        CertificateSchemaCase(
            id = "O029",
            observation = "TARGET_OUTER_ALGORITHM_FIELD_TYPE",
            fixture = OUTER_ALGORITHM_TYPE,
        ),
    )

private val issuerSchemaRejections =
    listOf(
        CertificateSchemaCase(
            id = "O030",
            observation = "ISSUER_SPKI_CARDINALITY",
            fixture = SPKI_EXTRA,
        ),
        CertificateSchemaCase(
            id = "O031",
            observation = "ISSUER_SPKI_ALGORITHM_FIELD_TYPE",
            fixture = SPKI_ALGORITHM,
        ),
        CertificateSchemaCase(
            id = "O032",
            observation = "ISSUER_KEY_EMPTY_BIT_STRING",
            fixture = SPKI_EMPTY_KEY,
        ),
        CertificateSchemaCase(
            id = "O033",
            observation = "ISSUER_KEY_NON_BYTE_ALIGNED",
            fixture = SPKI_PADDED_KEY,
        ),
    )

private suspend fun observeSchemaConformance(
    codec: OcspRequestCodec,
    fixtures: Map<String, ByteArray>,
): List<Pair<String, String>> {
    val validTarget = fixtures.getValue(INTERMEDIATE)
    val validIssuer = fixtures.getValue(ROOT)
    val versionOne = fixtures.getValue(LAYOUT_V1)
    val targetRequest =
        codec.encodeSha256(targetCertificateDer = versionOne, issuerCertificateDer = validIssuer)
    check(targetRequest.contentEquals(fixtures.getValue(ROOT_REQUEST)))
    val issuerRequest =
        codec.encodeSha256(
            targetCertificateDer = fixtures.getValue(TIMESTAMP),
            issuerCertificateDer = versionOne,
        )
    check(issuerRequest.contentEquals(fixtures.getValue(TIMESTAMP_REQUEST)))

    val invalid = OcspRequestRejection.INVALID_CERTIFICATE
    val rejectedTargets = targetSchemaRejections.map { (id, observation, fixture) ->
        expectRejection(
            codec = codec,
            inputTarget = fixtures.getValue(fixture),
            inputIssuer = validIssuer,
            expected = invalid,
        )
        id to observation
    }
    val rejectedIssuers = issuerSchemaRejections.map { (id, observation, fixture) ->
        expectRejection(
            codec = codec,
            inputTarget = validTarget,
            inputIssuer = fixtures.getValue(fixture),
            expected = invalid,
        )
        id to observation
    }
    expectRejection(
        codec = codec,
        inputTarget = fixtures.getValue(TRAILING_OCTET),
        inputIssuer = validIssuer,
        expected = invalid,
    )
    return listOf("O023" to "V1_TARGET_DER_MATCH", "O024" to "V1_ISSUER_DER_MATCH") +
        rejectedTargets +
        rejectedIssuers +
        ("O034" to "TARGET_TRAILING_INPUT")
}

private object ForbiddenOcspDispatch : CoroutineDispatcher() {
    override fun dispatch(context: CoroutineContext, block: Runnable) {
        error("The oversized OCSP input reached the worker dispatcher.")
    }
}

private class OcspGateDispatcher : CoroutineDispatcher() {
    private val tasks = LinkedBlockingQueue<Runnable>()

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        tasks.add(block)
    }

    fun isEmpty(): Boolean = tasks.isEmpty()

    fun release() {
        val task = checkNotNull(tasks.poll(WAIT_SECONDS, TimeUnit.SECONDS))
        val worker = Thread(task, "ocsp-corpus-worker")
        worker.isDaemon = true
        worker.start()
        worker.join(WAIT_MILLIS)
        check(!worker.isAlive) { "OCSP corpus worker did not finish." }
    }
}

private fun readOcspFixtures(root: Path, expectedManifest: String): Map<String, ByteArray> {
    val manifest = readBoundedFile(root.resolve("PUBLIC-CORPUS.tsv"), MANIFEST_LIMIT)
    check(hashFixture(manifest) == expectedManifest) { "OCSP corpus manifest differs." }
    val lines =
        manifest.decodeToString(throwOnInvalidSequence = true).lines().filter { it.isNotEmpty() }
    check(lines.firstOrNull() == "id\tbytes\tsha256") { "OCSP manifest schema differs." }
    val expectedNames =
        listOf(
            ROOT,
            INTERMEDIATE,
            TIMESTAMP,
            ROOT_REQUEST,
            TIMESTAMP_REQUEST,
            DEPTH_AT,
            DEPTH_OVER,
            NODES_AT,
            NODES_OVER,
            LAYOUT_V1,
            SERIAL_WIDE,
            SERIAL_ZERO,
            SERIAL_NEGATIVE,
            OUTER_SIGNATURE_TYPE,
            OUTER_ALGORITHM_TYPE,
            SPKI_EXTRA,
            SPKI_ALGORITHM,
            SPKI_EMPTY_KEY,
            SPKI_PADDED_KEY,
            TRAILING_OCTET,
        )
    val rows = lines.drop(1).map { it.split('\t') }
    check(rows.all { it.size == MANIFEST_COLUMNS } && rows.map { it.first() } == expectedNames) {
        "OCSP fixture membership or order differs."
    }
    return rows.associate { (name, length, sha256) ->
        val bytes = readBoundedFile(root.resolve(name), CERTIFICATE_LIMIT)
        check(bytes.size == length.toInt() && hashFixture(bytes) == sha256) {
            "OCSP fixture differs."
        }
        name to bytes
    }
}

private fun readBoundedFile(path: Path, limit: Int): ByteArray {
    check(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
    val size = Files.size(path)
    check(size in 1..limit.toLong()) { "OCSP fixture size exceeds its bounds." }
    val bytes = ByteArray(size.toInt())
    DataInputStream(Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)).use { stream ->
        stream.readFully(bytes)
        check(stream.read() == -1) { "OCSP fixture changed during its bounded read." }
    }
    return bytes
}

private fun hashFixture(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
