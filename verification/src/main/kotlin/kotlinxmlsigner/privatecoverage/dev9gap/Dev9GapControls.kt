package kotlinxmlsigner.privatecoverage.dev9gap

import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.HexFormat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking

private const val GAP_ARGUMENT_COUNT: Int = 2
private const val GAP_XML_BYTES: Int = 1_048_576
private const val GAP_KEY_BYTES: Int = 16_384
private const val GAP_SOURCE_SHA: String =
    "5033c6ea95a764873dd99eb8ef1f3bdffa34a2f5935f5e058ba20ccb5ae8be04"
private const val GAP_KEY_SHA: String =
    "2128ab72a6cbbc2de09828bf307dea9d657b55b56bfbd77f80a637b094d01ff4"

internal data class GapInputs(val xml: String, val key: PublicKey)

private data class GapObservation(
    val code: String,
    val hasProtectedPayload: Boolean,
    val xmlUtf16Sha256: String,
)

private data class GapRow(val spec: GapSpec, val isPassed: Boolean, val observed: GapObservation)

/** Public-only consumer: no product friend path, provider registration or private-key material. */
internal object Dev9GapControls {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == GAP_ARGUMENT_COUNT) {
            "Expected frozen XML and X509 public paths."
        }
        val inputs = gapInputs(xmlPath = arguments.first(), keyPath = arguments.last())
        val report = runDev9GapContracts(inputs)
        val output: PrintStream = System.out
        output.println(report)
    }
}

internal suspend fun runDev9GapContracts(
    inputs: GapInputs,
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
): String {
    val cases = dev9GapCases()
    check(cases.size == GAP_CASE_COUNT && cases.map { it.id }.distinct().size == GAP_CASE_COUNT)
    val rows = cases.map { spec -> evaluateGap(spec, inputs, workerDispatcher) }
    val isAllPassed = rows.all { it.isPassed }
    val report = gapReport(rows = rows, isAllPassed = isAllPassed)
    // Print a complete failing report before the fixed terminal assertion; never promote FAIL.
    if (!isAllPassed) {
        val output: PrintStream = System.out
        output.println(report)
        error("The public gap-contract matrix contains failures.")
    }
    return report
}

private suspend fun evaluateGap(
    spec: GapSpec,
    inputs: GapInputs,
    workerDispatcher: CoroutineDispatcher,
): GapRow {
    val xmlHash = gapHash(gapXml(spec, inputs.xml).toByteArray(Charsets.UTF_16BE))
    check(xmlHash == spec.xmlUtf16Sha256) { "The predeclared UTF16 input fingerprint changed." }
    val result = verifyGap(spec = spec, inputs = inputs, workerDispatcher = workerDispatcher)
    val observation =
        GapObservation(
            code = gapObservedCode(result),
            hasProtectedPayload = gapHasPayload(result),
            xmlUtf16Sha256 = xmlHash,
        )
    return try {
        assertGapExpected(expected = spec.expected, result = result)
        GapRow(spec = spec, isPassed = true, observed = observation)
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: IllegalStateException) {
        GapRow(spec = spec, isPassed = false, observed = observation)
    }
}

private fun gapInputs(xmlPath: String, keyPath: String): GapInputs {
    val source = boundedGapBytes(Path.of(xmlPath), GAP_XML_BYTES)
    val publicKey = boundedGapBytes(Path.of(keyPath), GAP_KEY_BYTES)
    check(gapHash(source) == GAP_SOURCE_SHA && gapHash(publicKey) == GAP_KEY_SHA)
    return GapInputs(
        xml = source.decodeToString(throwOnInvalidSequence = true),
        key = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(publicKey)),
    )
}

private fun boundedGapBytes(path: Path, maximum: Int): ByteArray {
    val bytes = Files.newInputStream(path).use { stream -> stream.readNBytes(maximum + 1) }
    check(bytes.isNotEmpty() && bytes.size <= maximum) { "Frozen input missing or excessive." }
    return bytes
}

private fun gapHash(bytes: ByteArray): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

private fun gapReport(rows: List<GapRow>, isAllPassed: Boolean): String {
    val cases =
        rows.joinToString(separator = ",") { row ->
            val status = if (row.isPassed) "PASS" else "FAIL"
            """{"id":"${row.spec.id}","subject":"PUBLIC_FACADE","status":"$status","expected":"${row.spec.expected.code}","observation":{"code":"${row.observed.code}","hasProtectedPayload":${row.observed.hasProtectedPayload},"xmlUtf16BeSha256":"${row.observed.xmlUtf16Sha256}"}}"""
        }
    return """{"completed":true,"allPassed":$isAllPassed,"matrix":"$GAP_MATRIX","matrixSha256":"$GAP_MATRIX_SHA","count":$GAP_CASE_COUNT,"sourceSha256":"$GAP_SOURCE_SHA","publicKeySha256":"$GAP_KEY_SHA","cases":[$cases],"coverageGain":"NOT_INFERRED","ART":"NOT_QUALIFIED"}"""
}
