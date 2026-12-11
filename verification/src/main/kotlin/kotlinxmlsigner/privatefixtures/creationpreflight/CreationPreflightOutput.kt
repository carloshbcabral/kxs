package kotlinxmlsigner.privatefixtures.creationpreflight

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.security.MessageDigest

/** Writes only public signature/canonical inputs, counters and closed codes, never key material. */
internal fun freezeCanonicalInputs(
    output: File,
    inputs: CreationCanonicalInputs,
    broadXml: String,
): Unit {
    val reference = File(output, "reference.c14n")
    val signedInfo = File(output, "signedinfo.c14n")
    val positive = File(output, "positive-created.xml")
    writeNew(file = reference, bytes = inputs.reference)
    writeNew(file = signedInfo, bytes = inputs.signedInfo)
    writeNew(file = positive, bytes = broadXml.encodeToByteArray())
    check(reference.readBytes().contentEquals(inputs.reference))
    check(signedInfo.readBytes().contentEquals(inputs.signedInfo))
    val generation = inputs.generationBytes
    val metrics =
        """{"schema":"creation-cumulative-canonical-metrics-v1","oracle":"JDK27_JSR105_VALIDATED_CACHE_STREAMS","referenceBytes":${inputs.reference.size},"signedInfoBytes":${inputs.signedInfo.size},"generationBytes":$generation,"completeBytes":${generation.toLong() * CANONICAL_PASSES},"referenceSha256":"${hash(inputs.reference)}","signedInfoSha256":"${hash(inputs.signedInfo)}","positiveXmlSha256":"${hash(positive.readBytes())}","limitedProductCallsStarted":false,"keyMaterialPersisted":false,"android":false}"""
    writeNew(file = File(output, "measurement-freeze.json"), bytes = metrics.encodeToByteArray())
}

internal fun writeRows(
    output: File,
    rows: List<CreationPreflightObservation>,
    isCompleted: Boolean,
): Unit {
    val name = if (isCompleted) "observations.tsv" else "partial-${rows.size}.tsv"
    val text =
        rows.joinToString(separator = "\n", postfix = "\n") { row ->
            listOf(
                    row.id,
                    row.expectedCode,
                    creationFailureCode(result = row.result),
                    row.privateMathReads.toString(),
                    row.privateMetadataReads.toString(),
                    row.privateEncodingReads.toString(),
                    row.isOracleValidated.toString(),
                    row.isPassing.toString(),
                )
                .joinToString(separator = "\t")
        }
    writeNew(file = File(output, name), bytes = text.encodeToByteArray())
    if (isCompleted) {
        val summary =
            """{"schema":"creation-cumulative-private-access-result-v1","completed":true,"count":${rows.size},"allPassed":${rows.all { row -> row.isPassing }},"measurementFreezeSha256":"${hash(File(output, "measurement-freeze.json").readBytes())}","wireSha256":"${hash(text.encodeToByteArray())}","android":false,"hardwareKeystore":false,"qualityQualified":false}"""
        writeNew(file = File(output, "summary.json"), bytes = summary.encodeToByteArray())
    }
}

private fun writeNew(file: File, bytes: ByteArray): Unit {
    Files.write(file.toPath(), bytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
}

private fun hash(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
