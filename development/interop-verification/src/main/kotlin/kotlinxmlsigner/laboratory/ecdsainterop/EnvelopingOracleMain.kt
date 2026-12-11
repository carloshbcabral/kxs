package kotlinxmlsigner.laboratory.ecdsainterop

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Security
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import org.apache.xml.security.Init

/** Independent host-only verification of twenty actual enveloping XML/public-key captures. */
public object EnvelopingOracleMain {
    private const val ARGUMENTS: Int = 2
    private const val CAPTURES: Int = 20
    private const val CAPTURE_FILES: Int = 2
    private const val PAYLOADS: Int = 2
    private const val SCENARIOS: Int = 3
    private const val NATIVE_BOOLEANS: Int = 3
    private const val RSA_BITS: Int = 2048
    private const val MAX_XML: Long = 1_048_576
    private const val MAX_KEY: Long = 8192
    private const val RSA_SHA256: String = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    private const val ECDSA_PREFIX: String = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha"
    private const val EXCLUSIVE: String = "http://www.w3.org/2001/10/xml-exc-c14n#"
    private val HASHES: List<Int> = listOf(256, 384, 512)
    private val CURVES: List<Int> = listOf(256, 384, 521)

    /** Takes an actual capture directory and a new owned output directory; no private key input. */
    @JvmStatic
    public fun main(arguments: Array<String>): Unit {
        require(arguments.size == ARGUMENTS)
        val captures = Path.of(arguments[0]).toAbsolutePath().normalize()
        val output = Path.of(arguments[1]).toAbsolutePath().normalize()
        require(Files.isDirectory(captures, LinkOption.NOFOLLOW_LINKS))
        require(!Files.exists(output, LinkOption.NOFOLLOW_LINKS))
        val expectedIds = (1..CAPTURES).map { "EE" + it.toString().padStart(3, '0') }
        val actualIds =
            Files.list(captures).use { paths ->
                paths
                    .filter { Files.isDirectory(it, LinkOption.NOFOLLOW_LINKS) }
                    .map { it.fileName.toString() }
                    .toList()
            }
        require(actualIds.size == CAPTURES && actualIds.toSet() == expectedIds.toSet())
        Files.createDirectory(output)
        val providers = Security.getProviders().toList()
        Init.init()
        parserControls()
        val rows = verifyCaptures(captures, output, expectedIds)
        val after = Security.getProviders().toList()
        check(providers.size == after.size && providers.indices.all { providers[it] === after[it] })
        check(rows == CAPTURES * SCENARIOS)
        writeSummary(output, rows)
        System.out.println(
            "ENVELOPING_ORACLE_PASS_CAPTURES20_ROWS60_BOOLEANS180_PROVIDERS_UNCHANGED",
        )
    }

    private fun verifyCaptures(captures: Path, output: Path, ids: List<String>): Int {
        var rows = 0
        Files.newBufferedWriter(
                output.resolve("observations.tsv"),
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE_NEW,
            )
            .use { writer ->
                for ((index, id) in ids.withIndex()) {
                    val input = readCapture(captures.resolve(id), id, index)
                    val bytes = readCaptureBytes(input.files.xml, MAX_XML)
                    val keyBytes = readCaptureBytes(input.files.publicKey, MAX_KEY)
                    check(creationHash(bytes) == input.files.xmlSha256)
                    check(creationHash(keyBytes) == input.files.publicKeySha256)
                    val key =
                        KeyFactory.getInstance(input.algorithms.key)
                            .generatePublic(X509EncodedKeySpec(keyBytes))
                    validateKey(key, index)
                    val observations =
                        envelopingObservations(
                            id = id,
                            original = bytes,
                            key = key,
                            expectedSignatureUri = input.algorithms.signature,
                        )
                    check(observations.size == SCENARIOS)
                    for (observation in observations) {
                        writer.write(observationLine(input, observation))
                        writer.newLine()
                        writer.flush()
                        rows++
                    }
                }
            }
        return rows
    }

    private fun readCapture(directory: Path, id: String, index: Int): CreationInput {
        val names =
            Files.list(directory).use { paths -> paths.map { it.fileName.toString() }.toList() }
        require(
            names.size == CAPTURE_FILES &&
                names.toSet() == setOf("document.xml", "public-key.x509"),
        )
        val xml = directory.resolve("document.xml")
        val publicKey = directory.resolve("public-key.x509")
        require(
            Files.isRegularFile(xml, LinkOption.NOFOLLOW_LINKS) && Files.size(xml) in 1..MAX_XML,
        )
        require(
            Files.isRegularFile(publicKey, LinkOption.NOFOLLOW_LINKS) &&
                Files.size(publicKey) in 1..MAX_KEY,
        )
        val recipe = index / PAYLOADS
        val signature =
            if (recipe == 0) RSA_SHA256 else ECDSA_PREFIX + HASHES[(recipe - 1) % HASHES.size]
        return CreationInput(
            id = id,
            algorithms =
                CreationAlgorithms(
                    key = if (recipe == 0) "RSA" else "EC",
                    signature = signature,
                    canonicalization = EXCLUSIVE,
                    reference = "#enveloping-object",
                ),
            files =
                CreationFiles(
                    xml = xml,
                    publicKey = publicKey,
                    xmlSha256 = creationHash(readCaptureBytes(xml, MAX_XML)),
                    publicKeySha256 = creationHash(readCaptureBytes(publicKey, MAX_KEY)),
                ),
        )
    }

    private fun readCaptureBytes(path: Path, maximum: Long): ByteArray {
        require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
        val bytes =
            Files.newInputStream(path).use { stream -> stream.readNBytes(maximum.toInt() + 1) }
        require(bytes.size.toLong() in 1..maximum)
        return bytes
    }

    private fun validateKey(key: PublicKey, index: Int): Unit {
        val recipe = index / PAYLOADS
        if (recipe == 0) {
            check(key is RSAPublicKey && key.modulus.bitLength() == RSA_BITS)
        } else {
            val curve = CURVES[(recipe - 1) / HASHES.size]
            check(key is ECPublicKey && key.params.curve.field.fieldSize == curve)
        }
    }

    private fun observationLine(
        input: CreationInput,
        observation: EnvelopingNativeObservation,
    ): String =
        listOf(
                input.id,
                observation.scenario.name,
                observation.isSignatureValid.toString(),
                observation.isReferenceValid.toString(),
                observation.isFullValid.toString(),
                input.algorithms.signature,
                input.files.xmlSha256,
                input.files.publicKeySha256,
            )
            .joinToString("\t")

    private fun writeSummary(output: Path, rows: Int): Unit {
        val report = output.resolve("observations.tsv")
        val hash = creationHash(Files.readAllBytes(report))
        val json =
            """
            {
              "schema": "kxs-independent-enveloping-oracle-assessment-v1",
              "passed": true,
              "oracleRuntime": "HOST",
              "originalCaptures": $CAPTURES,
              "rows": $rows,
              "nativeBooleanChecks": ${rows * NATIVE_BOOLEANS},
              "originalPositiveRows": $CAPTURES,
              "payloadTamperRows": $CAPTURES,
              "signedInfoTamperRows": $CAPTURES,
              "observationsSha256": "$hash",
              "providersUnchanged": true,
              "nativeExceptionsAccepted": false,
              "trustAssessed": false,
              "coverageAssessed": false,
              "androidOracleExecuted": false,
              "releaseQualified": false
            }
            """
                .trimIndent() + "\n"
        Files.writeString(
            output.resolve("assessment.json"),
            json,
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
    }
}
