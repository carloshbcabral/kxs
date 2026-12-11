package kotlinxmlsigner.laboratory.ecdsainterop

import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.Provider
import java.security.PublicKey
import java.security.Security
import org.apache.xml.security.Init

private const val MULTI_OPAQUE_ARGUMENTS: Int = 3
private const val MULTI_PORTABLE_ARGUMENTS: Int = 5
private const val MULTI_DECLARATION_PATH: Int = 3
private const val MULTI_DECLARATION_PIN: Int = 4
private const val MULTI_SINGLE_SCENARIOS: Int = 3
private const val MULTI_PLURAL_SCENARIOS: Int = 4
private const val MULTI_SINGLE_WARNINGS: Int = 7
private const val MULTI_PLURAL_WARNINGS: Int = 13
private const val MULTI_PORTABLE_REFERENCES: Int = 71
private const val MULTI_PORTABLE_ROWS: Int = 115
private const val MULTI_PORTABLE_BOOLEANS: Int = 513
private const val MULTI_OPAQUE_BOOLEANS: Int = 16
private const val MULTI_DIAGNOSTIC_TOTAL: Int = 3
private const val MULTI_EXPECTED_FACT: Int = 3
private const val MULTI_ACTUAL_FACT: Int = 4
private const val MULTI_CANONICAL_FACT: Int = 5
private const val MULTI_SIGNATURE_FACT: Int = 6
private const val MULTI_CAPTURE_FILES: Int = 3
private const val MULTI_DOCUMENT_FILE: String = "document.xml"
private const val MULTI_PUBLIC_FILE: String = "public-key.x509"
private const val MULTI_TARGET_FILE: String = "targets.tsv"
private const val MULTI_PORTABLE_MODE: String = "PORTABLE29"
private const val MULTI_OPAQUE_MODE: String = "ANDROID_KEYSTORE1"

/** Independent same-document Reference oracle; no product dependency or private key input. */
public object MultiReferenceOracleMain {
    /**
     * PORTABLE29 uses a pinned public declaration; K01 uses its separately captured device SPKI.
     */
    @JvmStatic
    public fun main(arguments: Array<String>): Unit {
        val isPortable = validateArguments(arguments)
        val context = arguments to isPortable
        val captures = Path.of(arguments[0]).toAbsolutePath().normalize()
        val output = Path.of(arguments[1]).toAbsolutePath().normalize()
        validateOutput(captures, output)
        val providers = Security.getProviders().toList()
        val hashes =
            if (isPortable) {
                multiPublicKeys(
                    Path.of(arguments[MULTI_DECLARATION_PATH]),
                    arguments[MULTI_DECLARATION_PIN],
                )
            } else {
                emptyMap()
            }
        val ids = multiIds(isPortable)
        val inputs = readCaptures(captures, hashes, isPortable)
        val totals = validateTotals(ids, isPortable)
        Init.init()
        parserControls()
        multiResolverControls()
        Files.createDirectory(output)
        val wire = buildWire(inputs)
        assertStable(providers = providers, inputs = inputs, context = context, hashes = hashes)
        writeResults(context = context, ids = ids, wire = wire, totals = totals, output = output)
    }

    private fun validateArguments(arguments: Array<String>): Boolean {
        require(arguments.size in listOf(MULTI_OPAQUE_ARGUMENTS, MULTI_PORTABLE_ARGUMENTS)) {
            "MULTI_ARGUMENTS"
        }
        require(arguments[2] in listOf(MULTI_PORTABLE_MODE, MULTI_OPAQUE_MODE)) { "MULTI_MODE" }
        val isPortable = arguments[2] == MULTI_PORTABLE_MODE
        val expectedArguments =
            if (isPortable) {
                MULTI_PORTABLE_ARGUMENTS
            } else {
                MULTI_OPAQUE_ARGUMENTS
            }
        require(arguments.size == expectedArguments) {
            "MULTI_ARGUMENTS"
        }
        return isPortable
    }

    private fun validateOutput(captures: Path, output: Path): Unit {
        require(
            Files.isDirectory(captures, LinkOption.NOFOLLOW_LINKS) &&
                !output.startsWith(captures) &&
                !captures.startsWith(output) &&
                !Files.exists(output, LinkOption.NOFOLLOW_LINKS),
        ) {
            "MULTI_OUTPUT"
        }
        val parent = requireNotNull(output.parent)
        require(parent.toRealPath() == parent && !Files.isSymbolicLink(parent)) {
            "MULTI_OUTPUT_PARENT"
        }
    }

    private fun readCaptures(
        captures: Path,
        hashes: Map<String, String>,
        isPortable: Boolean,
    ): List<MultiOracleCapture> {
        val ids = multiIds(isPortable)
        val entries =
            Files.list(captures).use { paths -> paths.map { it.fileName.toString() }.toList() }
        require(entries.size == ids.size && entries.toSet() == ids.toSet()) {
            "MULTI_CAPTURE_MEMBERSHIP"
        }
        return ids.map { id ->
            readCapture(
                directory = captures.resolve(id),
                id = id,
                hashes = hashes,
                isPortable = isPortable,
            )
        }
    }

    private fun validateTotals(ids: List<String>, isPortable: Boolean): List<Int> {
        val references = ids.sumOf { multiTargetIds(it).size }
        val rows = ids.sumOf { id ->
            if (multiTargetIds(id).size == 1) {
                MULTI_SINGLE_SCENARIOS
            } else {
                MULTI_PLURAL_SCENARIOS
            }
        }
        val booleans = ids.sumOf { id ->
            val count = multiTargetIds(id).size
            val scenarios =
                if (count == 1) {
                    MULTI_SINGLE_SCENARIOS
                } else {
                    MULTI_PLURAL_SCENARIOS
                }
            (count + 2) * scenarios
        }
        val diagnostics = ids.sumOf { id ->
            if (multiTargetIds(id).size == 1) {
                MULTI_SINGLE_WARNINGS
            } else {
                MULTI_PLURAL_WARNINGS
            }
        }
        val expectedReferences =
            if (isPortable) {
                MULTI_PORTABLE_REFERENCES
            } else {
                2
            }
        val expectedRows =
            if (isPortable) {
                MULTI_PORTABLE_ROWS
            } else {
                MULTI_PLURAL_SCENARIOS
            }
        val expectedBooleans =
            if (isPortable) {
                MULTI_PORTABLE_BOOLEANS
            } else {
                MULTI_OPAQUE_BOOLEANS
            }
        check(references == expectedReferences)
        check(rows == expectedRows)
        check(booleans == expectedBooleans)
        return listOf(references, rows, booleans, diagnostics)
    }

    private fun buildWire(inputs: List<MultiOracleCapture>): String = buildString {
        for (input in inputs) {
            val scenarios =
                listOf(MULTI_ORIGINAL, MULTI_FIRST_TAMPER) +
                    (if (multiTargetIds(input.id).size > 1) {
                        listOf(MULTI_LAST_TAMPER)
                    } else {
                        emptyList()
                    }) +
                    MULTI_INFO_TAMPER
            for (scenario in scenarios) {
                append(input.toWireLine(scenario))
                append('\n')
            }
        }
    }

    private fun assertStable(
        providers: List<Provider>,
        inputs: List<MultiOracleCapture>,
        context: Pair<Array<String>, Boolean>,
        hashes: Map<String, String>,
    ): Unit {
        val (arguments, isPortable) = context
        val after = Security.getProviders().toList()
        check(
            providers.size == after.size && providers.indices.all { providers[it] === after[it] },
        ) {
            "MULTI_PROVIDER_IDENTITY"
        }
        for (input in inputs) {
            input.assertUnchanged()
        }
        if (isPortable) {
            check(
                multiPublicKeys(
                    Path.of(arguments[MULTI_DECLARATION_PATH]),
                    arguments[MULTI_DECLARATION_PIN],
                ) == hashes,
            )
        }
    }

    private fun writeResults(
        context: Pair<Array<String>, Boolean>,
        ids: List<String>,
        wire: String,
        totals: List<Int>,
        output: Path,
    ): Unit {
        val (arguments, isPortable) = context
        val wireBytes = wire.toByteArray(Charsets.UTF_8)
        Files.write(output.resolve("observations.tsv"), wireBytes, StandardOpenOption.CREATE_NEW)
        val declaration =
            if (isPortable) {
                arguments[MULTI_DECLARATION_PIN]
            } else {
                "NOT_APPLICABLE_DEVICE_KEY"
            }
        val references = totals[0]
        val rows = totals[1]
        val booleans = totals[2]
        val diagnostics = totals[MULTI_DIAGNOSTIC_TOTAL]
        val assessment =
            """{"schema":"kxs-independent-multireference-oracle-v1","mode":"${arguments[2]}","captures":${ids.size},"references":$references,"rows":$rows,"booleanChecks":$booleans,"expectedDiagnostics":$diagnostics,"observationsSha256":"${multiHash(wireBytes)}","publicDeclarationSha256":"$declaration","resolverControlRejections":8,"providersUnchanged":true,"nativeExceptionsAccepted":false,"trustAssessed":false,"coverageAssessed":false,"androidOracleExecuted":false,"releaseQualified":false}"""
        Files.writeString(
            output.resolve("assessment.json"),
            assessment + "\n",
            StandardOpenOption.CREATE_NEW,
        )
        System.out.println(
            "MULTIREFERENCE_ORACLE_PASS_MODE_${arguments[2]}_CAPTURES${ids.size}" +
                "_REFS${references}_ROWS${rows}_BOOLEANS${booleans}_PROVIDERS_UNCHANGED",
        )
    }

    private fun readCapture(
        directory: Path,
        id: String,
        hashes: Map<String, String>,
        isPortable: Boolean,
    ): MultiOracleCapture {
        require(Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
            "MULTI_CAPTURE_DIRECTORY"
        }
        val names =
            Files.list(directory).use { paths -> paths.map { it.fileName.toString() }.toList() }
        require(
            names.size == MULTI_CAPTURE_FILES &&
                names.toSet() == setOf(MULTI_DOCUMENT_FILE, MULTI_PUBLIC_FILE, MULTI_TARGET_FILE),
        ) {
            "MULTI_CAPTURE_FILES"
        }
        val xml = multiRead(directory.resolve(MULTI_DOCUMENT_FILE), MULTI_MAX_XML_BYTES)
        val publicBytes = multiRead(directory.resolve(MULTI_PUBLIC_FILE), MULTI_MAX_KEY_BYTES)
        val targets = multiRead(directory.resolve(MULTI_TARGET_FILE), MULTI_MAX_DECLARATION_BYTES)
        require(targets.contentEquals(multiTargetsText(id).toByteArray(Charsets.UTF_8))) {
            "MULTI_TARGET_DECLARATION"
        }
        val recipe = multiRecipe(id)
        if (isPortable) {
            require(multiHash(publicBytes) == hashes[recipe.first]) {
                "MULTI_CAPTURE_SPKI_DECLARATION"
            }
        }
        val key = multiKey(publicBytes, recipe.first)
        multiShape(parseXml(xml), id)
        return MultiOracleCapture(
            directory = directory,
            id = id,
            xml = xml,
            publicBytes = publicBytes,
            targets = targets,
            key = key,
        )
    }
}

/** Owns one immutable capture's observation conversion and source-byte readback. */
private class MultiOracleCapture(
    val directory: Path,
    val id: String,
    val xml: ByteArray,
    val publicBytes: ByteArray,
    val targets: ByteArray,
    val key: PublicKey,
) {
    fun toWireLine(scenario: String): String {
        System.err.println("ORACLE_CASE_BEGIN\t$id\t$scenario")
        val facts =
            try {
                multiObservation(id = id, original = xml, key = key, scenario = scenario)
            } finally {
                System.err.println("ORACLE_CASE_END\t$id\t$scenario")
            }
        return listOf(
                id,
                scenario,
                facts[0],
                facts[1],
                facts[2],
                multiRecipe(id).second,
                multiHash(xml),
                multiHash(publicBytes),
                multiHash(targets),
                multiTargetIds(id).joinToString(",") { "#$it" },
                facts[MULTI_EXPECTED_FACT],
                facts[MULTI_ACTUAL_FACT],
                facts[MULTI_CANONICAL_FACT],
                facts[MULTI_SIGNATURE_FACT],
            )
            .joinToString("\t")
    }

    fun assertUnchanged(): Unit {
        check(
            multiRead(directory.resolve(MULTI_DOCUMENT_FILE), MULTI_MAX_XML_BYTES)
                .contentEquals(xml) &&
                multiRead(directory.resolve(MULTI_PUBLIC_FILE), MULTI_MAX_KEY_BYTES)
                    .contentEquals(publicBytes) &&
                multiRead(directory.resolve(MULTI_TARGET_FILE), MULTI_MAX_DECLARATION_BYTES)
                    .contentEquals(targets),
        ) {
            "MULTI_CAPTURE_CHANGED"
        }
    }
}
