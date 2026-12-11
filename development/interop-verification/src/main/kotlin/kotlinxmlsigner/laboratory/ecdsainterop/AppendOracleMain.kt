package kotlinxmlsigner.laboratory.ecdsainterop

import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.Provider
import java.security.Security
import org.apache.xml.security.Init

private const val APPEND_PORTABLE_ROWS: Int = 204
private const val APPEND_PORTABLE_BOOLEANS: Int = 804
private const val APPEND_PORTABLE_WARNINGS: Int = 447
private const val APPEND_PORTABLE_DELIVERIES: Int = 1089
private const val APPEND_OPAQUE_ROWS: Int = 12
private const val APPEND_OPAQUE_BOOLEANS: Int = 48
private const val APPEND_OPAQUE_WARNINGS: Int = 27
private const val APPEND_OPAQUE_DELIVERIES: Int = 66
private val APPEND_WIRE_HEADER: String =
    listOf(
            "id",
            "scenario",
            "signatureIndex",
            "elementPath",
            "keyRole",
            "method",
            "orderedUris",
            "xmlSha256",
            "oldKeySha256",
            "newKeySha256",
            "declarationSha256",
            "signatureValid",
            "referencesValid",
            "fullValid",
            "expectedDigests",
            "actualDigests",
            "signedInfoSha256",
            "signatureValueSha256",
            "oldSignedInfoPreserved",
            "oldSignatureValuePreserved",
            "resolverDeliveries",
        )
        .joinToString("\t") + "\n"

/** Independent two-signature validation; each result applies only to its explicit signature. */
public object AppendOracleMain {
    /**
     * Arguments: captures, new output, mode, public declaration/SHA, old root, old manifest/SHA.
     * Neither mode accepts private keys, a product runtime, or an implicit trust selector.
     */
    @JvmStatic
    public fun main(arguments: Array<String>): Unit {
        require(arguments.size == APPEND_ARGUMENT_COUNT) { "APPEND_ARGUMENTS" }
        require(arguments[2] in listOf("PORTABLE17", "ANDROID_KEYSTORE1")) { "APPEND_MODE" }
        val isPortable = arguments[2] == "PORTABLE17"
        val root = Path.of(arguments[0]).toAbsolutePath().normalize()
        val output = Path.of(arguments[1]).toAbsolutePath().normalize()
        appendOutput(root, output)
        val providers = Security.getProviders().toList()
        val keys =
            appendPublicKeys(Path.of(arguments[3]).toAbsolutePath().normalize(), arguments[4])
        Init.init()
        val goldens =
            appendGoldenInputs(
                root = Path.of(arguments[5]).toAbsolutePath().normalize(),
                manifest = Path.of(arguments[6]).toAbsolutePath().normalize(),
                pin = arguments[7],
            )
        val inputs =
            appendReadCaptures(
                root = root,
                recipes = appendOracleRecipes(isPortable),
                goldens = goldens,
                keys = keys,
            )
        parserControls()
        appendResolverControls()
        inputs.forEach { appendTargetSwapControl(it) }
        val observations = collect(inputs, keys)
        val totals = validateTotals(observations, isPortable)
        assertStable(providers = providers, inputs = inputs, arguments = arguments, keys = keys)
        Files.createDirectory(output)
        writeResults(
            output = output,
            inputs = inputs,
            rows = observations,
            totals = totals,
            arguments = arguments,
        )
    }

    private fun appendOutput(root: Path, output: Path): Unit {
        require(
            Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS) &&
                !root.startsWith(output) &&
                !output.startsWith(root) &&
                !Files.exists(output, LinkOption.NOFOLLOW_LINKS),
        ) {
            "APPEND_OUTPUT"
        }
        val parent = requireNotNull(output.parent)
        require(parent.toRealPath() == parent && !Files.isSymbolicLink(parent)) {
            "APPEND_OUTPUT_PARENT"
        }
    }

    private fun collect(
        inputs: List<AppendOracleCapture>,
        keys: Map<String, ByteArray>,
    ): List<AppendOracleFacts> = inputs.flatMap { capture ->
        APPEND_SCENARIOS.flatMap { scenario ->
            capture.recipe.signers.indices.map { selected ->
                val frame = "${capture.recipe.id}\t$scenario\t$selected"
                System.err.print("ORACLE_CASE_BEGIN\t$frame\n")
                try {
                    appendOracleObservation(
                        capture = capture,
                        scenario = scenario,
                        selected = selected,
                        publicKeys = keys,
                    )
                } finally {
                    System.err.print("ORACLE_CASE_END\t$frame\n")
                }
            }
        }
    }

    private fun validateTotals(rows: List<AppendOracleFacts>, isPortable: Boolean): List<Int> {
        val actual =
            listOf(
                rows.size,
                rows.sumOf { it.booleans },
                rows.sumOf { it.warnings },
                rows.sumOf { it.deliveries },
            )
        val expected =
            if (isPortable) {
                listOf(
                    APPEND_PORTABLE_ROWS,
                    APPEND_PORTABLE_BOOLEANS,
                    APPEND_PORTABLE_WARNINGS,
                    APPEND_PORTABLE_DELIVERIES,
                )
            } else {
                listOf(
                    APPEND_OPAQUE_ROWS,
                    APPEND_OPAQUE_BOOLEANS,
                    APPEND_OPAQUE_WARNINGS,
                    APPEND_OPAQUE_DELIVERIES,
                )
            }
        check(actual == expected) { "APPEND_TOTALS" }
        return actual
    }

    private fun assertStable(
        providers: List<Provider>,
        inputs: List<AppendOracleCapture>,
        arguments: Array<String>,
        keys: Map<String, ByteArray>,
    ): Unit {
        val after = Security.getProviders().toList()
        check(
            providers.size == after.size && providers.indices.all { providers[it] === after[it] },
        ) {
            "APPEND_PROVIDERS_CHANGED"
        }
        inputs.forEach { capture ->
            capture.files.forEach { (name, bytes) ->
                check(multiRead(capture.directory.resolve(name), bytes.size).contentEquals(bytes)) {
                    "APPEND_CAPTURE_CHANGED"
                }
            }
        }
        val reread =
            appendPublicKeys(Path.of(arguments[3]).toAbsolutePath().normalize(), arguments[4])
        check(
            keys.keys == reread.keys &&
                keys.keys.all { keys.getValue(it).contentEquals(reread.getValue(it)) },
        )
        val goldens =
            appendGoldenInputs(
                root = Path.of(arguments[5]).toAbsolutePath().normalize(),
                manifest = Path.of(arguments[6]).toAbsolutePath().normalize(),
                pin = arguments[7],
            )
        check(inputs.all { it.golden == goldens.getValue(it.recipe.goldenId) }) {
            "APPEND_GOLDEN_CHANGED"
        }
    }

    private fun writeResults(
        output: Path,
        inputs: List<AppendOracleCapture>,
        rows: List<AppendOracleFacts>,
        totals: List<Int>,
        arguments: Array<String>,
    ): Unit {
        val wire =
            APPEND_WIRE_HEADER + rows.joinToString("") { it.fields.joinToString("\t") + "\n" }
        val references = inputs.sumOf { it.recipe.signers.sumOf { signer -> signer.targets.size } }
        val preservation = inputs.size * APPEND_SCENARIO_COUNT * 2
        val wireHash = multiHash(wire.toByteArray(Charsets.UTF_8))
        val summary =
            """{"schema":"append-independent-oracle-v1","mode":"${arguments[2]}","completed":true,"allExpected":true,"captures":${inputs.size},"signatures":${inputs.size * APPEND_SIGNATURES},"references":$references,"rows":${totals[0]},"cryptographicBooleans":${totals[1]},"expectedWarnings":${totals[2]},"resolverDeliveries":${totals[3]},"preservationFacts":$preservation,"targetSwapRejections":${inputs.size},"parserRejections":2,"resolverRejections":8,"providersUnchanged":true,"productDependency":false,"privateKeyInput":false,"trustConclusion":false,"observationsSha256":"$wireHash","publicDeclarationSha256":"${arguments[4]}","goldenManifestSha256":"${arguments[7]}"}""" +
                "\n"
        val controls =
            listOf("id", "control", "diagnostic").joinToString("\t") +
                "\n" +
                inputs.joinToString("") { capture ->
                    listOf(capture.recipe.id, "TARGET_PATH_SWAP", "APPEND_TARGET_LOCATION")
                        .joinToString("\t") + "\n"
                }
        listOf("observations.tsv" to wire, "assessment.json" to summary, "controls.tsv" to controls)
            .forEach { (name, value) ->
                Files.writeString(
                    output.resolve(name),
                    value,
                    Charsets.UTF_8,
                    StandardOpenOption.CREATE_NEW,
                )
            }
        System.out.print("APPEND_ORACLE_EXPECTED_MATRIX_PASS\n")
    }
}
