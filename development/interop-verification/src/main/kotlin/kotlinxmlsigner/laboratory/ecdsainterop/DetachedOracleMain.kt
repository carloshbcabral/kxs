package kotlinxmlsigner.laboratory.ecdsainterop

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Security
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import org.apache.xml.security.Init

/** Independent host-only raw-octet oracle for portable or opaque-key detached captures. */
public object DetachedOracleMain {
    private const val OPAQUE_ARGUMENTS: Int = 3
    private const val PORTABLE_ARGUMENTS: Int = 5
    private const val PUBLIC_DECLARATION_BYTES: Int = 16_384
    private const val PUBLIC_DECLARATION_ROWS: Int = 9
    private const val PUBLIC_DECLARATION_FIELDS: Int = 7
    private const val KEY_CURVE_FIELD: Int = 3
    private const val ASCII_SPACE: Int = 32
    private const val ASCII_TILDE: Int = 126
    private const val SHA256_PATTERN: String = "[a-f0-9]{64}"
    private const val KEY_BYTES_FIELD: Int = 4
    private const val KEY_HASH_FIELD: Int = 5
    private const val KEY_BASE64_FIELD: Int = 6
    private const val OPAQUE_DECLARATION: String = "NOT_APPLICABLE_DEVICE_KEY"
    private const val DECLARATION_PIN_ERROR: String = "DETACHED_PUBLIC_FIXTURE_DECLARATION_PIN"
    private const val DECLARATION_SCHEMA_ERROR: String = "DETACHED_PUBLIC_FIXTURE_SCHEMA"
    private const val PUBLIC_KEY_RECIPE_ERROR: String = "DETACHED_PUBLIC_FIXTURE_RECIPE"
    private const val PUBLIC_KEY_BYTES_ERROR: String = "DETACHED_PUBLIC_FIXTURE_SPKI_BYTES"
    private const val KEY_PARAMETERS_ERROR: String = "DETACHED_ORACLE_KEY_PARAMETERS"
    private const val PORTABLE_CAPTURES: Int = 40
    private const val FILES_PER_CAPTURE: Int = 4
    private const val PAYLOADS: Int = 4
    private const val SCENARIOS: Int = 3
    private const val NATIVE_BOOLEANS: Int = 3
    private const val EXPECTED_WARNINGS_PER_CAPTURE: Int = 7
    private const val DELIVERIES_PER_CAPTURE: Int = 5
    private const val RSA_BITS: Int = 2048
    private const val RSA_SIGNATURE_BYTES: Int = 256
    private const val MAX_XML: Int = 1_048_576
    private const val MAX_KEY: Int = 8192
    private const val MAX_RESOURCE: Int = 256
    private const val URI_BYTES: Int = 24
    private const val RSA_SHA256: String = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    private const val ECDSA_PREFIX: String = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha"
    private val HASHES: List<Int> = listOf(256, 384, 512)
    private val CURVES: List<Int> = listOf(256, 384, 521)
    private val CURVE_NAMES: List<String> = listOf("secp256r1", "secp384r1", "secp521r1")
    private val SIGNATURE_WIDTHS: List<Int> = listOf(64, 96, 132)
    private val RESOURCE_SIZES: List<Int> = listOf(0, 256, 28, 209)
    private val PUBLIC_ROLES: List<String> =
        listOf(
            "EC_256_01",
            "EC_384_01",
            "EC_521_01",
            "RSA_2048_01",
            "EC_256_02",
            "RSA_2048_02",
            "EC_256_03",
        )
    private val RESOURCE_HASHES: List<String> =
        listOf(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880",
            "08b9aca6f6f46239a564847730c66e28cbda8568250ec0a7892b0fa863ea9f37",
            "67688d8ac82a32a7010e55148e411cc6ba459d447c5b11651106b1b3c70b0d67",
        )

    /**
     * Reads public captures and, for the portable matrix, an explicitly pinned predeclared public
     * fixture.
     */
    @JvmStatic
    public fun main(arguments: Array<String>): Unit {
        require(arguments.size == OPAQUE_ARGUMENTS || arguments.size == PORTABLE_ARGUMENTS)
        val mode = DetachedOracleMode.entries.single { it.name == arguments[2] }
        val isPortable = mode == DetachedOracleMode.PORTABLE40
        require(arguments.size == if (isPortable) PORTABLE_ARGUMENTS else OPAQUE_ARGUMENTS)
        val declarationHash = if (isPortable) arguments[KEY_BYTES_FIELD] else OPAQUE_DECLARATION
        val captures = Path.of(arguments[0]).toAbsolutePath().normalize()
        val output = Path.of(arguments[1]).toAbsolutePath().normalize()
        require(Files.isDirectory(captures, LinkOption.NOFOLLOW_LINKS))
        require(!Files.exists(output, LinkOption.NOFOLLOW_LINKS))
        require(!output.startsWith(captures))
        val ids =
            if (mode == DetachedOracleMode.PORTABLE40) {
                (1..PORTABLE_CAPTURES).map { "DD" + it.toString().padStart(3, '0') }
            } else {
                listOf("DD192")
            }
        val entries =
            Files.list(captures).use { it.map { path -> path.fileName.toString() }.toList() }
        require(entries.size == ids.size && entries.toSet() == ids.toSet())
        val providers = Security.getProviders().toList()
        val publicKeyHashes =
            if (isPortable) {
                readPublicDeclaration(Path.of(arguments[OPAQUE_ARGUMENTS]), declarationHash)
            } else {
                emptyMap()
            }
        Files.createDirectory(output)
        Init.init()
        parserControls()
        detachedResolverControls()
        val rows =
            verifyCaptures(
                captures = captures,
                output = output,
                ids = ids,
                mode = mode,
                publicKeyHashes = publicKeyHashes,
            )
        val after = Security.getProviders().toList()
        check(providers.size == after.size && providers.indices.all { providers[it] === after[it] })
        check(rows == ids.size * SCENARIOS)
        writeSummary(
            output = output,
            mode = mode,
            captures = ids.size,
            rows = rows,
            declarationHash = declarationHash,
        )
        System.out.println(
            "DETACHED_ORACLE_PASS_MODE_${mode.name}_CAPTURES${ids.size}_ROWS${rows}" +
                "_BOOLEANS${rows * NATIVE_BOOLEANS}_PROVIDERS_UNCHANGED",
        )
    }

    private fun verifyCaptures(
        captures: Path,
        output: Path,
        ids: List<String>,
        mode: DetachedOracleMode,
        publicKeyHashes: Map<String, String>,
    ): Int {
        var rows = 0
        Files.newBufferedWriter(
                output.resolve("observations.tsv"),
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE_NEW,
            )
            .use { writer ->
                for ((index, id) in ids.withIndex()) {
                    val capture =
                        readCapture(
                            directory = captures.resolve(id),
                            id = id,
                            index = index,
                            mode = mode,
                            publicKeyHashes = publicKeyHashes,
                        )
                    val xml = readBytes(path = capture.files.xml, maximum = MAX_XML)
                    val resource =
                        readBytes(
                            path = capture.files.resource,
                            maximum = MAX_RESOURCE,
                            allowEmpty = true,
                        )
                    val encoded = readBytes(path = capture.files.key, maximum = MAX_KEY)
                    check(creationHash(xml) == capture.hashes.xml)
                    check(creationHash(resource) == capture.hashes.resource)
                    check(creationHash(encoded) == capture.hashes.key)
                    val key =
                        KeyFactory.getInstance(capture.recipe.key.algorithm)
                            .generatePublic(X509EncodedKeySpec(encoded))
                    validateKey(key = key, recipe = capture.recipe.key)
                    val work =
                        DetachedOracleWork(
                            capture = capture,
                            xml = xml,
                            resource = resource,
                            key = key,
                        )
                    val observations = detachedObservations(work)
                    check(observations.size == SCENARIOS)
                    for (observation in observations) {
                        writer.write(observationLine(capture = capture, observation = observation))
                        writer.newLine()
                        writer.flush()
                        rows++
                    }
                }
            }
        return rows
    }

    private fun readCapture(
        directory: Path,
        id: String,
        index: Int,
        mode: DetachedOracleMode,
        publicKeyHashes: Map<String, String>,
    ): DetachedCapture {
        require(Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS))
        val names =
            Files.list(directory).use { it.map { path -> path.fileName.toString() }.toList() }
        require(names.size == FILES_PER_CAPTURE)
        require(
            names.toSet() ==
                setOf("document.xml", "public-key.x509", "resource.bin", "reference-uri.txt"),
        )
        val files =
            DetachedCaptureFiles(
                xml = directory.resolve("document.xml"),
                key = directory.resolve("public-key.x509"),
                resource = directory.resolve("resource.bin"),
                uri = directory.resolve("reference-uri.txt"),
            )
        val expected = recipe(index = index, mode = mode, publicKeyHashes = publicKeyHashes)
        val uri = readBytes(path = files.uri, maximum = URI_BYTES)
        require(uri.contentEquals(DETACHED_EXPECTED_URI.toByteArray(StandardCharsets.US_ASCII)))
        val resource = readBytes(path = files.resource, maximum = MAX_RESOURCE, allowEmpty = true)
        require(resource.size == expected.payload.bytes)
        require(creationHash(resource) == expected.payload.sha256)
        val encoded = readBytes(path = files.key, maximum = MAX_KEY)
        val keyHash = creationHash(encoded)
        expected.key.publicKeySha256?.let { require(keyHash == it) }
        return DetachedCapture(
            id = id,
            recipe = expected,
            files = files,
            hashes =
                DetachedCaptureHashes(
                    xml = creationHash(readBytes(path = files.xml, maximum = MAX_XML)),
                    key = keyHash,
                    resource = creationHash(resource),
                    uri = creationHash(uri),
                ),
        )
    }

    private fun recipe(
        index: Int,
        mode: DetachedOracleMode,
        publicKeyHashes: Map<String, String>,
    ): DetachedRecipe {
        val ordinal = if (mode == DetachedOracleMode.PORTABLE40) index / PAYLOADS else 0
        val payload = if (mode == DetachedOracleMode.PORTABLE40) index % PAYLOADS else 1
        val key =
            if (ordinal == 0) {
                DetachedKeyRecipe(
                    algorithm = "RSA",
                    signatureUri = RSA_SHA256,
                    curve = "NONE",
                    bits = RSA_BITS,
                    signatureBytes = RSA_SIGNATURE_BYTES,
                    publicKeySha256 =
                        if (mode == DetachedOracleMode.PORTABLE40) {
                            publicKeyHashes.getValue("RSA_2048_01")
                        } else {
                            null
                        },
                )
            } else {
                val curve = (ordinal - 1) / HASHES.size
                DetachedKeyRecipe(
                    algorithm = "EC",
                    signatureUri = ECDSA_PREFIX + HASHES[(ordinal - 1) % HASHES.size],
                    curve = CURVE_NAMES[curve],
                    bits = CURVES[curve],
                    signatureBytes = SIGNATURE_WIDTHS[curve],
                    publicKeySha256 = publicKeyHashes.getValue("EC_${CURVES[curve]}_01"),
                )
            }
        return DetachedRecipe(
            key = key,
            payload =
                DetachedPayloadRecipe(
                    bytes = RESOURCE_SIZES[payload],
                    sha256 = RESOURCE_HASHES[payload],
                ),
        )
    }

    private fun readPublicDeclaration(path: Path, expectedHash: String): Map<String, String> {
        require(expectedHash.matches(Regex(SHA256_PATTERN))) { DECLARATION_PIN_ERROR }
        val bytes = readBytes(path = path, maximum = PUBLIC_DECLARATION_BYTES)
        require(creationHash(bytes) == expectedHash) { DECLARATION_PIN_ERROR }
        require(
            bytes.all { value ->
                value.toInt() in ASCII_SPACE..ASCII_TILDE ||
                    value == '\t'.code.toByte() ||
                    value == '\n'.code.toByte()
            },
        ) {
            "DETACHED_PUBLIC_FIXTURE_ASCII_LF"
        }
        val text = String(bytes, StandardCharsets.US_ASCII)
        require(text.endsWith('\n') && !text.endsWith("\n\n")) {
            "DETACHED_PUBLIC_FIXTURE_TERMINAL_LF"
        }
        val lines = text.dropLast(1).split('\n')
        require(lines.size == PUBLIC_DECLARATION_ROWS) { DECLARATION_SCHEMA_ERROR }
        require(lines[0] == "kxs-detached-public-fixture-v2") { DECLARATION_SCHEMA_ERROR }
        val source = lines[1].split('\t')
        require(source.size == 2 && source[0] == "sourceSyntheticManifestSha256") {
            "DETACHED_PUBLIC_FIXTURE_SOURCE_MANIFEST"
        }
        require(source[1].matches(Regex(SHA256_PATTERN))) {
            "DETACHED_PUBLIC_FIXTURE_SOURCE_MANIFEST"
        }
        val hashes = linkedMapOf<String, String>()
        val seenHashes = hashSetOf<String>()
        PUBLIC_ROLES.forEachIndexed { index, role ->
            val fields = lines[index + 2].split('\t')
            validatePublicDeclarationKey(fields = fields, role = role)
            require(seenHashes.add(fields[KEY_HASH_FIELD])) {
                "DETACHED_PUBLIC_FIXTURE_DISTINCT_KEYS"
            }
            check(hashes.put(role, fields[KEY_HASH_FIELD]) == null)
        }
        check(
            creationHash(readBytes(path = path, maximum = PUBLIC_DECLARATION_BYTES)) ==
                expectedHash,
        )
        return hashes
    }

    private fun validatePublicDeclarationKey(fields: List<String>, role: String): Unit {
        require(fields.size == PUBLIC_DECLARATION_FIELDS && fields[0] == role) {
            "DETACHED_PUBLIC_FIXTURE_ROLE_ORDER"
        }
        val parts = role.split('_')
        val bits = parts[1].toInt()
        val isRsa = parts[0] == "RSA"
        val curve = if (isRsa) "NONE" else "secp${bits}r1"
        require(
            fields[1] == parts[0] &&
                fields[2] == bits.toString() &&
                fields[KEY_CURVE_FIELD] == curve,
        ) {
            PUBLIC_KEY_RECIPE_ERROR
        }
        require(fields[KEY_BYTES_FIELD].matches(Regex("[1-9][0-9]{0,3}"))) {
            PUBLIC_KEY_RECIPE_ERROR
        }
        require(fields[KEY_BYTES_FIELD].toInt() in 1..MAX_KEY) { PUBLIC_KEY_RECIPE_ERROR }
        require(fields[KEY_HASH_FIELD].matches(Regex(SHA256_PATTERN))) { PUBLIC_KEY_RECIPE_ERROR }
        require(fields[KEY_BASE64_FIELD].matches(Regex("[A-Za-z0-9+/]+={0,2}"))) {
            PUBLIC_KEY_RECIPE_ERROR
        }
        val bytes = Base64.getDecoder().decode(fields[KEY_BASE64_FIELD])
        require(bytes.size == fields[KEY_BYTES_FIELD].toInt()) { PUBLIC_KEY_BYTES_ERROR }
        require(Base64.getEncoder().encodeToString(bytes) == fields[KEY_BASE64_FIELD]) {
            PUBLIC_KEY_BYTES_ERROR
        }
        require(creationHash(bytes) == fields[KEY_HASH_FIELD]) { PUBLIC_KEY_BYTES_ERROR }
        val key = KeyFactory.getInstance(parts[0]).generatePublic(X509EncodedKeySpec(bytes))
        validateKey(
            key = key,
            recipe =
                DetachedKeyRecipe(
                    algorithm = parts[0],
                    signatureUri = if (isRsa) RSA_SHA256 else ECDSA_PREFIX + HASHES[0],
                    curve = curve,
                    bits = bits,
                    signatureBytes =
                        if (isRsa) RSA_SIGNATURE_BYTES else SIGNATURE_WIDTHS[CURVES.indexOf(bits)],
                    publicKeySha256 = fields[KEY_HASH_FIELD],
                ),
        )
    }

    private fun validateKey(key: PublicKey, recipe: DetachedKeyRecipe): Unit {
        if (recipe.algorithm == "RSA") {
            check(key is RSAPublicKey) { KEY_PARAMETERS_ERROR }
            check(key.modulus.bitLength() == recipe.bits) { KEY_PARAMETERS_ERROR }
            check(key.publicExponent.signum() > 0) { KEY_PARAMETERS_ERROR }
        } else {
            check(key is ECPublicKey) { KEY_PARAMETERS_ERROR }
            val parameters = AlgorithmParameters.getInstance("EC")
            parameters.init(ECGenParameterSpec(recipe.curve))
            val expected = parameters.getParameterSpec(ECParameterSpec::class.java)
            check(key.params.curve.field.fieldSize == recipe.bits) { KEY_PARAMETERS_ERROR }
            check(key.params.curve == expected.curve) { KEY_PARAMETERS_ERROR }
            check(key.params.generator == expected.generator) { KEY_PARAMETERS_ERROR }
            check(key.params.order == expected.order) { KEY_PARAMETERS_ERROR }
            check(key.params.cofactor == expected.cofactor) { KEY_PARAMETERS_ERROR }
        }
    }

    private fun readBytes(path: Path, maximum: Int, allowEmpty: Boolean = false): ByteArray {
        require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
        require(!Files.isSymbolicLink(path))
        val minimum = if (allowEmpty) 0 else 1
        require(Files.size(path) in minimum.toLong()..maximum.toLong())
        val bytes = Files.newInputStream(path).use { it.readNBytes(maximum + 1) }
        require(bytes.size in minimum..maximum)
        return bytes
    }

    private fun observationLine(
        capture: DetachedCapture,
        observation: DetachedNativeObservation,
    ): String {
        val values =
            listOf(
                capture.id,
                observation.scenario.name,
                observation.isSignatureValid.toString(),
                observation.isReferenceValid.toString(),
                observation.isFullValid.toString(),
                capture.recipe.key.signatureUri,
                capture.recipe.key.algorithm,
                capture.recipe.key.curve,
                capture.recipe.payload.bytes.toString(),
                DETACHED_EXPECTED_URI,
                capture.hashes.xml,
                capture.hashes.key,
                capture.hashes.resource,
                capture.hashes.uri,
                capture.recipe.payload.sha256,
                observation.resolvedSha256,
                observation.canonicalSha256,
                observation.signatureSha256,
                observation.resolver.claims.toString(),
                observation.resolver.deliveries.toString(),
                observation.resolver.bytes.toString(),
                observation.resolver.hashes.joinToString(","),
                observation.resolver.rejections.toString(),
            )
        check(values.none { it.contains('\t') || it.contains('\n') || it.contains('\r') })
        return values.joinToString("\t")
    }

    private fun writeSummary(
        output: Path,
        mode: DetachedOracleMode,
        captures: Int,
        rows: Int,
        declarationHash: String,
    ): Unit {
        val hash = creationHash(Files.readAllBytes(output.resolve("observations.tsv")))
        val json =
            """
            {
              "schema": "kxs-independent-detached-oracle-assessment-v2",
              "publicFixtureDeclarationSha256": "$declarationHash",
              "passed": true,
              "mode": "${mode.name}",
              "oracleRuntime": "HOST",
              "originalCaptures": $captures,
              "rows": $rows,
              "nativeBooleanChecks": ${rows * NATIVE_BOOLEANS},
              "originalPositiveRows": $captures,
              "payloadTamperRows": $captures,
              "signedInfoTamperRows": $captures,
              "nativeInstancesPerRow": $NATIVE_BOOLEANS,
              "resourceDeliveries": ${captures * DELIVERIES_PER_CAPTURE},
              "closedResolverNegativeControls": 5,
              "closedResolverControlsQualifiedByThisProcess": true,
              "expectedNegativeWarningLines": ${captures * EXPECTED_WARNINGS_PER_CAPTURE},
              "nativeDiagnosticsClassified": false,
              "enclosingStrictReaderRequired": true,
              "observationsSha256": "$hash",
              "providersUnchanged": true,
              "customResolverRegistration": "PER_SIGNATURE_ONLY",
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

internal enum class DetachedOracleMode {
    PORTABLE40,
    ANDROID_KEYSTORE1,
}

internal data class DetachedKeyRecipe(
    val algorithm: String,
    val signatureUri: String,
    val curve: String,
    val bits: Int,
    val signatureBytes: Int,
    val publicKeySha256: String?,
)

internal data class DetachedPayloadRecipe(val bytes: Int, val sha256: String)

internal data class DetachedRecipe(val key: DetachedKeyRecipe, val payload: DetachedPayloadRecipe)

internal data class DetachedCaptureFiles(
    val xml: Path,
    val key: Path,
    val resource: Path,
    val uri: Path,
)

internal data class DetachedCaptureHashes(
    val xml: String,
    val key: String,
    val resource: String,
    val uri: String,
)

internal data class DetachedCapture(
    val id: String,
    val recipe: DetachedRecipe,
    val files: DetachedCaptureFiles,
    val hashes: DetachedCaptureHashes,
)

internal data class DetachedOracleWork(
    val capture: DetachedCapture,
    val xml: ByteArray,
    val resource: ByteArray,
    val key: PublicKey,
)
