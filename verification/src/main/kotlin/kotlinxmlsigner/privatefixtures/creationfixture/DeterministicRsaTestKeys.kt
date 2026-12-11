package kotlinxmlsigner.privatefixtures.creationfixture

import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.util.Base64
import java.util.HexFormat

/** Public seeds are deliberately unsuitable for production; these are synthetic host fixtures. */
internal enum class FixtureRole(val label: String) {
    SIGNER("SIGNER"),
    WRONG_PAIR("WRONG_PAIR"),
}

/** Existing JCA only. Private handles remain in memory and are never encoded or serialized. */
internal object DeterministicRsaTestKeys {
    private const val BITS: Int = 2_048
    private const val WIDTH: Int = 256
    private const val MAX_MANIFEST_BYTES: Int = 65_536
    private const val SEED_PREFIX: String = "KotlinXmlSigner/dev9/coverage/test-only/v1/"
    private const val CHALLENGE: String =
        "KotlinXmlSigner dev9 coverage deterministic fixture challenge v1"
    private const val EXPECTED: String = "kxs.coverage.fixture.expected"
    private const val EXPECTED_SHA: String = "kxs.coverage.fixture.expectedSha256"
    private const val RECEIPT: String = "kxs.coverage.fixture.receipt"
    private const val ENGINE: String = "kxs.coverage.fixture.engine"
    private const val RECIPE: String = "kxs.coverage.fixture.recipe"
    private const val SIGNATURE_ALGORITHM: String = "SHA256withRSA"

    private data class Snapshot(val keys: Map<FixtureRole, KeyPair>, val manifest: String)

    private val snapshot: Snapshot by lazy { generate() }
    private val admitted: Snapshot by lazy {
        admit(snapshot)
        snapshot
    }

    fun keyPair(role: FixtureRole, bits: Int): KeyPair {
        require(bits == BITS) { "This synthetic fixture has exactly2048bits." }
        return admitted.keys.getValue(role)
    }

    fun writeQualificationProbe(directory: Path, output: PrintStream = System.out) {
        check(!Files.exists(directory)) { "Preserve an existing qualification probe." }
        Files.createDirectories(directory)
        val data = snapshot.manifest
        val sha = hash(data.toByteArray(StandardCharsets.UTF_8))
        Files.writeString(
            directory.resolve("common-data.tsv"),
            data,
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
        Files.writeString(
            directory.resolve("process.properties"),
            buildString {
                appendLine("mode=QUALIFICATION")
                appendLine("processId=${ProcessHandle.current().pid()}")
                appendLine("commonDataSha256=$sha")
            },
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
        output.println(
            """{"completed":true,"allPassed":true,"roleCount":2,"commonDataSha256":"$sha","privateMaterialExported":false,"providerRegistered":false}""",
        )
    }

    private fun generate(): Snapshot {
        val providers = Security.getProviders().toList()
        val keys = linkedMapOf<FixtureRole, KeyPair>()
        val rows = mutableListOf<String>()
        val publicHashes = mutableSetOf<String>()
        val challenge = CHALLENGE.toByteArray(StandardCharsets.UTF_8)
        for (role in listOf(FixtureRole.SIGNER, FixtureRole.WRONG_PAIR)) {
            val seed = (SEED_PREFIX + role.label).toByteArray(StandardCharsets.UTF_8)
            val random = SecureRandom.getInstance("SHA1PRNG")
            random.setSeed(seed)
            val generator = KeyPairGenerator.getInstance("RSA")
            generator.initialize(BITS, random)
            val pair = generator.generateKeyPair()
            val publicKey = pair.public
            check(publicKey is RSAPublicKey && publicKey.modulus.bitLength() == BITS) {
                "The synthetic RSA modulus must have exactly2048bits."
            }
            val publicHash = hash(checkNotNull(publicKey.encoded))
            check(publicHashes.add(publicHash)) { "Fixture roles must have different public keys." }
            val signer = Signature.getInstance(SIGNATURE_ALGORITHM)
            signer.initSign(pair.private)
            signer.update(challenge)
            val signed = signer.sign()
            check(signed.size == WIDTH) { "Unexpected RSA challenge width." }
            val verifier = Signature.getInstance(SIGNATURE_ALGORITHM)
            verifier.initVerify(publicKey)
            verifier.update(challenge)
            check(verifier.verify(signed)) { "Independent JCA challenge verification failed." }
            val fields =
                listOf(
                    "RSA_FIXTURE_V1",
                    role.label,
                    random.algorithm,
                    random.provider.name,
                    random.provider.versionStr,
                    generator.algorithm,
                    generator.provider.name,
                    generator.provider.versionStr,
                    BITS.toString(),
                    publicHash,
                    signer.algorithm,
                    signer.provider.name,
                    signer.provider.versionStr,
                    Base64.getEncoder().encodeToString(challenge),
                    Base64.getEncoder().encodeToString(signed),
                    hash(seed),
                    System.getProperty("java.runtime.version"),
                )
            check(fields.all { field -> field.isNotEmpty() && field.all { it in ' '..'~' } }) {
                "Fixture metadata must be delimiter-safe printable ASCII."
            }
            rows.add(fields.joinToString("\t"))
            keys[role] = pair
        }
        verifyWrongPair(keys = keys, challenge = challenge)
        check(Security.getProviders().toList() == providers) {
            "Fixture generation changed providers."
        }
        return Snapshot(keys, rows.joinToString(separator = "\n", postfix = "\n"))
    }

    private fun verifyWrongPair(keys: Map<FixtureRole, KeyPair>, challenge: ByteArray) {
        val signer = Signature.getInstance(SIGNATURE_ALGORITHM)
        signer.initSign(keys.getValue(FixtureRole.SIGNER).private)
        signer.update(challenge)
        val signed = signer.sign()
        val wrong = Signature.getInstance(SIGNATURE_ALGORITHM)
        wrong.initVerify(keys.getValue(FixtureRole.WRONG_PAIR).public)
        wrong.update(challenge)
        check(!wrong.verify(signed)) { "Wrong-pair challenge must fail." }
    }

    private fun admit(value: Snapshot) {
        val expected = Path.of(checkNotNull(System.getProperty(EXPECTED)))
        val expectedSha = checkNotNull(System.getProperty(EXPECTED_SHA))
        check(expectedSha.matches(Regex("[0-9a-f]{64}"))) { "Qualified fixture hash is required." }
        val bytes = Files.newInputStream(expected).use { it.readNBytes(MAX_MANIFEST_BYTES + 1) }
        check(
            bytes.isNotEmpty() && bytes.size <= MAX_MANIFEST_BYTES && hash(bytes) == expectedSha,
        ) {
            "Qualified common fixture file is missing, stale or changed."
        }
        val actualBytes = value.manifest.toByteArray(StandardCharsets.UTF_8)
        check(actualBytes.contentEquals(bytes)) {
            "Actual process fixture differs from common qualified data."
        }
        val engine = checkNotNull(System.getProperty(ENGINE))
        check(engine == "INTELLIJ" || engine == "JACOCO") {
            "A paired coverage engine is required."
        }
        val recipe = checkNotNull(System.getProperty(RECIPE))
        check(
            recipe in setOf("BASE", "PREFIX_SHADOW", "Boundary25", "KeyPreflight3", "Cumulative4"),
        ) {
            "Unknown creation recipe."
        }
        val receipt = Path.of(checkNotNull(System.getProperty(RECEIPT)))
        Files.writeString(
            receipt,
            value.manifest,
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
        Files.writeString(
            Path.of(receipt.toString() + ".properties"),
            buildString {
                appendLine("engine=$engine")
                appendLine("recipe=$recipe")
                appendLine("processId=${ProcessHandle.current().pid()}")
                appendLine("commonDataSha256=$expectedSha")
                appendLine("roles=2")
            },
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
    }

    private fun hash(bytes: ByteArray): String =
        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
}

/** Two independent invocations must match before an expected-data file can be admitted. */
internal object DeterministicRsaFixtureProbe {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.size == 1) { "Expected a fresh qualification output directory." }
        DeterministicRsaTestKeys.writeQualificationProbe(Path.of(args.single()))
    }
}
