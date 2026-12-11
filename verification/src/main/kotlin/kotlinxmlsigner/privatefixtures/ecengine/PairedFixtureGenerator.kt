package kotlinxmlsigner.privatefixtures.ecengine

import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Security
import java.security.spec.ECGenParameterSpec

/** Generates synthetic development fixtures once; it does not call or modify the product. */
public object PairedFixtureGenerator {
    /** Writes private test-only files and metadata; stdout never contains encoded key material. */
    @JvmStatic
    public fun main(arguments: Array<String>): Unit {
        require(arguments.size == 1)
        val root = Path.of(arguments[0]).toAbsolutePath().normalize()
        check(!Files.exists(root))
        Files.createDirectories(root)
        val before = Security.getProviders().toList()
        val records = expectedKeyUses.map { id -> generate(root = root, id = id) }
        Files.writeString(
            root.resolve("SYNTHETIC-KEYS.tsv"),
            records.joinToString("\n", postfix = "\n"),
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            root.resolve("TEST-ONLY.txt"),
            "Synthetic disposable nonproduction key pairs for one shared development matrix. Never use these keys for real signatures.\n",
            StandardCharsets.UTF_8,
        )
        val after = Security.getProviders().toList()
        check(before.size == after.size && before.indices.all { before[it] === after[it] })
        val output: PrintStream = System.out
        output.println("SYNTHETIC_SHARED_KEY_FIXTURE_GENERATED_SEVEN_PAIRS_NO_KEY_BYTES_ON_STDOUT")
    }

    private fun generate(root: Path, id: String): String {
        val parts = id.split('_')
        require(parts.size == FIXTURE_ID_PARTS)
        val algorithm = parts[0]
        val bits = parts[1].toInt()
        val generator = KeyPairGenerator.getInstance(algorithm)
        if (algorithm == "EC") {
            generator.initialize(ECGenParameterSpec("secp${bits}r1"))
        } else {
            check(algorithm == "RSA")
            generator.initialize(bits)
        }
        val pair = generator.generateKeyPair()
        return writePair(root = root, id = id, algorithm = algorithm, bits = bits, pair = pair)
    }

    private fun writePair(
        root: Path,
        id: String,
        algorithm: String,
        bits: Int,
        pair: KeyPair,
    ): String {
        val publicBytes = pair.public.encoded
        // This deliberate export is confined to newly generated synthetic fixtures, not product
        // code, caller keys, Android Keystore handles or any production credential.
        val privateBytes = pair.private.encoded
        check(publicBytes.isNotEmpty() && privateBytes.isNotEmpty())
        Files.write(root.resolve("$id.public.x509"), publicBytes)
        Files.write(root.resolve("$id.SYNTHETIC.private.pk8"), privateBytes)
        return listOf(
                id,
                algorithm,
                bits.toString(),
                pairedKeyHash(publicBytes),
                pairedKeyHash(privateBytes),
            )
            .joinToString("\t")
    }
}

private const val FIXTURE_ID_PARTS: Int = 3
