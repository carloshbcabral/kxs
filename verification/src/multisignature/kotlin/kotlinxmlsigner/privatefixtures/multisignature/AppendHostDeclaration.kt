package kotlinxmlsigner.privatefixtures.multisignature

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.KeyPair
import java.security.MessageDigest
import java.util.Base64
import kotlinxmlsigner.privatefixtures.ecengine.expectedKeyUses

private const val DECLARATION_LINES: Int = 9
private const val DECLARATION_FIELDS: Int = 7
private const val DECLARATION_CURVE: Int = 3
private const val DECLARATION_SIZE: Int = 4
private const val DECLARATION_HASH: Int = 5
private const val DECLARATION_BASE64: Int = 6

/** Verify and copy the existing seven public roles before any new product operation. */
internal object AppendHostDeclaration {
    fun save(root: Path, output: Path, keys: Map<String, KeyPair>, declared: ByteArray): Unit {
        val original = Files.readAllBytes(root.resolveSibling("public-fixture-declaration.tsv"))
        check(MessageDigest.isEqual(original, declared))
        val text = String(declared, StandardCharsets.US_ASCII)
        check(text.endsWith("\n") && !text.endsWith("\n\n"))
        val rows = text.dropLast(1).split('\n')
        check(rows.size == DECLARATION_LINES && rows.first() == "kxs-detached-public-fixture-v2")
        check(
            rows[1] ==
                "sourceSyntheticManifestSha256\t${appendHash(Files.readAllBytes(root.resolve("SYNTHETIC-KEYS.tsv")))}",
        )
        expectedKeyUses.forEachIndexed { index, role ->
            val fields = rows[index + 2].split('\t')
            val pair = checkNotNull(keys[role])
            val parts = role.split('_')
            check(
                fields.size == DECLARATION_FIELDS &&
                    fields[0] == role &&
                    fields[1] == parts[0] &&
                    fields[2] == parts[1],
            )
            check(
                fields[DECLARATION_CURVE] == if (parts[0] == "EC") "secp${parts[1]}r1" else "NONE",
            )
            check(fields[DECLARATION_SIZE] == pair.public.encoded.size.toString())
            check(fields[DECLARATION_HASH] == appendHash(pair.public.encoded))
            check(
                fields[DECLARATION_BASE64] ==
                    Base64.getEncoder().encodeToString(pair.public.encoded),
            )
        }
        Files.write(
            output.resolve("public-fixture-declaration.tsv"),
            declared,
            StandardOpenOption.CREATE_NEW,
        )
    }
}
