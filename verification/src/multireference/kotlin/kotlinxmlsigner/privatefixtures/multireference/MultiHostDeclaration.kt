package kotlinxmlsigner.privatefixtures.multireference

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.KeyPair
import java.security.MessageDigest
import java.util.Base64
import java.util.HexFormat
import kotlinxmlsigner.privatefixtures.ecengine.expectedKeyUses

private const val DECLARATION_TAB: Int = 9
private const val DECLARATION_LF: Int = 10
private const val DECLARATION_SPACE: Int = 32
private const val DECLARATION_ASCII_LAST: Int = 126
private const val DECLARATION_ROWS: Int = 9
private const val DECLARATION_FIELDS: Int = 7
private const val CURVE_COLUMN: Int = 3
private const val PUBLIC_SIZE_COLUMN: Int = 4
private const val PUBLIC_HASH_COLUMN: Int = 5
private const val PUBLIC_BASE64_COLUMN: Int = 6

/** Reuses the existing seven-role public declaration as data, before the first product call. */
internal object MultiHostDeclaration {
    fun save(keyRoot: Path, output: Path, keys: Map<String, KeyPair>): Unit {
        val declaration = keyRoot.resolveSibling("public-fixture-declaration.tsv")
        val bytes = Files.readAllBytes(declaration)
        check(
            bytes.size in 1..MultiTotals.MAXIMUM_ASSET_BYTES &&
                bytes.all { byte ->
                    byte.toInt() in DECLARATION_TAB..DECLARATION_LF ||
                        byte.toInt() in DECLARATION_SPACE..DECLARATION_ASCII_LAST
                },
        )
        val text = String(bytes, StandardCharsets.US_ASCII)
        check(text.endsWith("\n") && !text.endsWith("\n\n"))
        val rows = text.dropLast(1).split('\n')
        check(rows.size == DECLARATION_ROWS && rows[0] == "kxs-detached-public-fixture-v2")
        val manifest = Files.readAllBytes(keyRoot.resolve("SYNTHETIC-KEYS.tsv"))
        check(rows[1] == "sourceSyntheticManifestSha256\t${hash(manifest)}")
        for ((index, role) in expectedKeyUses.withIndex()) {
            val fields = rows[index + 2].split('\t')
            val publicBytes = checkNotNull(keys[role]).public.encoded
            val parts = role.split('_')
            check(
                fields.size == DECLARATION_FIELDS &&
                    fields[0] == role &&
                    fields[1] == parts[0] &&
                    fields[2] == parts[1],
            )
            check(fields[CURVE_COLUMN] == if (parts[0] == "EC") "secp${parts[1]}r1" else "NONE")
            check(
                fields[PUBLIC_SIZE_COLUMN] == publicBytes.size.toString() &&
                    fields[PUBLIC_HASH_COLUMN] == hash(publicBytes),
            )
            check(fields[PUBLIC_BASE64_COLUMN] == Base64.getEncoder().encodeToString(publicBytes))
        }
        check(MessageDigest.isEqual(bytes, Files.readAllBytes(declaration)))
        Files.write(
            output.resolve("public-fixture-declaration.tsv"),
            bytes,
            StandardOpenOption.CREATE_NEW,
        )
    }

    private fun hash(value: ByteArray): String =
        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value))
}
