package kotlinxmlsigner.laboratory.ecdsainterop

import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.Base64
import org.apache.xml.security.signature.XMLSignature

private const val APPEND_GOLDEN_KEY_SIZE_FIELD: Int = 3
private const val APPEND_GOLDEN_KEY_HASH_FIELD: Int = 4
private const val APPEND_GOLDEN_INFO_HASH_FIELD: Int = 5
private const val APPEND_GOLDEN_VALUE_HASH_FIELD: Int = 6

internal fun appendPublicKeys(path: Path, pin: String): Map<String, ByteArray> {
    val hashes = multiPublicKeys(path, pin)
    val bytes = multiRead(path, MULTI_MAX_DECLARATION_BYTES)
    val keys =
        String(bytes, Charsets.US_ASCII).trimEnd('\n').split('\n').drop(2).associate { line ->
            val fields = line.split('\t')
            val key = Base64.getDecoder().decode(fields.last())
            require(multiHash(key) == hashes[fields.first()]) { "APPEND_PUBLIC_KEY_PIN" }
            fields.first() to key
        }
    require(multiHash(bytes) == pin) { "APPEND_DECLARATION_CHANGED" }
    return keys
}

internal fun appendGoldenInputs(
    root: Path,
    manifest: Path,
    pin: String,
): Map<String, AppendOracleGolden> {
    val bytes = multiRead(manifest, MULTI_MAX_DECLARATION_BYTES)
    require(multiHash(bytes) == pin) { "APPEND_GOLDEN_MANIFEST_PIN" }
    val text = String(bytes, Charsets.US_ASCII)
    val lines = text.dropLast(1).split('\n')
    require(
        text.endsWith('\n') &&
            lines.size == APPEND_GOLDEN_IDS.size + 1 &&
            lines.first() == "append-independent-old-goldens-v1",
    ) {
        "APPEND_GOLDEN_MANIFEST"
    }
    return APPEND_GOLDEN_IDS.mapIndexed { index, id ->
            id to appendGolden(root = root, id = id, fields = lines[index + 1].split('\t'))
        }
        .toMap()
}

private fun appendGolden(root: Path, id: String, fields: List<String>): AppendOracleGolden {
    require(fields.size == APPEND_GOLDEN_FIELDS && fields.first() == id) { "APPEND_GOLDEN_FIELDS" }
    val xml = multiRead(root.resolve("$id.xml"), MULTI_MAX_XML_BYTES)
    val key = multiRead(root.resolve("$id.public.x509"), MULTI_MAX_KEY_BYTES)
    require(
        fields[1] == xml.size.toString() &&
            fields[2] == multiHash(xml) &&
            fields[APPEND_GOLDEN_KEY_SIZE_FIELD] == key.size.toString() &&
            fields[APPEND_GOLDEN_KEY_HASH_FIELD] == multiHash(key),
    ) {
        "APPEND_GOLDEN_FILE_PIN"
    }
    val document = parseXml(xml)
    multiShape(document = document, id = id)
    val signature = XMLSignature(signatureElement(document), "", true)
    require(
        fields[APPEND_GOLDEN_INFO_HASH_FIELD] ==
            multiHash(signature.signedInfo.canonicalizedOctetStream) &&
            fields[APPEND_GOLDEN_VALUE_HASH_FIELD] == multiHash(signature.signatureValue),
    ) {
        "APPEND_GOLDEN_CANONICAL_PIN"
    }
    return AppendOracleGolden(
        xmlHash = fields[2],
        keyHash = fields[APPEND_GOLDEN_KEY_HASH_FIELD],
        signedInfoHash = fields[APPEND_GOLDEN_INFO_HASH_FIELD],
        signatureValueHash = fields[APPEND_GOLDEN_VALUE_HASH_FIELD],
    )
}

internal fun appendReadCaptures(
    root: Path,
    recipes: List<AppendOracleRecipe>,
    goldens: Map<String, AppendOracleGolden>,
    keys: Map<String, ByteArray>,
): List<AppendOracleCapture> {
    appendMembers(root, recipes.map { it.id })
    return recipes.map { recipe ->
        val directory = root.resolve(recipe.id)
        val names = listOf(APPEND_XML, APPEND_OLD_KEY, APPEND_NEW_KEY, APPEND_TARGETS)
        appendMembers(directory, names)
        val files = names.associateWith { name ->
            val maximum =
                when (name) {
                    APPEND_XML -> MULTI_MAX_XML_BYTES
                    APPEND_TARGETS -> MULTI_MAX_DECLARATION_BYTES
                    else -> MULTI_MAX_KEY_BYTES
                }
            multiRead(directory.resolve(name), maximum)
        }
        val golden = goldens.getValue(recipe.goldenId)
        appendBindKeys(recipe = recipe, files = files, keys = keys, golden = golden)
        require(
            String(files.getValue(APPEND_TARGETS), Charsets.US_ASCII) ==
                appendTargetsText(recipe, golden),
        ) {
            "APPEND_CAPTURE_DECLARATION"
        }
        AppendOracleCapture(directory = directory, recipe = recipe, golden = golden, files = files)
    }
}

private fun appendBindKeys(
    recipe: AppendOracleRecipe,
    files: Map<String, ByteArray>,
    keys: Map<String, ByteArray>,
    golden: AppendOracleGolden,
): Unit {
    require(
        multiHash(files.getValue(APPEND_OLD_KEY)) == golden.keyHash &&
            files.getValue(APPEND_OLD_KEY).contentEquals(keys.getValue(recipe.signers[0].role)),
    ) {
        "APPEND_OLD_KEY_PIN"
    }
    val newKey = files.getValue(APPEND_NEW_KEY)
    if (recipe.id == "K01") {
        multiKey(newKey, APPEND_RSA_ONE)
        require(keys.values.none { it.contentEquals(newKey) }) { "APPEND_OPAQUE_KEY_REUSED" }
    } else {
        require(newKey.contentEquals(keys.getValue(recipe.signers[1].role))) {
            "APPEND_NEW_KEY_PIN"
        }
    }
}

internal fun appendTargetsText(recipe: AppendOracleRecipe, golden: AppendOracleGolden): String =
    buildString {
        append("same-document-second-signature-targets-v1\n")
        append("sourceFixtureSha256\t${golden.xmlHash}\n")
        append("preservedSignedInfoSha256\t${golden.signedInfoHash}\n")
        append("preservedSignatureValueSha256\t${golden.signatureValueHash}\n")
        recipe.signers.forEachIndexed { signatureIndex, signer ->
            append(
                listOf(
                        "signature",
                        signatureIndex.toString(),
                        (signatureIndex + 1).toString(),
                        signer.role,
                        signer.method,
                        signer.targets.size.toString(),
                    )
                    .joinToString("\t"),
            )
            append('\n')
            signer.targets.forEachIndexed { referenceIndex, id ->
                val ordinal = if (id == "A") 0 else 1
                append(
                    listOf(
                            "reference",
                            signatureIndex.toString(),
                            referenceIndex.toString(),
                            "#$id",
                            "0.$ordinal",
                            APPEND_PAYLOAD,
                            id,
                            APPEND_ENV,
                            "Body",
                        )
                        .joinToString("\t"),
                )
                append('\n')
            }
        }
    }

internal fun appendMembers(directory: Path, expected: List<String>): Unit {
    require(
        Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS) &&
            directory.toRealPath() == directory &&
            !Files.isSymbolicLink(directory),
    ) {
        "APPEND_INPUT_DIRECTORY"
    }
    val names = Files.list(directory).use { paths -> paths.map { it.fileName.toString() }.toList() }
    require(names.size == expected.size && names.toSet() == expected.toSet()) {
        "APPEND_INPUT_MEMBERSHIP"
    }
}
