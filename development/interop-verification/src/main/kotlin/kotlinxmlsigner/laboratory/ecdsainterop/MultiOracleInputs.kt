package kotlinxmlsigner.laboratory.ecdsainterop

import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.HexFormat

internal const val MULTI_EXCLUSIVE: String = "http://www.w3.org/2001/10/xml-exc-c14n#"
internal const val MULTI_SHA256: String = "http://www.w3.org/2001/04/xmlenc#sha256"
internal const val MULTI_RSA: String = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
internal const val MULTI_EC: String = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha"
internal const val MULTI_MAX_XML_BYTES: Int = 1_048_576
internal const val MULTI_MAX_KEY_BYTES: Int = 8192
internal const val MULTI_MAX_DECLARATION_BYTES: Int = 16_384
private const val MULTI_RECIPE_CAPTURES: Int = 22
private const val MULTI_LAST_TARGET: Int = 15
private const val MULTI_HASH_CHOICES: Int = 3
private const val MULTI_ROLE_PARTS: Int = 3
private const val MULTI_DECLARATION_ROWS: Int = 9
private const val MULTI_DECLARATION_FIELDS: Int = 7
private const val MULTI_CURVE_FIELD: Int = 3
private const val MULTI_KEY_SIZE_FIELD: Int = 4
private const val MULTI_KEY_HASH_FIELD: Int = 5
private const val MULTI_KEY_BASE64_FIELD: Int = 6
private const val MULTI_ASCII_TAB: Int = 9
private const val MULTI_ASCII_LF: Int = 10
private const val MULTI_ASCII_SPACE: Int = 32
private const val MULTI_ASCII_TILDE: Int = 126
private const val MULTI_SHA_PATTERN: String = "[a-f0-9]{64}"
private const val MULTI_KEY_ERROR: String = "MULTI_KEY_PARAMETERS"
private val MULTI_CURVES: List<Int> = listOf(256, 384, 521)
private val MULTI_HASHES: List<Int> = listOf(256, 384, 512)
private val MULTI_PUBLIC_ROLES: List<String> =
    listOf(
        "EC_256_01",
        "EC_384_01",
        "EC_521_01",
        "RSA_2048_01",
        "EC_256_02",
        "RSA_2048_02",
        "EC_256_03",
    )

internal fun multiHash(bytes: ByteArray): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

internal fun multiRead(path: Path, maximum: Int): ByteArray {
    var ancestor: Path? = path.toAbsolutePath().normalize()
    while (ancestor != null) {
        require(!Files.isSymbolicLink(ancestor)) { "MULTI_REPARSE_INPUT" }
        require(ancestor.toRealPath() == ancestor) { "MULTI_REPARSE_INPUT" }
        ancestor = ancestor.parent
    }
    require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) { "MULTI_REGULAR_INPUT" }
    require(Files.size(path) in 1L..maximum.toLong()) { "MULTI_INPUT_BOUND" }
    val bytes = Files.newInputStream(path).use { it.readNBytes(maximum + 1) }
    require(bytes.size in 1..maximum) { "MULTI_INPUT_BOUND" }
    return bytes
}

internal fun multiIds(isPortable: Boolean): List<String> =
    if (isPortable) {
        (1..MULTI_RECIPE_CAPTURES).map { "A" + it.toString().padStart(2, '0') } +
            listOf("E01", "F08-1", "F08-2", "F09", "F10", "F11", "F12")
    } else {
        listOf("K01")
    }

internal fun multiTargetIds(id: String): List<String> =
    when (id) {
        "A21" -> {
            (0..MULTI_LAST_TARGET).map { "T" + it.toString().padStart(2, '0') }
        }
        "A22" -> {
            listOf("A")
        }
        else -> {
            require(id in multiIds(true) || id == "K01")
            if (id.startsWith("A") && id.drop(1).toInt() % 2 == 0) {
                listOf("B", "A")
            } else {
                listOf("A", "B")
            }
        }
    }

internal fun multiRecipe(id: String): Pair<String, String> {
    require(id in multiIds(true) || id == "K01")
    val ordinal =
        if (id.startsWith("A") && id !in listOf("A21", "A22")) {
            (id.drop(1).toInt() - 1) / 2
        } else {
            0
        }
    return if (ordinal == 0) {
        "RSA_2048_01" to MULTI_RSA
    } else {
        val bits = MULTI_CURVES[(ordinal - 1) / MULTI_HASH_CHOICES]
        "EC_${bits}_01" to MULTI_EC + MULTI_HASHES[(ordinal - 1) % MULTI_HASH_CHOICES]
    }
}

internal fun multiTargetsText(id: String): String = buildString {
    append("same-document-multireference-targets-v1\n")
    append("signatureAlgorithm\t${multiRecipe(id).second}\n")
    multiTargetIds(id).forEachIndexed { index, target ->
        val child =
            when (target) {
                "A" -> 0
                "B" -> 1
                else -> target.drop(1).toInt()
            }
        val name = if (target.startsWith("T")) "T" else target
        val fields =
            listOf(
                index.toString(),
                "#$target",
                "0.$child",
                "urn:payload",
                name,
                "urn:envelope",
                "Body",
            )
        append(fields.joinToString("\t"))
        append('\n')
    }
}

internal fun multiKey(bytes: ByteArray, role: String): PublicKey {
    val parts = role.split('_')
    require(parts.size == MULTI_ROLE_PARTS && parts[0] in listOf("RSA", "EC")) { "MULTI_KEY_ROLE" }
    val key = KeyFactory.getInstance(parts[0]).generatePublic(X509EncodedKeySpec(bytes))
    val bits = parts[1].toInt()
    if (parts[0] == "RSA") {
        require(
            key is RSAPublicKey &&
                key.modulus.bitLength() == bits &&
                key.publicExponent.signum() > 0,
        ) {
            MULTI_KEY_ERROR
        }
    } else {
        require(key is ECPublicKey) { MULTI_KEY_ERROR }
        validateMultiEc(key, bits)
    }
    return key
}

private fun validateMultiEc(key: ECPublicKey, bits: Int): Unit {
    val parameters = AlgorithmParameters.getInstance("EC")
    parameters.init(ECGenParameterSpec("secp${bits}r1"))
    val expected = parameters.getParameterSpec(ECParameterSpec::class.java)
    require(
        key.params.curve == expected.curve &&
            key.params.generator == expected.generator &&
            key.params.order == expected.order &&
            key.params.cofactor == expected.cofactor,
    ) {
        MULTI_KEY_ERROR
    }
}

internal fun multiPublicKeys(path: Path, pin: String): Map<String, String> {
    require(pin.matches(Regex(MULTI_SHA_PATTERN))) { "MULTI_DECLARATION_PIN" }
    val bytes = multiRead(path, MULTI_MAX_DECLARATION_BYTES)
    require(multiHash(bytes) == pin) { "MULTI_DECLARATION_PIN" }
    val lines = validateMultiDeclaration(bytes)
    val hashes = linkedMapOf<String, String>()
    MULTI_PUBLIC_ROLES.forEachIndexed { index, role ->
        val fields = lines[index + 2].split('\t')
        val key = validateMultiRole(fields, role)
        multiKey(key, role)
        require(fields[MULTI_KEY_HASH_FIELD] !in hashes.values) { "MULTI_DECLARATION_DISTINCT" }
        hashes[role] = fields[MULTI_KEY_HASH_FIELD]
    }
    require(multiHash(multiRead(path, MULTI_MAX_DECLARATION_BYTES)) == pin) {
        "MULTI_DECLARATION_CHANGED"
    }
    return hashes
}

private fun validateMultiDeclaration(bytes: ByteArray): List<String> {
    require(
        bytes.all { byte ->
            byte.toInt() in MULTI_ASCII_TAB..MULTI_ASCII_LF ||
                byte.toInt() in MULTI_ASCII_SPACE..MULTI_ASCII_TILDE
        },
    ) {
        "MULTI_DECLARATION_ASCII"
    }
    val text = String(bytes, Charsets.US_ASCII)
    require(text.endsWith('\n') && !text.endsWith("\n\n")) { "MULTI_DECLARATION_LINES" }
    val lines = text.dropLast(1).split('\n')
    require(lines.size == MULTI_DECLARATION_ROWS && lines[0] == "kxs-detached-public-fixture-v2") {
        "MULTI_DECLARATION_SCHEMA"
    }
    require(lines[1].matches(Regex("sourceSyntheticManifestSha256\t[a-f0-9]{64}"))) {
        "MULTI_DECLARATION_SOURCE"
    }
    return lines
}

private fun validateMultiRole(fields: List<String>, role: String): ByteArray {
    val parts = role.split('_')
    require(
        fields.size == MULTI_DECLARATION_FIELDS &&
            fields[0] == role &&
            fields[1] == parts[0] &&
            fields[2] == parts[1],
    ) {
        "MULTI_DECLARATION_ROLE"
    }
    val curve = if (parts[0] == "RSA") "NONE" else "secp${parts[1]}r1"
    require(
        fields[MULTI_CURVE_FIELD] == curve &&
            fields[MULTI_KEY_SIZE_FIELD].matches(Regex("[1-9][0-9]{0,3}")) &&
            fields[MULTI_KEY_HASH_FIELD].matches(Regex(MULTI_SHA_PATTERN)),
    ) {
        "MULTI_DECLARATION_RECIPE"
    }
    val key = Base64.getDecoder().decode(fields[MULTI_KEY_BASE64_FIELD])
    require(
        key.size in 1..MULTI_MAX_KEY_BYTES &&
            key.size == fields[MULTI_KEY_SIZE_FIELD].toInt() &&
            Base64.getEncoder().encodeToString(key) == fields[MULTI_KEY_BASE64_FIELD] &&
            multiHash(key) == fields[MULTI_KEY_HASH_FIELD],
    ) {
        "MULTI_DECLARATION_SPKI"
    }
    return key
}
