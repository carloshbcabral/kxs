package kotlinxmlsigner.laboratory.ecdsainterop

import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.Base64
import java.util.HexFormat

internal enum class CreationScenario {
    ORIGINAL,
    PAYLOAD_TAMPER,
    SIGNED_INFO_TAMPER,
}

internal data class CreationAlgorithms(
    val key: String,
    val signature: String,
    val canonicalization: String,
    val reference: String,
)

internal data class CreationFiles(
    val xml: Path,
    val publicKey: Path,
    val xmlSha256: String,
    val publicKeySha256: String,
)

internal data class CreationInput(
    val id: String,
    val algorithms: CreationAlgorithms,
    val files: CreationFiles,
)

internal data class NativeObservation(val state: String, val exception: String = "")

internal data class CreationIntegrity(
    val signature: NativeObservation,
    val references: NativeObservation,
    val full: NativeObservation,
)

internal data class CreationObservation(
    val input: CreationInput,
    val scenario: CreationScenario,
    val integrity: CreationIntegrity,
    val canonicalSha256: String,
    val signatureSha256: String,
    val phase: String,
)

private enum class CreationColumn {
    ID,
    KEY_ALGORITHM,
    SIGNATURE_METHOD,
    CANONICALIZATION,
    REFERENCE_URI,
    XML_PATH,
    KEY_PATH,
    XML_SHA256,
    KEY_SHA256,
}

internal fun creationInput(line: String): CreationInput {
    val values = line.split('\t').map { String(Base64.getDecoder().decode(it), Charsets.UTF_8) }
    require(values.size == CreationColumn.entries.size)
    fun value(column: CreationColumn): String = values[column.ordinal]
    val id = value(CreationColumn.ID)
    require(id.matches(Regex("EI[0-9]{3}")))
    return CreationInput(
        id = id,
        algorithms =
            CreationAlgorithms(
                key = value(CreationColumn.KEY_ALGORITHM),
                signature = value(CreationColumn.SIGNATURE_METHOD),
                canonicalization = value(CreationColumn.CANONICALIZATION),
                reference = value(CreationColumn.REFERENCE_URI),
            ),
        files =
            CreationFiles(
                xml = Path.of(value(CreationColumn.XML_PATH)),
                publicKey = Path.of(value(CreationColumn.KEY_PATH)),
                xmlSha256 = value(CreationColumn.XML_SHA256),
                publicKeySha256 = value(CreationColumn.KEY_SHA256),
            ),
    )
}

internal fun readBoundCreation(path: Path, sha256: String, maximum: Long): ByteArray {
    require(sha256.matches(Regex("[a-f0-9]{64}")))
    require(Files.isRegularFile(path) && Files.size(path) in 1..maximum)
    val bytes = Files.readAllBytes(path)
    require(bytes.size.toLong() in 1..maximum && creationHash(bytes) == sha256)
    return bytes
}

internal fun creationHash(bytes: ByteArray): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

internal fun creationLine(observation: CreationObservation): String {
    val integrity = observation.integrity
    val values =
        listOf(
            observation.input.id,
            observation.scenario.name,
            integrity.signature.state,
            integrity.signature.exception,
            integrity.references.state,
            integrity.references.exception,
            integrity.full.state,
            integrity.full.exception,
            observation.input.files.xmlSha256,
            observation.input.files.publicKeySha256,
            observation.canonicalSha256,
            observation.signatureSha256,
            observation.phase,
        )
    return values.joinToString("\t") {
        Base64.getEncoder().encodeToString(it.toByteArray(Charsets.UTF_8))
    }
}
