package kotlinxmlsigner.verification.opc.certificate

import java.io.File
import java.time.LocalDateTime
import java.time.ZoneId
import java.util.Base64
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import kotlinxmlsigner.OpcPackage
import kotlinxmlsigner.OpcPackageVerifier
import kotlinxmlsigner.OpcSignatureCandidate

// Preserve the pinned archives' DOS wall clock across default time zones.
private val ARCHIVE_ENTRY_TIME = LocalDateTime.of(2026, 6, 1, 9, 0)

internal class CertificateArchive(
    private val verifier: OpcPackageVerifier,
    private val input: File,
    private val work: File,
    val opened: OpcPackage,
    val candidate: OpcSignatureCandidate,
) {
    private val signaturePart = candidate.partName.removePrefix("/")
    private val signature = readPart(signaturePart).decodeToString()

    fun section(name: String): String =
        Regex("<$name>.*?</$name>", RegexOption.DOT_MATCHES_ALL).findAll(signature).single().value

    fun readPart(part: String): ByteArray =
        ZipFile(input).use { zip ->
            zip.getInputStream(checkNotNull(zip.getEntry(part))).use { it.readBytes() }
        }

    suspend fun reopen(): OpcPackage = verifier.open(input)

    suspend fun replaced(case: String, original: String, replacement: String): OpcPackage =
        rewritePart(case, signaturePart) { bytes ->
            val before = bytes.decodeToString()
            val revised = before.replace(oldValue = original, newValue = replacement)
            check(revised != before)
            revised.encodeToByteArray()
        }

    suspend fun rewritePart(
        case: String,
        part: String,
        change: (ByteArray) -> ByteArray,
    ): OpcPackage {
        val output = File(work, "$case.package")
        check(output.createNewFile())
        ZipFile(input).use { source ->
            checkNotNull(source.getEntry(part))
            output.outputStream().use { stream ->
                ZipOutputStream(stream).use { target ->
                    copyArchive(source = source, target = target, part = part, change = change)
                }
            }
        }
        return verifier.open(output)
    }

    private fun copyArchive(
        source: ZipFile,
        target: ZipOutputStream,
        part: String,
        change: (ByteArray) -> ByteArray,
    ) {
        val timestamp = ARCHIVE_ENTRY_TIME.atZone(ZoneId.systemDefault()).toInstant().toEpochMilli()
        for (entry in source.entries()) {
            target.putNextEntry(ZipEntry(entry.name).apply { time = timestamp })
            source.getInputStream(entry).use { stream ->
                if (entry.name == part) {
                    target.write(change(stream.readBytes()))
                } else {
                    stream.copyTo(target)
                }
            }
            target.closeEntry()
        }
    }
}

private const val MAX_CERTIFICATE_BYTES = 16_384
private const val MAX_CERTIFICATE_TEXT = 24_576

internal fun certificateAdmissionCases(
    keyInfo: String,
    certificate: String,
    expectedDer: ByteArray,
): Map<String, String> {
    val lexical = Base64.getEncoder().encodeToString(expectedDer)
    return linkedMapOf(
        "keyinfo-attribute" to
            keyInfo.replace(
                oldValue = "<$KEY_INFO>",
                newValue = """<$KEY_INFO Extra="value">""",
            ),
        "certificate-data-attribute" to
            keyInfo.replace(oldValue = "<X509Data>", newValue = """<X509Data Extra="value">"""),
        "certificate-attribute" to
            keyInfo.replace(
                oldValue = "<$X509_CERTIFICATE>",
                newValue = """<$X509_CERTIFICATE Extra="value">""",
            ),
        "non-text-certificate" to
            keyInfo.replace(
                oldValue = certificate,
                newValue = "<$X509_CERTIFICATE><Value/></$X509_CERTIFICATE>",
            ),
        "no-certificate-data" to "<$KEY_INFO><KeyName>synthetic hint</KeyName></$KEY_INFO>",
        "unrecognized-keyinfo-child" to
            keyInfo.replace(oldValue = "</$KEY_INFO>", newValue = "<Unknown/></$KEY_INFO>"),
        "trailing-certificate-byte" to
            keyInfo.replace(
                oldValue = lexical,
                newValue = Base64.getEncoder().encodeToString(expectedDer + 0.toByte()),
            ),
        "decoded-certificate-byte-limit" to
            keyInfo.replace(
                oldValue = lexical,
                newValue = Base64.getEncoder().encodeToString(ByteArray(MAX_CERTIFICATE_BYTES + 1)),
            ),
        "encoded-certificate-lexical-limit" to
            keyInfo.replace(
                oldValue = lexical,
                newValue = " ".repeat(MAX_CERTIFICATE_TEXT + 1) + lexical,
            ),
    )
}
