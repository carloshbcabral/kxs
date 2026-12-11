package kotlinxmlsigner.privatefixtures.multisignature

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.MessageDigest

internal class AppendHostCapture(
    private val output: Path,
    private val expectedPublic: Map<String, ByteArray>,
) {
    private var position = 0
    private var references = 0

    fun accept(capture: AppendCapture): Unit {
        check(!capture.isOpaque && position < AppendPlan.captures.size)
        check(capture.id == AppendPlan.captures[position])
        val value = capture.document
        appendPreserved(oldSource = value.oldSource, finalXml = value.xml)
        val directory = output.resolve("portable").resolve(capture.id)
        Files.createDirectory(directory)
        write(directory.resolve("document.xml"), value.xml.encodeToByteArray())
        for ((name, signer) in
            listOf(
                "old-public-key.x509" to value.oldSigner,
                "new-public-key.x509" to value.newSigner,
            )) {
            val bytes = signer.key.encoded
            check(MessageDigest.isEqual(bytes, checkNotNull(expectedPublic[signer.role])))
            write(directory.resolve(name), bytes)
        }
        write(
            directory.resolve("signatures.tsv"),
            appendCaptureDeclaration(value).encodeToByteArray(),
        )
        references += value.oldSigner.targets.size + value.newSigner.targets.size
        position++
    }

    fun complete(): Unit =
        check(position == AppendTotals.CAPTURES && references == AppendTotals.REFERENCES)

    private fun write(path: Path, bytes: ByteArray): Unit {
        Files.write(path, bytes, StandardOpenOption.CREATE_NEW)
    }
}
