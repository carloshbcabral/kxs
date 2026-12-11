package kotlinxmlsigner.qualification.asicfixture

import java.io.File
import java.nio.file.Files
import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec

// Fixture constants are checked against the pinned host generator.
internal const val SIGNATURE_DOCUMENT = "META-INF/signatures.xml"
internal const val BROKEN_DOCUMENT = "META-INF/broken-signatures.xml"
internal const val SIMPLE_PART = "invoice.xml"
internal const val SIMPLE_TEXT = "<invoice/>"
internal const val FIRST_PART = "docs/caf\u00e9 + 1.txt"
internal const val FIRST_TEXT = "signed invoice"
internal const val SECOND_PART = "docs/notes.txt"
internal const val SECOND_TEXT = "signed notes"
internal const val THIRD_PART = "readme.txt"

/** Materializes only the frozen public-key fixtures into attempt-owned cache files. */
internal class AsicPublicFixtures(
    private val directory: File,
    private val readAsset: (String) -> ByteArray,
) : AutoCloseable {
    private val files = ArrayList<File>()
    val firstKey: PublicKey = readKey("first-key.spki")
    val secondKey: PublicKey = readKey("second-key.spki")

    fun simple(): File = copy("simple.asics")

    fun extended(): File = copy("extended.asice")

    fun withManifest(): File = copy("manifest.asice")

    fun withRejectedDocument(): File = copy("unreadable.asice")

    fun ordinaryArchive(name: String): File = copy(name)

    override fun close() {
        for (file in files) Files.deleteIfExists(file.toPath())
    }

    private fun copy(name: String): File {
        val temporary =
            Files.createTempFile(
                directory.toPath(),
                "asic-public-",
                ".${name.substringAfterLast('.')}",
            )
        val file = temporary.toFile()
        files.add(file)
        Files.write(temporary, readAsset(name))
        return file
    }

    private fun readKey(asset: String): PublicKey =
        KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(readAsset(asset)))
}
