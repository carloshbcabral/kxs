package kotlinxmlsigner.verification.opc

import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.SecureRandom
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

internal const val PAYLOAD = "<doc>Synthetic OPC document</doc>"
private const val RSA_BITS = 2_048
private const val ZIP_ENTRY_TIME = 1_780_315_200_000L

internal fun writeOpcPublicKeys(directory: File, first: PublicKey, second: PublicKey) {
    val firstBytes = checkNotNull(first.encoded)
    val secondBytes = checkNotNull(second.encoded)
    check(!firstBytes.contentEquals(secondBytes))
    File(directory, "signer-public-key.der").writeBytes(firstBytes)
    File(directory, "second-public-key.der").writeBytes(secondBytes)
}

internal fun writeUnsignedOpcFixture(file: File) {
    val types =
        """<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">""" +
            """<Default Extension="xml" ContentType="application/xml"/>""" +
            """<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>""" +
            "</Types>"
    val relationships =
        """<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">""" +
            """<Relationship Id="rId1" Type="urn:kxs:opc:test:document" Target="doc.xml"/>""" +
            "</Relationships>"
    file.outputStream().use { output ->
        ZipOutputStream(output).use { archive ->
            for ((name, xml) in
                mapOf(
                    "[Content_Types].xml" to types,
                    "_rels/.rels" to relationships,
                    "doc.xml" to PAYLOAD,
                    "note.xml" to "<note/>",
                )) {
                val entry = ZipEntry(name)
                entry.time = ZIP_ENTRY_TIME
                archive.putNextEntry(entry)
                archive.write(xml.encodeToByteArray())
                archive.closeEntry()
            }
        }
    }
}

internal fun entryBytes(file: File, part: String): ByteArray =
    ZipFile(file).use { archive ->
        archive.getInputStream(checkNotNull(archive.getEntry(part.removePrefix("/")))).use {
            it.readBytes()
        }
    }

internal fun ownedChild(parent: File, name: String): File =
    File(parent, name).also { check(it.mkdir()) }

// Public deterministic seeds are solely for the matched host fixture. No private key is serialized.
internal fun opcTestKey(role: String): KeyPair {
    val random = SecureRandom.getInstance("SHA1PRNG")
    random.setSeed("KotlinXmlSigner/OPC/verification/v1/$role".encodeToByteArray())
    return KeyPairGenerator.getInstance("RSA").run {
        initialize(RSA_BITS, random)
        generateKeyPair()
    }
}
