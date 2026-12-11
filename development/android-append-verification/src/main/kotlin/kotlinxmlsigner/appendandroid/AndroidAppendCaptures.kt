package kotlinxmlsigner.appendandroid

import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Base64
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinxmlsigner.privatefixtures.multisignature.AppendCapture
import kotlinxmlsigner.privatefixtures.multisignature.AppendPlan
import kotlinxmlsigner.privatefixtures.multisignature.AppendTotals
import kotlinxmlsigner.privatefixtures.multisignature.appendCaptureDeclaration
import org.json.JSONArray
import org.json.JSONObject

/** Exports public two-signature documents; the Android Keystore handle stays on the device. */
internal class AndroidAppendCaptures(private val keys: AppendPairedKeys) {
    private val portable = AppendPublicArchive(AppendTotals.CAPTURES * FILES_PER_CAPTURE)
    private val opaque = AppendPublicArchive(FILES_PER_CAPTURE)
    private var position = 0
    private var references = 0
    private var isOpaqueCaptured = false

    fun append(value: AppendCapture): Unit {
        val selected =
            if (value.isOpaque) {
                check(
                    !isOpaqueCaptured && value.id == "K01" && position == AppendPlan.captures.size,
                )
                isOpaqueCaptured = true
                opaque
            } else {
                check(
                    position < AppendPlan.captures.size &&
                        value.id == AppendPlan.captures[position],
                )
                position++
                references +=
                    value.document.oldSigner.targets.size + value.document.newSigner.targets.size
                portable
            }
        val document = value.document
        selected.append("${value.id}/document.xml", document.xml.encodeToByteArray())
        for ((name, signer) in
            listOf(
                "old-public-key.x509" to document.oldSigner,
                "new-public-key.x509" to document.newSigner,
            )) {
            val encoded = signer.key.encoded
            if (signer.role != "ANDROID_KEYSTORE") {
                check(MessageDigest.isEqual(encoded, keys.pair(signer.role).public.encoded))
            } else {
                check(value.isOpaque && name == "new-public-key.x509")
            }
            selected.append("${value.id}/$name", encoded)
        }
        selected.append(
            "${value.id}/signatures.tsv",
            appendCaptureDeclaration(document).encodeToByteArray(),
        )
    }

    fun finish(): JSONObject {
        check(position == AppendTotals.CAPTURES && references == AppendTotals.REFERENCES)
        check(isOpaqueCaptured)
        return JSONObject()
            .put("schema", "append-android-generated-public-fixtures-v1")
            .put("portable", portable.finish())
            .put("opaque", opaque.finish())
            .put("originalCaptures", position)
            .put("opaqueSupplements", 1)
            .put("portableReferences", references)
            .put("opaqueReferences", OPAQUE_REFERENCE_COUNT)
            .put("privateKeyMaterialIncluded", false)
            .put("independentFullXmlVerification", "PENDING")
    }
}

private class AppendPublicArchive(private val expectedEntries: Int) {
    private val output = ByteArrayOutputStream()
    private val archive = ZipOutputStream(output)
    private val names: MutableSet<String> = linkedSetOf()
    private val entries = JSONArray()

    fun append(name: String, bytes: ByteArray): Unit {
        check(bytes.isNotEmpty() && bytes.size <= ENTRY_CAP)
        check(names.add(name) && names.size <= expectedEntries)
        archive.putNextEntry(ZipEntry(name).also { it.time = 0L })
        archive.write(bytes)
        archive.closeEntry()
        entries.put(
            JSONObject()
                .put("name", name)
                .put("bytes", bytes.size)
                .put("sha256", appendDigest(bytes)),
        )
    }

    fun finish(): JSONObject {
        archive.close()
        check(names.size == expectedEntries)
        val bytes = output.toByteArray()
        check(bytes.size <= ZIP_CAP)
        return JSONObject()
            .put("count", names.size)
            .put("bytes", bytes.size)
            .put("sha256", appendDigest(bytes))
            .put("entries", entries)
            .put("zipBase64", Base64.getEncoder().encodeToString(bytes))
    }
}

private const val FILES_PER_CAPTURE: Int = 4
private const val ENTRY_CAP: Int = 65_536
private const val ZIP_CAP: Int = 262_144

private const val OPAQUE_REFERENCE_COUNT: Int = 4
