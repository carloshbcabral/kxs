package kotlinxmlsigner.privatecoverage.signaturegap

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.coroutines.CancellationException
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree

internal enum class GapSubject {
    INTERNAL_CONTRACT,
    PUBLIC_FACADE,
}

internal data class GapRow(
    val id: String,
    val subject: GapSubject,
    val isPassed: Boolean,
    val code: String,
)

internal class GapSuite(val checkpoint: () -> Unit) {
    val rows: MutableList<GapRow> = ArrayList()

    suspend fun case(
        id: String,
        subject: GapSubject = GapSubject.INTERNAL_CONTRACT,
        action: suspend () -> Unit,
    ) {
        checkpoint()
        check(rows.none { it.id == id })
        val row =
            try {
                action()
                GapRow(id = id, subject = subject, isPassed = true, code = "MATCH")
            } catch (failure: CancellationException) {
                throw failure
            } catch (_: SignatureOperationException) {
                GapRow(
                    id = id,
                    subject = subject,
                    isPassed = false,
                    code = "UNEXPECTED_SIGNATURE_REJECTION",
                )
            } catch (_: XmlReferenceException) {
                GapRow(
                    id = id,
                    subject = subject,
                    isPassed = false,
                    code = "UNEXPECTED_REFERENCE_REJECTION",
                )
            } catch (_: XmlProcessingException) {
                GapRow(
                    id = id,
                    subject = subject,
                    isPassed = false,
                    code = "UNEXPECTED_XML_REJECTION",
                )
            } catch (_: IllegalStateException) {
                GapRow(id = id, subject = subject, isPassed = false, code = "ASSERTION_FAILURE")
            }
        rows.add(row)
        checkpoint()
    }

    fun tree(xml: String): SignatureTree {
        val work = XmlSelectionWork(limits = XmlReferenceLimits(), checkpoint = checkpoint)
        return SignatureTree(XmlSnapshot.prepare(xml = xml, work = work), work)
    }
}

internal const val GAP_DS: String = "http://www.w3.org/2000/09/xmldsig#"
internal const val GAP_EXCLUSIVE: String = "http://www.w3.org/2001/10/xml-exc-c14n#"
private const val MAX_ASSET_BYTES = 8_388_608

internal fun expectShape(expected: SignatureRejection, action: () -> Unit) {
    try {
        action()
    } catch (failure: SignatureOperationException) {
        check(failure.reason == expected)
        return
    }
    error("Expected typed signature rejection.")
}

internal fun expectReference(expected: XmlReferenceRejection, action: () -> Unit) {
    try {
        action()
    } catch (failure: XmlReferenceException) {
        check(failure.reason == expected)
        return
    }
    error("Expected typed reference rejection.")
}

internal fun expectXml(expected: XmlRejection, action: () -> Unit) {
    try {
        action()
    } catch (failure: XmlProcessingException) {
        check(failure.reason == expected)
        return
    }
    error("Expected typed XML rejection.")
}

internal fun boundedInput(root: Path, relative: String): ByteArray {
    val path = root.resolve(relative).normalize()
    require(
        path.startsWith(root) &&
            Files.isRegularFile(path) &&
            Files.size(path) <= MAX_ASSET_BYTES.toLong(),
    )
    return Files.readAllBytes(path).also { check(it.size <= MAX_ASSET_BYTES) }
}
