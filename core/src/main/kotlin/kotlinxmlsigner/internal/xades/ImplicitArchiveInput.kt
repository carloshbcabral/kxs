package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val MAXIMUM_ARCHIVE_INPUT_BYTES = 8_388_608

/** Ordered implicit archive octets from one verified signature and its signed transformations. */
internal class ImplicitArchiveInput(
    private val tree: ProfileSemanticTree,
    private val work: SignatureCanonicalWork,
    private val verified: SignatureEngineResult,
    unsigned: XmlNodeKey,
) {
    private val layout = archiveLayout(verified.shape.signature, unsigned)

    fun coveredNames(earlier: List<XmlNodeKey>): List<XmlExpandedName> = earlier.map { key ->
        tree.core.work.selectionVisit()
        val name = tree.core.snapshot.element(key).name
        XmlExpandedName(namespaceUri = name.namespaceUri, localName = name.localName)
    }

    private fun archiveLayout(signature: XmlNodeKey, unsigned: XmlNodeKey): ArchiveLayout {
        val snapshot = tree.core.snapshot
        val qualifying = checkNotNull(snapshot.record(unsigned).parent)
        val owner = checkNotNull(snapshot.record(qualifying).parent)
        check(snapshot.record(owner).parent == signature)
        val children = tree.children(signature)
        val keyInfo = children.getOrNull(2)?.takeIf { tree.core.isElement(it, "KeyInfo") }
        val objects = children.filter { it != owner && tree.core.isElement(it, "Object") }
        return ArchiveLayout(children.take(2) + listOfNotNull(keyInfo), objects)
    }

    fun read(
        earlier: List<XmlNodeKey>,
        method: SignatureCanonicalization,
    ): ByteArray {
        val output = ArchiveInput(tree.core.work.checkpoint)
        for (reference in verified.references) {
            val selection =
                reference.selection ?: semanticUnsupported("ARCHIVE_TRANSFORM_RESULT_NOT_AVAILABLE")
            check(selection.snapshot === tree.core.snapshot)
            // An explicit final canonicalization has produced octets already. Apply the archive
            // algorithm only to the node set that would otherwise need implicit conversion.
            val finalMethod = reference.reference.transforms.lastOrNull()?.canonicalization
            output.add(
                work.write(
                    selection = selection,
                    method = finalMethod ?: method,
                    isSignedInfo = false,
                ),
            )
        }
        for (key in layout.fixed + earlier + layout.objects) {
            val selection =
                XmlNodeSelection.Builder(tree.core.snapshot, tree.core.work)
                    .includeSubtree(key)
                    .build(key)
            output.add(work.write(selection = selection, method = method, isSignedInfo = false))
        }
        return output.toByteArray()
    }
}

private data class ArchiveLayout(val fixed: List<XmlNodeKey>, val objects: List<XmlNodeKey>)

private class ArchiveInput(private val checkpoint: () -> Unit) {
    private val parts = ArrayList<ByteArray>()
    private var size = 0

    fun add(bytes: ByteArray) {
        if (bytes.size > MAXIMUM_ARCHIVE_INPUT_BYTES - size) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        parts.add(bytes)
        size += bytes.size
    }

    fun toByteArray(): ByteArray {
        checkpoint()
        val result = ByteArray(size)
        var offset = 0
        for (bytes in parts) {
            checkpoint()
            bytes.copyInto(result, destinationOffset = offset)
            offset += bytes.size
        }
        return result
    }
}
