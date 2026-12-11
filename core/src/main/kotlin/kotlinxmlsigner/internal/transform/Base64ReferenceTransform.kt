package kotlinxmlsigner.internal.transform

import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.xml.XmlText

/** Decodes the selected XML character data in source document order. */
internal object Base64ReferenceTransform {
    const val ALGORITHM = "http://www.w3.org/2000/09/xmldsig#base64"

    fun decode(
        selection: XmlNodeSelection,
        maximumDecodedBytes: Int,
        work: XmlSelectionWork,
    ): ByteArray {
        val snapshot = selection.snapshot
        val lexical = buildString {
            for (index in 0 until snapshot.nodeCount) {
                work.selectionVisit()
                val entry = snapshot.recordAtOrdinal(index)
                val text = entry.node as? XmlText ?: continue
                if (selection.contains(entry.key, work)) {
                    work.selectionVisits(text.value.length)
                    append(text.value)
                }
            }
        }
        return SignatureBase64.decode(
            lexical = lexical,
            maximumLexicalCharacters = work.limits.maxSelectionVisits,
            maximumDecodedBytes = maximumDecodedBytes,
            checkpoint = work.checkpoint,
        )
    }
}
