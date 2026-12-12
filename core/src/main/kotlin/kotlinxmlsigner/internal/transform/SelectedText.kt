package kotlinxmlsigner.internal.transform

import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.xml.XmlText

/** Collects selected XML character data in document order, charging each visit and character. */
internal fun selectedText(selection: XmlNodeSelection, work: XmlSelectionWork): String {
    val snapshot = selection.snapshot
    return buildString {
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
}
