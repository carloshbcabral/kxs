package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlSnapshotNode
import kotlinxmlsigner.internal.xml.XmlText

/** Serializes exact owned source atoms without reparsing, cloning, or widening membership. */
internal object CanonicalSelectionWriter {
    fun write(
        selection: XmlNodeSelection,
        options: CanonicalSelectionOptions,
        work: XmlSelectionWork,
        projection: CanonicalProjectionCollector? = null,
    ): ByteArray {
        work.selectionVisit()
        val state =
            CanonicalSelectionTraversal(
                selection = selection,
                options = options,
                work = work,
                projection = projection,
            )
        for (ordinal in 1 until selection.snapshot.nodeCount) {
            work.selectionVisit()
            state.closeBefore(ordinal)
            state.visit(selection.snapshot.recordAtOrdinal(ordinal))
        }
        state.closeBefore(selection.snapshot.nodeCount)
        val result = state.output.result()
        projection?.complete()
        return result
    }
}

private class CanonicalSelectionTraversal(
    private val selection: XmlNodeSelection,
    private val options: CanonicalSelectionOptions,
    private val work: XmlSelectionWork,
    private val projection: CanonicalProjectionCollector?,
) {
    val output: CanonicalByteOutput =
        CanonicalByteOutput(options.maxOutputBytes, work.checkpoint, work.frame)
    private val workFrame = work.frame
    private val frames: ArrayDeque<CanonicalSelectionFrame> = ArrayDeque()
    private val namespaces: CanonicalSelectionNamespaces =
        CanonicalSelectionNamespaces(selection = selection, options = options, work = work)
    private val attributes: CanonicalSelectionAttributes =
        CanonicalSelectionAttributes(selection = selection, options = options, work = work)

    fun closeBefore(ordinal: Int): Unit {
        while (frames.isNotEmpty() && frames.last().record.subtreeEndExclusive <= ordinal) {
            work.selectionVisit()
            val frame = frames.removeLast()
            output.raw("</")
            CanonicalSelectionOutput.name(
                name = selection.snapshot.element(frame.record.key).name,
                output = output,
            )
            output.raw(">")
            projection?.end(key = frame.record.key)
        }
    }

    fun visit(record: XmlSnapshotNode): Unit {
        workFrame?.tree()
        val isIncluded = selection.contains(atom = record.key, work = work)
        when (val node = record.node) {
            is XmlElement -> element(record = record, node = node, isIncluded = isIncluded)
            is XmlText ->
                if (isIncluded) {
                    output.text(node.value)
                    projection?.text(key = record.key, value = node.value)
                }
            is XmlComment ->
                if (isIncluded && options.isIncludingComments) {
                    outside(record = record, before = true)
                    CanonicalSelectionOutput.comment(node = node, output = output)
                    projection?.comment(key = record.key, node = node)
                    outside(record = record, before = false)
                }
            is XmlInstruction ->
                if (isIncluded) {
                    outside(record = record, before = true)
                    CanonicalSelectionOutput.instruction(node = node, output = output)
                    projection?.instruction(key = record.key, node = node)
                    outside(record = record, before = false)
                }
            null -> Unit
        }
    }

    private fun element(record: XmlSnapshotNode, node: XmlElement, isIncluded: Boolean): Unit {
        val selectedAttributes = attributes.selected(record)
        val frame =
            CanonicalSelectionFrame(
                record = record,
                selectedNamespaces = namespaces.axis(record),
                visiblePrefixes =
                    namespaces.visible(record = record, attributes = selectedAttributes),
            )
        if (isIncluded) {
            output.raw("<")
            CanonicalSelectionOutput.name(name = node.name, output = output)
        }
        val emittedNamespaces =
            namespaces.declarations(current = frame, ancestors = frames, isIncluded = isIncluded)
        for (binding in emittedNamespaces) {
            work.namespaceVisits()
            CanonicalSelectionOutput.namespace(binding = binding, output = output)
            if (isIncluded) frame.renderedNamespaces.add(binding.prefix)
        }
        if (isIncluded) attributes.inherit(record = record, result = selectedAttributes)
        work.selectionVisits(selectedAttributes.size)
        val emittedAttributes =
            selectedAttributes.sortedWith(
                CanonicalNamespaces.attributeOrder(work::selectionVisit),
            )
        for (attribute in emittedAttributes) {
            work.selectionVisit()
            CanonicalSelectionOutput.attribute(attribute = attribute, output = output)
        }
        if (isIncluded) {
            output.raw(">")
            projection?.begin(
                record = record,
                node = node,
                attributes = emittedAttributes,
                namespaces = emittedNamespaces,
            )
            work.selectionVisit()
            frames.addLast(frame)
        }
    }

    private fun outside(record: XmlSnapshotNode, before: Boolean): Unit {
        if (record.parent != selection.snapshot.documentKey) return
        val isAfterRoot = record.key.ordinal > selection.snapshot.rootKey.ordinal
        if (before == isAfterRoot) output.raw("\n")
    }
}
