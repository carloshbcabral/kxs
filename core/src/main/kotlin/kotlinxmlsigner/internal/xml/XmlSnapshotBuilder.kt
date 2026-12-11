package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.internal.xmlwork.XmlTraversalWork

/** Iterative preorder source index; subtree intervals include all retained descendant nodes. */
internal object XmlSnapshotBuilder {
    fun index(
        document: XmlDocument,
        owner: XmlSnapshotOwner,
        work: XmlTraversalWork,
    ): List<XmlSnapshotNode> {
        val checkpoint = work.checkpoint
        val frameBudget = work.frame
        val documentKey = XmlNodeKey.create(owner, ordinal = 0, kind = XmlSnapshotNodeKind.DOCUMENT)
        val pending =
            arrayListOf(
                Pending(key = documentKey, node = null, parent = null, childElementOrdinal = -1),
            )
        val frames = ArrayDeque<Frame>()
        frames.addLast(Frame(documentKey, document.children.iterator()))
        while (frames.isNotEmpty()) {
            checkpoint()
            val frame = frames.last()
            if (!frame.children.hasNext()) {
                pending[frame.key.ordinal].end = pending.size
                frames.removeLast()
            } else {
                frameBudget?.tree()
                val node = frame.children.next()
                val kind = kind(node)
                val key = XmlNodeKey.create(owner, pending.size, kind)
                val ordinal = if (node is XmlElement) frame.takeElementOrdinal() else -1
                pending.add(
                    Pending(
                        key = key,
                        node = node,
                        parent = frame.key,
                        childElementOrdinal = ordinal,
                    ),
                )
                if (node is XmlElement) frames.addLast(Frame(key, node.children.iterator()))
            }
        }
        return buildList(pending.size) {
            for (entry in pending) {
                frameBudget?.tree()
                add(entry.freeze())
            }
            frameBudget?.tree(size)
        }
    }

    private fun kind(node: XmlNode): XmlSnapshotNodeKind =
        when (node) {
            is XmlElement -> XmlSnapshotNodeKind.ELEMENT
            is XmlText -> XmlSnapshotNodeKind.TEXT
            is XmlComment -> XmlSnapshotNodeKind.COMMENT
            is XmlInstruction -> XmlSnapshotNodeKind.INSTRUCTION
        }

    private class Pending(
        val key: XmlNodeKey,
        val node: XmlNode?,
        val parent: XmlNodeKey?,
        val childElementOrdinal: Int,
    ) {
        var end: Int = key.ordinal + 1

        fun freeze(): XmlSnapshotNode =
            XmlSnapshotNode(
                key = key,
                node = node,
                parent = parent,
                subtreeEndExclusive = end,
                childElementOrdinal = childElementOrdinal,
            )
    }

    private class Frame(val key: XmlNodeKey, val children: Iterator<XmlNode>) {
        private var nextElement: Int = 0

        fun takeElementOrdinal(): Int = nextElement++
    }
}
