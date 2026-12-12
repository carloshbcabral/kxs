package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

internal interface XmlVisitWork {
    fun selectionVisit()

    fun namespaceVisits(count: Int = 1)
}

internal interface XmlNamespaceWork : XmlVisitWork {
    fun context(key: XmlNodeKey): Map<String, String>?

    fun retainContext(key: XmlNodeKey, value: Map<String, String>)
}

/** Selection and rendering charge the same operation and share its namespace cache. */
internal interface XmlMembershipWork : XmlNamespaceWork {
    val checkpoint: () -> Unit
    val frame: XmlWorkFrame?

    fun selectionVisits(count: Int)

    fun completedMembershipCheck()
}

/** Read-only membership over the original source, without reference parsing or mutation. */
internal interface XmlSelectionView {
    val snapshot: XmlSnapshotView

    fun contains(atom: XmlAtomKey, work: XmlMembershipWork): Boolean
}

internal interface XmlKeyRejections {
    fun rejectForeignSnapshot(): Nothing

    fun rejectInvalidKey(): Nothing
}

/** A read view shares its source with other views but never retains their namespace caches. */
internal abstract class XmlSnapshotView(
    protected val source: XmlSnapshotSource,
    val workFrame: XmlWorkFrame?,
) : XmlKeyRejections {
    val document: XmlDocument
        get() = source.document

    val rootKey: XmlNodeKey
        get() = source.rootKey

    val documentKey: XmlNodeKey
        get() = source.documentKey

    val nodeCount: Int
        get() = source.nodeCount

    val idClaimCount: Int
        get() = source.ids.claimCount

    fun record(key: XmlNodeKey): XmlSnapshotNode {
        if (!source.owns(key)) rejectForeignSnapshot()
        val result = source.recordAtOrdinal(key.ordinal)
        if (result == null || result.key != key) rejectInvalidKey()
        workFrame?.tree()
        return result
    }

    fun recordAtOrdinal(ordinal: Int): XmlSnapshotNode =
        source.recordAtOrdinal(ordinal)?.also { workFrame?.tree() } ?: rejectInvalidKey()

    fun element(key: XmlNodeKey): XmlElement {
        val value = record(key).node
        if (value !is XmlElement) rejectInvalidKey()
        return value
    }

    fun findId(value: String): XmlNodeKey? = source.ids.find(value)

    fun attributeKey(
        element: XmlNodeKey,
        namespaceUri: String,
        localName: String,
    ): XmlAttributeKey {
        val key =
            XmlAttributeKey(element = element, namespaceUri = namespaceUri, localName = localName)
        attribute(key)
        return key
    }

    fun attribute(key: XmlAttributeKey): XmlAttribute =
        element(key.element).attributes.firstOrNull {
            it.name.namespaceUri == key.namespaceUri && it.name.localName == key.localName
        } ?: rejectInvalidKey()

    fun namespaceContext(element: XmlNodeKey, work: XmlNamespaceWork): Map<String, String> {
        work.selectionVisit()
        this.element(element)
        work.context(element)?.let {
            return it
        }
        val ancestors = ArrayDeque<XmlNodeKey>()
        var current: XmlNodeKey? = element
        var inherited: Map<String, String> = buildMap {
            this["xml"] = SNAPSHOT_XML_URI
            this[""] = ""
        }
        while (current != null && current != documentKey) {
            work.namespaceVisits()
            val cached = work.context(current)
            if (cached != null) {
                inherited = cached
                break
            }
            ancestors.addFirst(current)
            current = record(current).parent
        }
        for (ancestor in ancestors) {
            val declarations = this.element(ancestor).namespaces
            if (declarations.isNotEmpty()) {
                work.namespaceVisits(inherited.size)
                inherited = buildMap {
                    putAll(inherited)
                    for (binding in declarations) {
                        work.namespaceVisits()
                        this[binding.prefix] = binding.uri
                    }
                }
            }
            work.retainContext(ancestor, inherited)
        }
        return inherited
    }

    fun namespaceKey(
        element: XmlNodeKey,
        prefix: String,
        work: XmlNamespaceWork,
    ): XmlNamespaceKey? =
        if (namespaceContext(element, work)[prefix].isNullOrEmpty()) {
            null
        } else {
            XmlNamespaceKey(element, prefix)
        }

    fun namespaceAxis(element: XmlNodeKey, work: XmlNamespaceWork): List<XmlSnapshotNamespace> =
        buildList {
            for ((prefix, uri) in namespaceContext(element, work)) {
                work.namespaceVisits()
                if (uri.isNotEmpty()) {
                    add(XmlSnapshotNamespace(XmlNamespaceKey(element, prefix), uri))
                }
            }
        }

    fun ownerNode(atom: XmlAtomKey, work: XmlNamespaceWork): XmlNodeKey =
        when (atom) {
            is XmlNodeKey -> {
                record(atom).key
            }
            is XmlAttributeKey -> {
                attribute(atom)
                atom.element
            }
            is XmlNamespaceKey -> {
                if (namespaceKey(atom.element, atom.prefix, work) == null) {
                    rejectInvalidKey()
                }
                atom.element
            }
        }

    fun containsInSubtree(root: XmlNodeKey, atom: XmlAtomKey, work: XmlNamespaceWork): Boolean {
        work.selectionVisit()
        val start = record(root)
        val node = ownerNode(atom, work)
        return node.ordinal >= root.ordinal && node.ordinal < start.subtreeEndExclusive
    }
}
