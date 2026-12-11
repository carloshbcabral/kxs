package kotlinxmlsigner.internal.xml

import java.util.Collections
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.xmlwork.XmlTraversalWork
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

internal fun <T> snapshotList(values: Collection<T>): List<T> =
    Collections.unmodifiableList(ArrayList(values))

/** One immutable normalized source, with identities independent of serialization views. */
internal class XmlSnapshot
private constructor(
    private val source: Source,
    val workFrame: XmlWorkFrame?,
) {
    val document: XmlDocument
        get() = source.document

    val rootKey: XmlNodeKey
        get() = source.rootKey

    val referenceLimits: XmlReferenceLimits
        get() = source.referenceLimits

    /** Keeps node identities when the read view outlives verification. */
    val unmetered: XmlSnapshot
        get() = if (workFrame == null) this else XmlSnapshot(source, workFrame = null)

    val documentKey: XmlNodeKey
        get() = source.documentKey

    val nodeCount: Int
        get() = source.nodeCount

    val idClaimCount: Int
        get() = source.ids.claimCount

    fun record(key: XmlNodeKey): XmlSnapshotNode = source.record(key).also { workFrame?.tree() }

    fun recordAtOrdinal(ordinal: Int): XmlSnapshotNode =
        source.recordAtOrdinal(ordinal).also { workFrame?.tree() }

    fun element(key: XmlNodeKey): XmlElement {
        val value = record(key).node
        if (value !is XmlElement) rejectReference(XmlReferenceRejection.INVALID_KEY)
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
        } ?: rejectReference(XmlReferenceRejection.INVALID_KEY)

    fun namespaceContext(element: XmlNodeKey, work: XmlSelectionWork): Map<String, String> {
        work.selectionVisit()
        this.element(element)
        work.context(element)?.let {
            return it
        }
        val ancestors = ArrayDeque<XmlNodeKey>()
        var current: XmlNodeKey? = element
        var inherited: Map<String, String> = mapOf("xml" to SNAPSHOT_XML_URI, "" to "")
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
                val result = inherited.toMutableMap()
                for (binding in declarations) {
                    work.namespaceVisits()
                    result[binding.prefix] = binding.uri
                }
                inherited = Collections.unmodifiableMap(result)
            }
            work.retainContext(ancestor, inherited)
        }
        return inherited
    }

    fun namespaceKey(
        element: XmlNodeKey,
        prefix: String,
        work: XmlSelectionWork,
    ): XmlNamespaceKey? =
        if (namespaceContext(element, work)[prefix].isNullOrEmpty()) {
            null
        } else {
            XmlNamespaceKey(element, prefix)
        }

    fun namespaceAxis(element: XmlNodeKey, work: XmlSelectionWork): List<XmlSnapshotNamespace> =
        snapshotList(
            namespaceContext(element, work).mapNotNull { (prefix, uri) ->
                work.namespaceVisits()
                if (uri.isEmpty()) {
                    null
                } else {
                    XmlSnapshotNamespace(XmlNamespaceKey(element, prefix), uri)
                }
            },
        )

    fun ownerNode(atom: XmlAtomKey, work: XmlSelectionWork): XmlNodeKey =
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
                    rejectReference(XmlReferenceRejection.INVALID_KEY)
                }
                atom.element
            }
        }

    fun containsInSubtree(root: XmlNodeKey, atom: XmlAtomKey, work: XmlSelectionWork): Boolean {
        work.selectionVisit()
        val start = record(root)
        val node = ownerNode(atom, work)
        return node.ordinal >= root.ordinal && node.ordinal < start.subtreeEndExclusive
    }

    private class Source(
        private val owner: Any,
        val document: XmlDocument,
        private val records: List<XmlSnapshotNode>,
        val ids: XmlIdIndex,
        val referenceLimits: XmlReferenceLimits,
    ) {
        val rootKey: XmlNodeKey = records.first { it.key.kind == XmlSnapshotNodeKind.ELEMENT }.key
        val documentKey: XmlNodeKey
            get() = records.first().key

        val nodeCount: Int
            get() = records.size

        fun record(key: XmlNodeKey): XmlSnapshotNode {
            if (!key.belongsTo(owner)) {
                rejectReference(XmlReferenceRejection.FOREIGN_SNAPSHOT)
            }
            val result = records.getOrNull(key.ordinal)
            if (result == null || result.key != key) {
                rejectReference(XmlReferenceRejection.INVALID_KEY)
            }
            return result
        }

        fun recordAtOrdinal(ordinal: Int): XmlSnapshotNode =
            records.getOrNull(ordinal) ?: rejectReference(XmlReferenceRejection.INVALID_KEY)
    }

    companion object {
        fun prepare(
            xml: String,
            idPolicy: XmlIdPolicy = XmlIdPolicy(),
            limits: XmlLimits = XmlLimits(),
            work: XmlSelectionWork,
        ): XmlSnapshot =
            fromDocument(
                document =
                    SecureXmlReader.read(
                        xml = xml,
                        limits = limits,
                        checkpoint = work.checkpoint,
                        frame = work.frame,
                    ),
                idPolicy = idPolicy,
                limits = limits,
                work = work,
            )

        fun fromDocument(
            document: XmlDocument,
            idPolicy: XmlIdPolicy = XmlIdPolicy(),
            limits: XmlLimits = XmlLimits(),
            work: XmlSelectionWork,
        ): XmlSnapshot {
            work.checkpoint()
            val normalized =
                XmlSnapshotNormalization.copy(
                    document = document,
                    policy = idPolicy,
                    limits = limits,
                    work = work,
                )
            if (normalized.children.count { it is XmlElement } != 1) {
                throw XmlProcessingException(XmlRejection.MALFORMED_XML)
            }
            val owner = Any()
            val records =
                XmlSnapshotBuilder.index(
                    normalized,
                    owner,
                    XmlTraversalWork(checkpoint = work::selectionVisit, frame = work.frame),
                )
            val ids = XmlIdIndex.build(records, idPolicy, work)
            work.checkpoint()
            val source =
                Source(
                    owner = owner,
                    document = normalized,
                    records = records,
                    ids = ids,
                    referenceLimits = work.limits,
                )
            return XmlSnapshot(source, work.frame).also {
                work.checkpoint()
            }
        }
    }
}
