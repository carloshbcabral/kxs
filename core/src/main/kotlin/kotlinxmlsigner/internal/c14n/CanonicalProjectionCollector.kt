package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.xml.SNAPSHOT_XML_URI
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshotNode
import kotlinxmlsigner.internal.xml.XmlSnapshotView
import kotlinxmlsigner.internal.xml.XmlText

/**
 * Library-owned output observer for one requested payload, with no consumer callback or reparse.
 * Results are provisional until the caller validates the completed digest and admission policy.
 */
internal class CanonicalProjectionCollector(
    private val snapshot: XmlSnapshotView,
    private val target: XmlNodeKey,
    private val budget: CanonicalProjectionBudget,
) {
    private val frames: ArrayDeque<CanonicalProjectionFrame> = ArrayDeque()
    private var pending: PendingProjection? = PendingProjection()
    private val active: PendingProjection
        get() = pending ?: rejectProjection(CanonicalProjectionRejection.INVALID_TRACE)

    private val origins: CanonicalProjectionOrigins = CanonicalProjectionOrigins(snapshot, budget)
    private val namespaces: CanonicalProjectionNamespaces = CanonicalProjectionNamespaces(budget)
    private val isComplete: Boolean
        get() = pending == null

    private var completedReceipt: CanonicalProjectionReceipt? = null

    init {
        snapshot.element(target)
    }

    fun begin(
        record: XmlSnapshotNode,
        node: XmlElement,
        attributes: List<XmlAttribute>,
        namespaces: List<XmlNamespace>,
    ): Unit {
        budget.step()
        if (
            isComplete ||
                snapshot.record(record.key) !== record ||
                snapshot.element(record.key) !== node
        ) {
            rejectProjection(CanonicalProjectionRejection.INVALID_TRACE)
        }
        val parent = frames.lastOrNull()
        val isCaptured = parent?.builder != null || record.key == target
        val isRelevant = isRelevant(record, isCaptured)
        val parentNamespaces = parent?.namespaces ?: CanonicalProjectionNamespaces.initial
        val outputNamespaces =
            if (isRelevant) {
                this.namespaces.merge(parentNamespaces, namespaces)
            } else {
                parentNamespaces
            }
        val relevantAttributes =
            if (isCaptured) {
                attributes
            } else if (isRelevant) {
                attributes.filter { attribute ->
                    budget.step()
                    attribute.name.namespaceUri == SNAPSHOT_XML_URI
                }
            } else {
                emptyList()
            }
        val emittedAttributes = origins.attributes(record.key, relevantAttributes)
        val inheritedXml = parent?.xmlContext
        val xmlContext = xmlContext(record.key, emittedAttributes, inheritedXml)
        val builder =
            if (isCaptured) {
                budget.event()
                parent?.builder?.flushText()
                active.emittedNodes.add(record.key)
                CanonicalProjectionBuilder(
                    source = record.key,
                    name = node.name,
                    attributes = emittedAttributes,
                    namespaces = outputNamespaces,
                    xmlContext = inheritedXml,
                    budget = budget,
                )
            } else {
                null
            }
        frames.addLast(
            CanonicalProjectionFrame(
                source = record.key,
                namespaces = outputNamespaces,
                xmlContext = xmlContext,
                builder = builder,
            ),
        )
    }

    fun text(key: XmlNodeKey, value: String): Unit {
        budget.step()
        val node = snapshot.record(key).node
        if (isComplete || node !is XmlText || node.value != value) {
            rejectProjection(CanonicalProjectionRejection.INVALID_TRACE)
        }
        val builder = frames.lastOrNull()?.builder ?: return
        builder.text(key, value)
        active.emittedNodes.add(key)
    }

    fun comment(key: XmlNodeKey, node: XmlComment): Unit {
        budget.step()
        if (isComplete || snapshot.record(key).node !== node) {
            rejectProjection(CanonicalProjectionRejection.INVALID_TRACE)
        }
        val builder = frames.lastOrNull()?.builder ?: return
        budget.event()
        budget.text(node.value.length)
        builder.append(CanonicalProjectedComment(key, node.value))
        active.emittedNodes.add(key)
    }

    fun instruction(key: XmlNodeKey, node: XmlInstruction): Unit {
        budget.step()
        if (isComplete || snapshot.record(key).node !== node) {
            rejectProjection(CanonicalProjectionRejection.INVALID_TRACE)
        }
        val builder = frames.lastOrNull()?.builder ?: return
        budget.event()
        budget.text(node.target.length)
        budget.text(node.data.length)
        builder.append(
            CanonicalProjectedInstruction(
                observedSource = key,
                target = node.target,
                data = node.data,
            ),
        )
        active.emittedNodes.add(key)
    }

    fun end(key: XmlNodeKey): Unit {
        budget.step()
        snapshot.record(key)
        if (isComplete) rejectProjection(CanonicalProjectionRejection.INVALID_TRACE)
        val frame =
            frames.removeLastOrNull()
                ?: rejectProjection(CanonicalProjectionRejection.INVALID_TRACE)
        if (frame.source != key) rejectProjection(CanonicalProjectionRejection.INVALID_TRACE)
        val builder = frame.builder ?: return
        val element = builder.finish()
        budget.event()
        active.elements[key] = element
        frames.lastOrNull()?.builder?.append(element)
    }

    fun result(key: XmlNodeKey = target): CanonicalProjectedElement? {
        completedReceipt?.let {
            return it.element(key)
        }
        snapshot.element(key)
        rejectProjection(CanonicalProjectionRejection.INVALID_TRACE)
    }

    fun hasNode(key: XmlNodeKey): Boolean {
        completedReceipt?.let {
            return it.hasNode(key)
        }
        snapshot.record(key)
        rejectProjection(CanonicalProjectionRejection.INVALID_TRACE)
    }

    fun complete(): Unit {
        budget.step()
        if (isComplete || frames.isNotEmpty()) {
            rejectProjection(CanonicalProjectionRejection.INVALID_TRACE)
        }
        budget.event()
        val index = active
        completedReceipt =
            CanonicalProjectionReceipt(
                snapshot = snapshot,
                target = target,
                elements = index.elements,
                emittedNodes = index.emittedNodes,
            )
        pending = null
    }

    fun receipt(): CanonicalProjectionReceipt =
        completedReceipt ?: rejectProjection(CanonicalProjectionRejection.INVALID_TRACE)

    private fun xmlContext(
        key: XmlNodeKey,
        attributes: List<CanonicalProjectedAttribute>,
        inherited: CanonicalProjectedXmlContext?,
    ): CanonicalProjectedXmlContext? {
        val xmlAttributes = attributes.filter { attribute ->
            budget.step()
            attribute.name.namespaceUri == SNAPSHOT_XML_URI
        }
        if (xmlAttributes.isEmpty()) return inherited
        budget.event()
        return CanonicalProjectedXmlContext(
            observedElement = key,
            attributes = snapshotList(xmlAttributes),
            enclosing = inherited,
        )
    }

    private fun isRelevant(record: XmlSnapshotNode, isCaptured: Boolean): Boolean =
        isCaptured ||
            (target.ordinal >= record.key.ordinal && target.ordinal < record.subtreeEndExclusive)
}

/** Sole write owner until completion transfers both private indexes to the receipt. */
private class PendingProjection {
    val elements: MutableMap<XmlNodeKey, CanonicalProjectedElement> = HashMap()
    val emittedNodes: MutableSet<XmlNodeKey> = HashSet()
}

private data class CanonicalProjectionFrame(
    val source: XmlNodeKey,
    val namespaces: Map<String, String>,
    val xmlContext: CanonicalProjectedXmlContext?,
    val builder: CanonicalProjectionBuilder?,
)
