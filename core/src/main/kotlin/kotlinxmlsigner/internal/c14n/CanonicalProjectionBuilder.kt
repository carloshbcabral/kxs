package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Coalesces logical text across omitted source nodes and never exposes CDATA segmentation. */
internal class CanonicalProjectionBuilder(
    private val source: XmlNodeKey,
    private val name: XmlName,
    private val attributes: List<CanonicalProjectedAttribute>,
    private val namespaces: Map<String, String>,
    private val xmlContext: CanonicalProjectedXmlContext?,
    private val budget: CanonicalProjectionBudget,
) {
    private val children: MutableList<CanonicalProjectedNode> = ArrayList()
    private val pendingText: StringBuilder = StringBuilder()
    private val pendingOrigins: MutableList<XmlNodeKey> = ArrayList()

    fun text(source: XmlNodeKey, value: String): Unit {
        budget.event()
        budget.text(value.length)
        pendingText.append(value)
        pendingOrigins.add(source)
    }

    fun append(node: CanonicalProjectedNode): Unit {
        flushText()
        budget.step()
        children.add(node)
    }

    fun flushText(): Unit {
        if (pendingText.isNotEmpty()) {
            budget.event()
            budget.frame?.tree(pendingOrigins.size)
            children.add(
                CanonicalProjectedText(
                    value = pendingText.toString(),
                    observedSources = snapshotList(pendingOrigins),
                ),
            )
        }
        pendingText.clear()
        pendingOrigins.clear()
    }

    fun finish(): CanonicalProjectedElement {
        flushText()
        budget.step()
        budget.frame?.tree(children.size)
        return CanonicalProjectedElement(
            observedSource = source,
            name = name,
            attributes = attributes,
            children = snapshotList(children),
            namespaces = namespaces,
            enclosingXmlContext = xmlContext,
        )
    }
}
