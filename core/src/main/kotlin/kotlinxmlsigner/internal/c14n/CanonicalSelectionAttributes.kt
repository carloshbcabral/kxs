package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.CanonicalXmlVersion
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.SNAPSHOT_XML_URI
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlAttributeKey
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshotNode

/** Physical membership and serialization-only inherited/fixed attributes remain distinct. */
internal class CanonicalSelectionAttributes(
    private val selection: XmlNodeSelection,
    private val options: CanonicalSelectionOptions,
    private val work: XmlSelectionWork,
) {
    private val snapshot: XmlSnapshot = selection.snapshot

    fun selected(record: XmlSnapshotNode): MutableList<XmlAttribute> {
        val result = ArrayList<XmlAttribute>()
        for (attribute in snapshot.element(record.key).attributes) {
            work.selectionVisit()
            val key =
                XmlAttributeKey(
                    element = record.key,
                    namespaceUri = attribute.name.namespaceUri,
                    localName = attribute.name.localName,
                )
            if (selection.contains(atom = key, work = work)) result.add(attribute)
        }
        return result
    }

    fun inherit(record: XmlSnapshotNode, result: MutableList<XmlAttribute>): Unit {
        if (options.inclusiveNamespacePrefixes != null || !isOrphan(record)) return
        val element = snapshot.element(record.key)
        inheritSimple(record = record, element = element, result = result)
        if (options.inclusiveVersion == CanonicalXmlVersion.XML_1_1) {
            fixBase(record = record, element = element, result = result)
        }
    }

    private fun isOrphan(record: XmlSnapshotNode): Boolean {
        val parent = record.parent ?: return false
        return parent != snapshot.documentKey && !selection.contains(atom = parent, work = work)
    }

    private fun inheritSimple(
        record: XmlSnapshotNode,
        element: XmlElement,
        result: MutableList<XmlAttribute>,
    ): Unit {
        val seen = HashSet<String>()
        for (attribute in element.attributes) {
            work.selectionVisit()
            if (attribute.name.namespaceUri == SNAPSHOT_XML_URI) seen.add(attribute.name.localName)
        }
        var ancestor = record.parent
        while (ancestor != null && ancestor != snapshot.documentKey) {
            work.selectionVisit()
            for (attribute in snapshot.element(ancestor).attributes) {
                work.selectionVisit()
                if (isInheritable(attribute) && seen.add(attribute.name.localName)) {
                    result.add(attribute)
                }
            }
            ancestor = snapshot.record(ancestor).parent
        }
    }

    private fun isInheritable(attribute: XmlAttribute): Boolean {
        if (attribute.name.namespaceUri != SNAPSHOT_XML_URI) return false
        return options.inclusiveVersion == CanonicalXmlVersion.XML_1_0 ||
            attribute.name.localName == "lang" ||
            attribute.name.localName == "space"
    }

    private fun fixBase(
        record: XmlSnapshotNode,
        element: XmlElement,
        result: MutableList<XmlAttribute>,
    ): Unit {
        val omitted = ArrayList<String>()
        var ancestor: XmlNodeKey? = record.parent
        while (ancestor != null && ancestor != snapshot.documentKey) {
            work.selectionVisit()
            if (selection.contains(atom = ancestor, work = work)) break
            base(snapshot.element(ancestor))?.let { omitted.add(it.value) }
            ancestor = snapshot.record(ancestor).parent
        }
        if (omitted.isEmpty()) return
        work.selectionVisits(omitted.size)
        omitted.reverse()
        val fixed =
            CanonicalXmlBase.fixup(
                omitted = omitted,
                own = base(element)?.value,
                checkpoint = work::selectionVisit,
            )
        val iterator = result.iterator()
        while (iterator.hasNext()) {
            work.selectionVisit()
            if (isBase(iterator.next())) iterator.remove()
        }
        if (fixed.isNotEmpty()) {
            work.selectionVisit()
            result.add(
                XmlAttribute(
                    name =
                        XmlName(
                            namespaceUri = SNAPSHOT_XML_URI,
                            localName = "base",
                            prefix = "xml",
                        ),
                    value = fixed,
                ),
            )
        }
    }

    private fun base(element: XmlElement): XmlAttribute? {
        for (attribute in element.attributes) {
            work.selectionVisit()
            if (isBase(attribute)) return attribute
        }
        return null
    }

    private fun isBase(attribute: XmlAttribute): Boolean =
        attribute.name.namespaceUri == SNAPSHOT_XML_URI && attribute.name.localName == "base"
}
