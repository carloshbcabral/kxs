package kotlinxmlsigner.internal.payload

import kotlinxmlsigner.XmlCanonicalAttribute
import kotlinxmlsigner.XmlCanonicalOrigin
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSignatureReceiptRejection
import kotlinxmlsigner.internal.c14n.CanonicalProjectedAttribute
import kotlinxmlsigner.internal.c14n.CanonicalProjectionOrigin
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.SNAPSHOT_XML_URI

/** Adapts actual emitted values; it never reimplements inheritance or xml:base canonicalization. */
internal class PayloadAttributeReader(
    private val readContext: PayloadReadContext,
    private val snapshot: XmlSnapshot,
    private val work: PayloadQueryBudget,
) {
    internal fun read(
        values: List<CanonicalProjectedAttribute>,
        isAncestorXmlContext: Boolean,
    ): List<XmlCanonicalAttribute> {
        work.step(values.size.toLong())
        return buildList(values.size) {
            for (value in values) {
                work.step()
                if (isAncestorXmlContext) {
                    if (value.name.namespaceUri != SNAPSHOT_XML_URI) {
                        rejectPayloadRead(XmlSignatureReceiptRejection.INVALID_TRACE)
                    }
                    if (value.name.localName == "id") continue
                }
                add(attribute(value))
            }
        }
    }

    private fun attribute(value: CanonicalProjectedAttribute): XmlCanonicalAttribute {
        work.step()
        val source = value.observedSource
        val location = source?.let { observedSource ->
            work.step(snapshot.element(observedSource.element).attributes.size.toLong())
            snapshot.attribute(observedSource)
            readContext.location(observedSource.element, work)
        }
        val origin =
            when (value.origin) {
                CanonicalProjectionOrigin.SOURCE_ATOM -> XmlCanonicalOrigin.SOURCE_ATOM
                CanonicalProjectionOrigin.CONTEXT_INHERITED -> XmlCanonicalOrigin.CONTEXT_INHERITED
                CanonicalProjectionOrigin.CONTEXT_DERIVED -> XmlCanonicalOrigin.CONTEXT_DERIVED
            }
        return XmlCanonicalAttribute(
            name =
                XmlExpandedName(
                    namespaceUri = value.name.namespaceUri,
                    localName = value.name.localName,
                ),
            prefix = value.name.prefix,
            canonicalValue = value.value,
            origin = origin,
            observedOwnerLocation = location,
        )
    }
}
