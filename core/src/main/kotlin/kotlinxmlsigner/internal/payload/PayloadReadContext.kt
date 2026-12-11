package kotlinxmlsigner.internal.payload

import java.util.Collections
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlCanonicalAttribute
import kotlinxmlsigner.XmlCanonicalNamespace
import kotlinxmlsigner.XmlCanonicalNamespaceBasis
import kotlinxmlsigner.XmlCanonicalXmlContext
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadComments
import kotlinxmlsigner.XmlPayloadContent
import kotlinxmlsigner.XmlPayloadElement
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureReceiptRejection
import kotlinxmlsigner.internal.c14n.CanonicalProjectedAttribute
import kotlinxmlsigner.internal.c14n.CanonicalProjectedElement
import kotlinxmlsigner.internal.c14n.CanonicalProjectedNode
import kotlinxmlsigner.internal.c14n.CanonicalProjectedXmlContext
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.xml.SNAPSHOT_XML_URI
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlSnapshotNodeKind

private const val PAYLOAD_PATH_WORK_PER_PART: Long = 3L

/**
 * Immutable operation binding; the dispatcher is borrowed, never closed or replaced by the view.
 */
internal class PayloadReadContext(
    private val snapshot: XmlSnapshot,
    private val workerDispatcher: CoroutineDispatcher,
    private val receiptLimits: XmlSignatureReceiptLimits,
    internal val commentsPolicy: XmlPayloadComments,
) {
    internal suspend fun <T> read(operation: (PayloadQueryBudget) -> T): T =
        withContext(workerDispatcher) {
            val callerContext = currentCoroutineContext()
            val work =
                PayloadQueryBudget(receiptLimits.maxReceiptWork) { callerContext.ensureActive() }
            work.step()
            val result =
                try {
                    operation(work)
                } catch (_: XmlReferenceException) {
                    rejectPayloadRead(XmlSignatureReceiptRejection.INVALID_TRACE)
                }
            work.step()
            result
        }

    internal fun element(
        value: CanonicalProjectedElement,
        work: PayloadQueryBudget,
    ): XmlPayloadElement {
        work.step()
        val source = snapshot.element(value.observedSource)
        if (
            source.name.namespaceUri != value.name.namespaceUri ||
                source.name.localName != value.name.localName ||
                source.name.prefix != value.name.prefix
        ) {
            rejectPayloadRead(XmlSignatureReceiptRejection.INVALID_TRACE)
        }
        val observedLocation = location(value.observedSource, work)
        val resultContext =
            if (snapshot.workFrame == null) {
                this
            } else {
                PayloadReadContext(
                    snapshot = snapshot.unmetered,
                    workerDispatcher = workerDispatcher,
                    receiptLimits = receiptLimits,
                    commentsPolicy = commentsPolicy,
                )
            }
        return XmlPayloadElement(resultContext, value, observedLocation)
    }

    internal fun attributes(
        values: List<CanonicalProjectedAttribute>,
        work: PayloadQueryBudget,
    ): List<XmlCanonicalAttribute> =
        PayloadAttributeReader(this, snapshot, work).read(values, isAncestorXmlContext = false)

    internal fun xmlAttributes(
        values: List<CanonicalProjectedAttribute>,
        work: PayloadQueryBudget,
    ): List<XmlCanonicalAttribute> =
        PayloadAttributeReader(this, snapshot, work).read(values, isAncestorXmlContext = true)

    internal fun content(
        values: List<CanonicalProjectedNode>,
        work: PayloadQueryBudget,
    ): List<XmlPayloadContent> =
        PayloadContentReader(this, work, receiptLimits.maxReceiptTextCharacters).read(values)

    internal fun xmlContext(
        value: CanonicalProjectedXmlContext?,
        work: PayloadQueryBudget,
    ): XmlCanonicalXmlContext? {
        work.step()
        return value?.let { XmlCanonicalXmlContext(this, it, location(it.observedElement, work)) }
    }

    internal fun namespace(
        values: Map<String, String>,
        prefix: String,
        work: PayloadQueryBudget,
    ): XmlCanonicalNamespace? {
        work.step(prefix.length.toLong() + 1L)
        val uri = values[prefix] ?: return null
        return namespaceValue(prefix, uri)
    }

    internal fun namespaces(
        values: Map<String, String>,
        work: PayloadQueryBudget,
    ): List<XmlCanonicalNamespace> {
        work.step(values.size.toLong())
        val result = ArrayList<XmlCanonicalNamespace>(values.size)
        for ((prefix, uri) in values) {
            work.step()
            result.add(namespaceValue(prefix, uri))
        }
        return Collections.unmodifiableList(result)
    }

    internal fun location(key: XmlNodeKey, work: PayloadQueryBudget): XmlElementLocation {
        work.step()
        val element = snapshot.element(key)
        var current = snapshot.record(key)
        val path = ArrayList<Int>()
        while (current.parent != snapshot.documentKey) {
            work.step()
            val parent =
                current.parent ?: rejectPayloadRead(XmlSignatureReceiptRejection.INVALID_TRACE)
            path.add(current.childElementOrdinal)
            current = snapshot.record(parent)
        }
        if (current.key != snapshot.rootKey) {
            rejectPayloadRead(XmlSignatureReceiptRejection.INVALID_TRACE)
        }
        work.step(path.size.toLong() * PAYLOAD_PATH_WORK_PER_PART + 1L)
        path.reverse()
        val parentKey = snapshot.record(key).parent
        val parentName =
            if (parentKey == snapshot.documentKey) {
                null
            } else {
                val parent =
                    parentKey ?: rejectPayloadRead(XmlSignatureReceiptRejection.INVALID_TRACE)
                val name = snapshot.element(parent).name
                XmlExpandedName(namespaceUri = name.namespaceUri, localName = name.localName)
            }
        return XmlElementLocation(
            elementPath = path,
            expectedName =
                XmlExpandedName(
                    namespaceUri = element.name.namespaceUri,
                    localName = element.name.localName,
                ),
            expectedParentName = parentName,
            maximumPathParts = path.size,
        )
    }

    internal fun validateNode(
        key: XmlNodeKey,
        kind: XmlSnapshotNodeKind,
        work: PayloadQueryBudget,
    ): Unit {
        work.step()
        if (snapshot.record(key).key.kind != kind) {
            rejectPayloadRead(XmlSignatureReceiptRejection.INVALID_TRACE)
        }
    }

    private fun namespaceValue(prefix: String, uri: String): XmlCanonicalNamespace {
        val basis =
            when {
                prefix == "xml" -> {
                    if (uri != SNAPSHOT_XML_URI) {
                        rejectPayloadRead(XmlSignatureReceiptRejection.INVALID_TRACE)
                    }
                    XmlCanonicalNamespaceBasis.PREDEFINED_XML
                }
                prefix.isEmpty() && uri.isEmpty() -> {
                    XmlCanonicalNamespaceBasis.EMPTY_DEFAULT_CONTEXT
                }
                else -> {
                    XmlCanonicalNamespaceBasis.OUTPUT_CONTEXT
                }
            }
        return XmlCanonicalNamespace(prefix, uri, basis)
    }
}
