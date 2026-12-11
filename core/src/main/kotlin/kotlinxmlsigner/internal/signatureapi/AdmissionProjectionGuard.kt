package kotlinxmlsigner.internal.signatureapi

import java.util.IdentityHashMap
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.internal.c14n.CanonicalProjectedComment
import kotlinxmlsigner.internal.c14n.CanonicalProjectedElement
import kotlinxmlsigner.internal.c14n.CanonicalProjectedInstruction
import kotlinxmlsigner.internal.c14n.CanonicalProjectedNode
import kotlinxmlsigner.internal.c14n.CanonicalProjectedText
import kotlinxmlsigner.internal.c14n.CanonicalProjectedXmlContext
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.xml.SNAPSHOT_XML_URI
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespaceBindings
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlSnapshotNodeKind

/** Validates committed name meaning over the observed output context, without rendering bytes. */
internal class AdmissionProjectionGuard(
    private val snapshot: XmlSnapshot,
    private val work: XmlSelectionWork,
    private val witness: AdmissionReceiptWitness,
) {
    private val workFrame = work.frame
    private val checkedContexts: IdentityHashMap<CanonicalProjectedXmlContext, Boolean> =
        IdentityHashMap()

    fun check(payloadKey: XmlNodeKey, excludedOwner: XmlNodeKey?): Unit {
        val pending = ArrayDeque<CanonicalProjectedElement>()
        val seen = HashSet<XmlNodeKey>()
        pending.addLast(witness.root)
        while (pending.isNotEmpty()) {
            visitProjection()
            val element = pending.removeLast()
            requireNode(
                key = element.observedSource,
                kind = XmlSnapshotNodeKind.ELEMENT,
                payloadKey = payloadKey,
                excludedOwner = excludedOwner,
            )
            if (
                !seen.add(element.observedSource) ||
                    witness.receipt.element(element.observedSource) !== element
            ) {
                invalidAdmissionTrace()
            }
            checkElement(element)
            for (child in element.children) {
                visitProjection()
                when (child) {
                    is CanonicalProjectedElement -> pending.addLast(child)
                    is CanonicalProjectedText -> leaf(child, payloadKey, excludedOwner)
                    is CanonicalProjectedComment -> leaf(child, payloadKey, excludedOwner)
                    is CanonicalProjectedInstruction -> leaf(child, payloadKey, excludedOwner)
                }
            }
        }
    }

    private fun visitProjection(): Unit {
        work.selectionVisit()
        workFrame?.tree()
    }

    private fun checkElement(value: CanonicalProjectedElement): Unit {
        val original = snapshot.element(value.observedSource).name
        if (
            value.name.namespaceUri != original.namespaceUri ||
                value.name.localName != original.localName ||
                value.name.prefix != original.prefix
        ) {
            invalidAdmissionTrace()
        }
        if (value.namespaces["xml"] != SNAPSHOT_XML_URI) invalidAdmissionTrace()
        name(value.name, value.namespaces, isAttribute = false)
        for (attribute in value.attributes) {
            visitProjection()
            name(attribute.name, value.namespaces, isAttribute = true)
            attribute.observedSource?.let { snapshot.attribute(it) }
        }
        value.enclosingXmlContext?.let { xmlContext(first = it, child = value.observedSource) }
    }

    private fun name(value: XmlName, namespaces: Map<String, String>, isAttribute: Boolean): Unit {
        work.selectionVisit()
        try {
            XmlNamespaceBindings.validateBinding(value, namespaces, isAttribute)
        } catch (_: XmlProcessingException) {
            rejectPayloadCoverage(XmlPayloadCoverageRejection.CONTEXT_NOT_PROVEN)
        }
    }

    private fun xmlContext(first: CanonicalProjectedXmlContext, child: XmlNodeKey): Unit {
        requireAncestor(first.observedElement, child)
        var current: CanonicalProjectedXmlContext? = first
        while (current != null && !checkedContexts.containsKey(current)) {
            visitProjection()
            val frame = current
            snapshot.element(frame.observedElement)
            for (attribute in frame.attributes) {
                visitProjection()
                if (
                    attribute.name.namespaceUri != SNAPSHOT_XML_URI ||
                        attribute.name.prefix != "xml"
                ) {
                    invalidAdmissionTrace()
                }
                name(attribute.name, mapOf("xml" to SNAPSHOT_XML_URI), isAttribute = true)
                attribute.observedSource?.let { snapshot.attribute(it) }
            }
            frame.enclosing?.let {
                requireAncestor(ancestor = it.observedElement, child = frame.observedElement)
            }
            checkedContexts[frame] = true
            current = frame.enclosing
        }
    }

    private fun requireAncestor(ancestor: XmlNodeKey, child: XmlNodeKey): Unit {
        work.selectionVisit()
        val parent = snapshot.record(ancestor)
        snapshot.record(child)
        if (ancestor.ordinal >= child.ordinal || child.ordinal >= parent.subtreeEndExclusive) {
            invalidAdmissionTrace()
        }
    }

    private fun leaf(
        value: CanonicalProjectedNode,
        payloadKey: XmlNodeKey,
        excludedOwner: XmlNodeKey?,
    ): Unit {
        when (value) {
            is CanonicalProjectedText -> {
                if (value.observedSources.isEmpty()) invalidAdmissionTrace()
                for (source in value.observedSources) {
                    workFrame?.tree()
                    requireNode(
                        key = source,
                        kind = XmlSnapshotNodeKind.TEXT,
                        payloadKey = payloadKey,
                        excludedOwner = excludedOwner,
                    )
                }
            }
            is CanonicalProjectedComment -> {
                requireNode(
                    key = value.observedSource,
                    kind = XmlSnapshotNodeKind.COMMENT,
                    payloadKey = payloadKey,
                    excludedOwner = excludedOwner,
                )
            }
            is CanonicalProjectedInstruction -> {
                requireNode(
                    key = value.observedSource,
                    kind = XmlSnapshotNodeKind.INSTRUCTION,
                    payloadKey = payloadKey,
                    excludedOwner = excludedOwner,
                )
            }
            is CanonicalProjectedElement -> {
                invalidAdmissionTrace()
            }
        }
    }

    private fun requireNode(
        key: XmlNodeKey,
        kind: XmlSnapshotNodeKind,
        payloadKey: XmlNodeKey,
        excludedOwner: XmlNodeKey?,
    ): Unit {
        work.selectionVisit()
        val record = snapshot.record(key)
        val end = snapshot.record(payloadKey).subtreeEndExclusive
        val isOutsidePayload = key.ordinal < payloadKey.ordinal || key.ordinal >= end
        if (record.key.kind != kind || isOutsidePayload) {
            invalidAdmissionTrace()
        }
        if (!witness.receipt.hasNode(key) || !witness.selection.contains(key, work)) {
            invalidAdmissionTrace()
        }
        if (excludedOwner != null) {
            val excludedEnd = snapshot.record(excludedOwner).subtreeEndExclusive
            if (key.ordinal >= excludedOwner.ordinal && key.ordinal < excludedEnd) {
                invalidAdmissionTrace()
            }
        }
    }
}
