package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork

/**
 * Makes an owned infoset before identities exist; existing String canonicalization is unchanged.
 */
internal object XmlSnapshotNormalization {
    fun copy(
        document: XmlDocument,
        policy: XmlIdPolicy,
        limits: XmlLimits,
        work: XmlSelectionWork,
    ): XmlDocument = Builder(policy, limits, work).copy(document)

    private class Builder(
        private val policy: XmlIdPolicy,
        private val limits: XmlLimits,
        private val work: XmlSelectionWork,
    ) {
        private val workFrame = work.frame
        private val frames = ArrayDeque<Frame>()
        private val budget = XmlReadBudget(limits, work.checkpoint, workFrame)
        private val wire = XmlSnapshotWireBudget(limits.maxInputBytes, work::wireCheckpoint)

        fun copy(document: XmlDocument): XmlDocument {
            frames.addLast(
                Frame(
                    null,
                    document.children.iterator(),
                    mapOf("xml" to SNAPSHOT_XML_URI, "" to ""),
                ),
            )
            while (frames.isNotEmpty()) {
                work.checkpoint()
                if (frames.last().input.hasNext()) {
                    read(frames.last().input.next())
                } else {
                    finish()?.let {
                        return it
                    }
                }
            }
            throw XmlProcessingException(XmlRejection.MALFORMED_XML)
        }

        private fun finish(): XmlDocument? {
            val frame = frames.removeLast()
            frame.flush()
            workFrame?.normalizedChildren(frame.children.size)
            val original = frame.element ?: return XmlDocument(snapshotList(frame.children))
            frames
                .last()
                .children
                .add(
                    XmlElement(
                        name = original.name,
                        namespaces = original.namespaces,
                        attributes = attributes(original),
                        children = snapshotList(frame.children),
                    ),
                )
            return null
        }

        private fun read(node: XmlNode) {
            budget.countNode()
            if (node is XmlText) {
                wire.consume(node)
                budget.consumeText(node.value)
                if (frames.last().element == null) {
                    documentText(node.value)
                } else {
                    frames.last().text.append(node.value)
                }
            } else {
                frames.last().flush()
                accept(node)
            }
        }

        private fun accept(node: XmlNode) {
            when (node) {
                is XmlElement -> acceptElement(node)
                is XmlComment -> acceptComment(node)
                is XmlInstruction -> acceptInstruction(node)
                is XmlText -> error("Text must be coalesced before node acceptance.")
            }
        }

        private fun acceptElement(node: XmlElement) {
            if (frames.size > limits.maxDepth) {
                throw XmlProcessingException(XmlRejection.DEPTH_LIMIT)
            }
            val owned = ownElement(node)
            wire.consume(owned)
            val context = validateNames(owned, frames.last().context)
            for (attribute in owned.attributes) {
                work.checkpoint()
                budget.consumeText(attribute.value)
            }
            for (namespace in owned.namespaces) {
                work.checkpoint()
                budget.consumeText(namespace.uri)
            }
            frames.addLast(Frame(owned, node.children.iterator(), context))
        }

        private fun acceptComment(node: XmlComment) {
            wire.consume(node)
            if ("--" in node.value || node.value.endsWith('-')) {
                throw XmlProcessingException(XmlRejection.MALFORMED_XML)
            }
            budget.consumeText(node.value)
            frames.last().children.add(node.copy())
        }

        private fun acceptInstruction(node: XmlInstruction) {
            wire.consume(node)
            XmlNames.requireNcName(node.target, work.checkpoint)
            if (node.target.equals("xml", ignoreCase = true) || "?>" in node.data) {
                throw XmlProcessingException(XmlRejection.MALFORMED_XML)
            }
            budget.consumeText(node.target)
            budget.consumeText(node.data)
            frames.last().children.add(node.copy())
        }

        private fun ownElement(element: XmlElement): XmlElement {
            val attributes = ArrayList<XmlAttribute>()
            for (attribute in element.attributes) {
                work.selectionVisit()
                if (attributes.size >= limits.maxAttributesPerElement) {
                    throw XmlProcessingException(XmlRejection.ATTRIBUTE_LIMIT)
                }
                attributes.add(XmlAttribute(attribute.name, attribute.value))
            }
            val namespaces = ArrayList<XmlNamespace>()
            for (namespace in element.namespaces) {
                work.namespaceVisits()
                if (namespaces.size >= limits.maxNamespacesPerElement) {
                    throw XmlProcessingException(XmlRejection.NAMESPACE_LIMIT)
                }
                namespaces.add(XmlNamespace(prefix = namespace.prefix, uri = namespace.uri))
            }
            return XmlElement(
                name = element.name,
                namespaces = snapshotList(namespaces),
                attributes = snapshotList(attributes),
                children = element.children,
            )
        }

        private fun validateNames(
            element: XmlElement,
            parent: Map<String, String>,
        ): Map<String, String> {
            if (element.namespaces.isNotEmpty()) work.namespaceVisits(parent.size)
            for (namespace in element.namespaces) {
                work.namespaceVisits()
                if (namespace.prefix.isNotEmpty()) {
                    XmlNames.requireNcName(namespace.prefix, work.checkpoint)
                }
            }
            val context = XmlNamespaceBindings.context(element.namespaces, parent, work.checkpoint)
            XmlNames.requireNcName(element.name.localName, work.checkpoint)
            if (element.name.prefix.isNotEmpty()) {
                XmlNames.requireNcName(element.name.prefix, work.checkpoint)
            }
            XmlNamespaceBindings.validateBinding(element.name, context, isAttribute = false)
            XmlNamespaceBindings.validateAttributes(element.attributes, context, work.checkpoint)
            for (attribute in element.attributes) {
                XmlNames.requireNcName(attribute.name.localName, work.checkpoint)
                if (attribute.name.prefix.isNotEmpty()) {
                    XmlNames.requireNcName(attribute.name.prefix, work.checkpoint)
                }
            }
            return context
        }

        private fun attributes(element: XmlElement): List<XmlAttribute> =
            snapshotList(
                element.attributes.map { attribute ->
                    work.checkpoint()
                    val rule = policy.valuePolicy(attribute.name)
                    val value =
                        if (rule == null) {
                            attribute.value
                        } else {
                            XmlIdIndex.normalize(
                                value = attribute.value,
                                policy = rule,
                                limits = work.limits,
                                checkpoint = work.checkpoint,
                            )
                        }
                    XmlAttribute(attribute.name, value)
                },
            )

        private fun documentText(value: String) {
            if (!value.all { it in " \t\r\n" }) {
                throw XmlProcessingException(XmlRejection.MALFORMED_XML)
            }
        }
    }

    private class Frame(
        val element: XmlElement?,
        val input: Iterator<XmlNode>,
        val context: Map<String, String>,
    ) {
        val children: MutableList<XmlNode> = ArrayList()
        val text: StringBuilder = StringBuilder()

        fun flush() {
            if (text.isNotEmpty()) {
                children.add(XmlText(text.toString()))
                text.clear()
            }
        }
    }
}

private fun XmlSelectionWork.wireCheckpoint() {
    try {
        checkpoint()
    } catch (failure: XmlReferenceException) {
        val reason =
            if (failure.reason == XmlReferenceRejection.REFERENCE_LIMIT) {
                XmlRejection.INPUT_LIMIT
            } else {
                XmlRejection.INVALID_CHARACTER
            }
        throw XmlProcessingException(reason)
    }
}
