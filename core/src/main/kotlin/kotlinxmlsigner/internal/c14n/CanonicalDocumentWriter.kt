package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespaceBindings
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlText
import kotlinxmlsigner.internal.xmlwork.XmlTraversalWork

/**
 * Serializes an owned whole-document snapshot using inclusive or exclusive Canonical XML 1.0. Node
 * subsets, inherited subset attributes and Canonical XML 1.1 are separate operations.
 */
internal object CanonicalDocumentWriter {
    private const val XML_NAMESPACE: String = "http://www.w3.org/XML/1998/namespace"

    fun write(
        document: XmlDocument,
        includeComments: Boolean,
        maxOutputBytes: Int,
        checkpoint: () -> Unit,
        inclusivePrefixes: Set<String>? = null,
    ): ByteArray =
        write(
            document = document,
            includeComments = includeComments,
            maxOutputBytes = maxOutputBytes,
            work = XmlTraversalWork(checkpoint),
            inclusivePrefixes = inclusivePrefixes,
        )

    fun write(
        document: XmlDocument,
        includeComments: Boolean,
        maxOutputBytes: Int,
        work: XmlTraversalWork,
        inclusivePrefixes: Set<String>? = null,
    ): ByteArray {
        val checkpoint = work.checkpoint
        val billing = work.frame
        checkpoint()
        val output = CanonicalByteOutput(maxOutputBytes, checkpoint, billing)
        val state =
            Traversal(
                document = document,
                isIncludingComments = includeComments,
                inclusivePrefixes = inclusivePrefixes,
                checkpoint = checkpoint,
            )
        while (state.frames.isNotEmpty()) {
            checkpoint()
            val frame = state.frames.last()
            if (frame.children.hasNext()) {
                billing?.tree()
                visitNode(
                    node = frame.children.next(),
                    state = state,
                    output = output,
                )
            } else {
                state.frames.removeLast()
                frame.closingName?.let { endElement(it, output) }
            }
        }
        if (!state.hasDocumentElement) {
            throw XmlProcessingException(XmlRejection.MALFORMED_XML)
        }
        return output.result()
    }

    private fun visitNode(
        node: XmlNode,
        state: Traversal,
        output: CanonicalByteOutput,
    ): Unit {
        val frame = state.frames.last()
        when (node) {
            is XmlElement -> {
                startChild(node, state, output)
            }
            is XmlText -> {
                if (frame.isDocument) {
                    requireDocumentWhitespace(node.value)
                } else {
                    output.text(node.value)
                }
            }
            is XmlComment -> {
                if (state.isIncludingComments) {
                    outsideSeparator(
                        frame = frame,
                        hasDocumentElement = state.hasDocumentElement,
                        before = true,
                        output = output,
                    )
                    comment(node, output)
                    outsideSeparator(
                        frame = frame,
                        hasDocumentElement = state.hasDocumentElement,
                        before = false,
                        output = output,
                    )
                }
            }
            is XmlInstruction -> {
                outsideSeparator(
                    frame = frame,
                    hasDocumentElement = state.hasDocumentElement,
                    before = true,
                    output = output,
                )
                instruction(node, output)
                outsideSeparator(
                    frame = frame,
                    hasDocumentElement = state.hasDocumentElement,
                    before = false,
                    output = output,
                )
            }
        }
    }

    private fun startChild(element: XmlElement, state: Traversal, output: CanonicalByteOutput) {
        val parent = state.frames.last()
        if (parent.isDocument) {
            if (state.hasDocumentElement) {
                throw XmlProcessingException(XmlRejection.MALFORMED_XML)
            }
            state.hasDocumentElement = true
        }
        state.frames.addLast(
            startElement(
                element = element,
                parent = parent,
                output = output,
                checkpoint = state.checkpoint,
                inclusivePrefixes = state.inclusivePrefixes,
            ),
        )
    }

    private fun startElement(
        element: XmlElement,
        parent: Frame,
        output: CanonicalByteOutput,
        checkpoint: () -> Unit,
        inclusivePrefixes: Set<String>?,
    ): Frame {
        val namespaces =
            XmlNamespaceBindings.context(element.namespaces, parent.namespaces, checkpoint)
        XmlNamespaceBindings.validateBinding(element.name, namespaces, isAttribute = false)
        XmlNamespaceBindings.validateAttributes(element.attributes, namespaces, checkpoint)
        val declarations =
            CanonicalNamespaceOutput.select(
                element = element,
                inScope = namespaces,
                rendered = parent.renderedNamespaces,
                inclusivePrefixes = inclusivePrefixes,
                checkpoint = checkpoint,
            )
        output.raw("<")
        name(element.name, output)
        for (declaration in
            declarations.sortedWith(CanonicalNamespaces.namespaceOrder(checkpoint))) {
            checkpoint()
            if (
                declaration.prefix != "xml" &&
                    parent.renderedNamespaces[declaration.prefix].orEmpty() != declaration.uri
            ) {
                output.raw(" xmlns")
                if (declaration.prefix.isNotEmpty()) {
                    output.raw(":")
                    output.raw(declaration.prefix)
                }
                output.raw("=\"")
                output.attribute(declaration.uri)
                output.raw("\"")
            }
        }
        for (attribute in
            element.attributes.sortedWith(CanonicalNamespaces.attributeOrder(checkpoint))) {
            checkpoint()
            output.raw(" ")
            name(attribute.name, output)
            output.raw("=\"")
            output.attribute(attribute.value)
            output.raw("\"")
        }
        output.raw(">")
        return Frame(
            children = element.children.iterator(),
            namespaces = namespaces,
            renderedNamespaces =
                CanonicalNamespaceOutput.rendered(
                    parent.renderedNamespaces,
                    declarations,
                    checkpoint,
                ),
            closingName = element.name,
        )
    }

    private fun endElement(name: XmlName, output: CanonicalByteOutput): Unit {
        output.raw("</")
        name(name, output)
        output.raw(">")
    }

    private fun name(name: XmlName, output: CanonicalByteOutput): Unit {
        if (name.prefix.isNotEmpty()) {
            output.raw(name.prefix)
            output.raw(":")
        }
        output.raw(name.localName)
    }

    private fun comment(node: XmlComment, output: CanonicalByteOutput): Unit {
        if ("--" in node.value || node.value.endsWith('-')) {
            throw XmlProcessingException(XmlRejection.MALFORMED_XML)
        }
        output.raw("<!--")
        output.raw(node.value)
        output.raw("-->")
    }

    private fun instruction(node: XmlInstruction, output: CanonicalByteOutput): Unit {
        if (
            node.target.isEmpty() ||
                node.target.equals("xml", ignoreCase = true) ||
                "?>" in node.data
        ) {
            throw XmlProcessingException(XmlRejection.MALFORMED_XML)
        }
        output.raw("<?")
        output.raw(node.target)
        if (node.data.isNotEmpty()) {
            output.raw(" ")
            output.raw(node.data)
        }
        output.raw("?>")
    }

    private fun outsideSeparator(
        frame: Frame,
        hasDocumentElement: Boolean,
        before: Boolean,
        output: CanonicalByteOutput,
    ): Unit {
        if (frame.isDocument && before == hasDocumentElement) output.raw("\n")
    }

    private fun requireDocumentWhitespace(value: String) {
        if (!value.all(::isXmlWhitespace)) {
            throw XmlProcessingException(XmlRejection.MALFORMED_XML)
        }
    }

    private class Traversal(
        document: XmlDocument,
        val isIncludingComments: Boolean,
        val inclusivePrefixes: Set<String>?,
        val checkpoint: () -> Unit,
    ) {
        val frames: ArrayDeque<Frame> =
            ArrayDeque<Frame>().apply {
                addLast(
                    Frame(
                        children = document.children.iterator(),
                        namespaces = mapOf("xml" to XML_NAMESPACE, "" to ""),
                        renderedNamespaces = mapOf("xml" to XML_NAMESPACE, "" to ""),
                    ),
                )
            }
        var hasDocumentElement: Boolean = false
    }

    private class Frame(
        val children: Iterator<XmlNode>,
        val namespaces: Map<String, String>,
        val renderedNamespaces: Map<String, String>,
        val closingName: XmlName? = null,
    ) {
        val isDocument: Boolean
            get() = closingName == null
    }
}

private fun isXmlWhitespace(character: Char): Boolean =
    when (character) {
        ' ',
        '\t',
        '\n',
        '\r' -> true
        else -> false
    }
