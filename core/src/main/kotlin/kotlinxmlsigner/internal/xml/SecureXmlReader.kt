package kotlinxmlsigner.internal.xml

import java.net.URI
import java.net.URISyntaxException
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame
import nl.adaptivity.xmlutil.EventType
import nl.adaptivity.xmlutil.Namespace
import nl.adaptivity.xmlutil.XmlException
import nl.adaptivity.xmlutil.XmlReader
import nl.adaptivity.xmlutil.xmlStreaming

/** Selected generic parser plus owned well-formedness, namespace and resource guards. */
internal object SecureXmlReader {
    private const val XML_NAMESPACE: String = "http://www.w3.org/XML/1998/namespace"
    private const val XMLNS_NAMESPACE: String = "http://www.w3.org/2000/xmlns/"
    private const val XMLNS_PREFIX: String = "xmlns"

    fun read(
        xml: String,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): XmlDocument = read(xml = xml, limits = limits, checkpoint = checkpoint, frame = null)

    fun read(
        xml: String,
        limits: XmlLimits,
        checkpoint: () -> Unit,
        frame: XmlWorkFrame?,
    ): XmlDocument =
        read(
            xml = xml,
            limits = limits,
            checkpoint = checkpoint,
            encodingCheck = null,
            frame = frame,
        )

    fun read(
        xml: String,
        limits: XmlLimits,
        checkpoint: () -> Unit,
        encodingCheck: ((String?) -> Unit)?,
        frame: XmlWorkFrame?,
    ): XmlDocument {
        checkpoint()
        val prepared =
            XmlInputPreflight.prepare(
                xml = xml,
                limits = limits,
                checkpoint = checkpoint,
                frame = frame,
            )
        val builder = Builder(limits, checkpoint, frame)
        var hasCheckedEncoding = encodingCheck == null
        return xmlStreaming.newGenericReader(prepared, expandEntities = false).use { reader ->
            while (reader.hasNext()) {
                checkpoint()
                val event = next(reader)
                if (event == EventType.START_DOCUMENT) {
                    encodingCheck?.invoke(reader.encoding)
                    hasCheckedEncoding = true
                }
                builder.accept(reader, event)
            }
            checkpoint()
            if (!hasCheckedEncoding) throw XmlProcessingException(XmlRejection.MALFORMED_XML)
            builder.document()
        }
    }

    private fun next(reader: XmlReader): EventType =
        try {
            reader.next()
        } catch (_: XmlException) {
            throw XmlProcessingException(XmlRejection.MALFORMED_XML)
        } catch (_: IllegalArgumentException) {
            throw XmlProcessingException(XmlRejection.MALFORMED_XML)
        }

    private fun validateVersion(reader: XmlReader) {
        if (reader.version != null && reader.version != "1.0") {
            throw XmlProcessingException(XmlRejection.UNSUPPORTED_XML_VERSION)
        }
    }

    private fun validateNamespace(prefix: String, uri: String, checkpoint: () -> Unit) {
        if (prefix.isNotEmpty()) XmlNames.requireNcName(prefix, checkpoint)
        val isReservedNamespace = prefix == XMLNS_PREFIX || uri == XMLNS_NAMESPACE
        val isXmlBindingMismatch = (prefix == "xml") != (uri == XML_NAMESPACE)
        val isEmptyPrefixedNamespace = prefix.isNotEmpty() && uri.isEmpty()
        if (isReservedNamespace || isXmlBindingMismatch || isEmptyPrefixedNamespace) {
            throw XmlProcessingException(XmlRejection.INVALID_NAMESPACE)
        }
        if (uri.isEmpty()) return
        val isAbsolute =
            try {
                URI(uri).isAbsolute
            } catch (_: URISyntaxException) {
                false
            }
        if (!isAbsolute) {
            throw XmlProcessingException(XmlRejection.INVALID_NAMESPACE)
        }
    }

    private fun knownEntityText(reader: XmlReader): String {
        if (!reader.isKnownEntity) {
            throw XmlProcessingException(XmlRejection.UNRESOLVED_ENTITY)
        }
        return reader.text
    }

    private data class Frame(
        val name: XmlName,
        val namespaces: List<XmlNamespace>,
        val attributes: List<XmlAttribute>,
        val context: Map<String, String>,
        val children: MutableList<XmlNode> = mutableListOf(),
    )

    private class Builder(
        private val limits: XmlLimits,
        private val checkpoint: () -> Unit,
        private val workFrame: XmlWorkFrame?,
    ) {
        private val roots: MutableList<XmlNode> = mutableListOf()
        private val stack: ArrayDeque<Frame> = ArrayDeque()
        private var rootCount: Int = 0
        private val budget: XmlReadBudget = XmlReadBudget(limits, checkpoint, workFrame)

        fun accept(reader: XmlReader, event: EventType) {
            when (event) {
                EventType.START_DOCUMENT -> {
                    validateVersion(reader)
                }
                EventType.START_ELEMENT -> {
                    start(reader)
                }
                EventType.END_ELEMENT -> {
                    end(reader)
                }
                EventType.TEXT,
                EventType.CDSECT,
                EventType.IGNORABLE_WHITESPACE -> {
                    text(reader.text)
                }
                EventType.COMMENT -> {
                    val value = reader.text
                    budget.consumeText(value)
                    add(XmlComment(value))
                }
                EventType.PROCESSING_INSTRUCTION -> {
                    val instruction = XmlInstructions.read(reader.text, checkpoint)
                    budget.consumeText(instruction.target)
                    budget.consumeText(instruction.data)
                    add(instruction)
                }
                EventType.DOCDECL -> {
                    throw XmlProcessingException(XmlRejection.DTD_FORBIDDEN)
                }
                EventType.ENTITY_REF -> {
                    text(knownEntityText(reader))
                }
                EventType.END_DOCUMENT -> {
                    checkpoint()
                }
                EventType.ATTRIBUTE -> {
                    throw XmlProcessingException(XmlRejection.MALFORMED_XML)
                }
            }
        }

        fun document(): XmlDocument {
            if (stack.isNotEmpty() || rootCount != 1) {
                throw XmlProcessingException(XmlRejection.MALFORMED_XML)
            }
            workFrame?.tree(roots.size)
            return XmlDocument(roots.toList())
        }

        private fun start(reader: XmlReader) {
            beginElement()
            val declarations = reader.namespaceDecls
            if (declarations.size > limits.maxNamespacesPerElement) {
                throw XmlProcessingException(XmlRejection.NAMESPACE_LIMIT)
            }
            if (reader.attributeCount > limits.maxAttributesPerElement) {
                throw XmlProcessingException(XmlRejection.ATTRIBUTE_LIMIT)
            }
            val context =
                (stack.lastOrNull()?.context ?: mapOf("xml" to XML_NAMESPACE, "" to ""))
                    .toMutableMap()
            val namespaces = readNamespaces(declarations, context)
            val elementName =
                name(
                    namespace = reader.namespaceURI,
                    local = reader.localName,
                    prefix = reader.prefix,
                    context = context,
                    attribute = false,
                )
            val attributes = readAttributes(reader, context)
            stack.addLast(
                Frame(
                    name = elementName,
                    namespaces = namespaces.toList(),
                    attributes = attributes,
                    context = context.toMap(),
                ),
            )
        }

        private fun beginElement() {
            if (stack.size >= limits.maxDepth) {
                throw XmlProcessingException(XmlRejection.DEPTH_LIMIT)
            }
            if (stack.isEmpty()) {
                if (rootCount != 0) {
                    throw XmlProcessingException(XmlRejection.MALFORMED_XML)
                }
                rootCount++
            }
            budget.countNode()
        }

        private fun readNamespaces(
            declarations: List<Namespace>,
            context: MutableMap<String, String>,
        ): List<XmlNamespace> {
            val prefixes = mutableSetOf<String>()
            return declarations.map { declaration ->
                checkpoint()
                if (!prefixes.add(declaration.prefix)) {
                    throw XmlProcessingException(XmlRejection.DUPLICATE_ATTRIBUTE)
                }
                validateNamespace(
                    prefix = declaration.prefix,
                    uri = declaration.namespaceURI,
                    checkpoint = checkpoint,
                )
                budget.consumeText(declaration.namespaceURI)
                context[declaration.prefix] = declaration.namespaceURI
                XmlNamespace(prefix = declaration.prefix, uri = declaration.namespaceURI)
            }
        }

        private fun readAttributes(
            reader: XmlReader,
            context: Map<String, String>,
        ): List<XmlAttribute> {
            val expandedAttributes = mutableSetOf<Pair<String, String>>()
            return (0 until reader.attributeCount).map { index ->
                checkpoint()
                val attributeName =
                    name(
                        namespace = reader.getAttributeNamespace(index),
                        local = reader.getAttributeLocalName(index),
                        prefix = reader.getAttributePrefix(index),
                        context = context,
                        attribute = true,
                    )
                if (
                    !expandedAttributes.add(attributeName.namespaceUri to attributeName.localName)
                ) {
                    throw XmlProcessingException(XmlRejection.DUPLICATE_ATTRIBUTE)
                }
                val value = reader.getAttributeValue(index)
                budget.consumeText(value)
                XmlAttribute(attributeName, value)
            }
        }

        private fun end(reader: XmlReader) {
            val frame =
                stack.removeLastOrNull() ?: throw XmlProcessingException(XmlRejection.MALFORMED_XML)
            if (
                frame.name.localName != reader.localName ||
                    frame.name.prefix != reader.prefix ||
                    frame.name.namespaceUri != reader.namespaceURI
            ) {
                throw XmlProcessingException(XmlRejection.MALFORMED_XML)
            }
            workFrame?.tree(frame.children.size)
            append(
                XmlElement(
                    name = frame.name,
                    namespaces = frame.namespaces,
                    attributes = frame.attributes,
                    children = frame.children.toList(),
                ),
            )
        }

        private fun text(value: String) {
            if (value.isEmpty()) return
            budget.consumeText(value)
            if (stack.isEmpty()) {
                if (!value.all { character -> character in " \t\n" }) {
                    throw XmlProcessingException(XmlRejection.MALFORMED_XML)
                }
                return
            }
            add(XmlText(value))
        }

        private fun add(node: XmlNode) {
            budget.countNode()
            append(node)
        }

        private fun append(node: XmlNode) {
            val frame = stack.lastOrNull()
            if (frame == null) roots.add(node) else frame.children.add(node)
        }

        private fun name(
            namespace: String,
            local: String,
            prefix: String,
            context: Map<String, String>,
            attribute: Boolean,
        ): XmlName {
            XmlNames.requireNcName(local, checkpoint)
            if (prefix.isNotEmpty()) XmlNames.requireNcName(prefix, checkpoint)
            val isDeclarationAttribute = attribute && prefix.isEmpty() && local == XMLNS_PREFIX
            if (prefix == XMLNS_PREFIX || namespace == XMLNS_NAMESPACE || isDeclarationAttribute) {
                throw XmlProcessingException(XmlRejection.INVALID_NAMESPACE)
            }
            val expected =
                if (attribute && prefix.isEmpty()) {
                    ""
                } else {
                    context[prefix]
                }
            if (namespace != expected || (prefix.isNotEmpty() && namespace.isEmpty())) {
                throw XmlProcessingException(XmlRejection.INVALID_NAMESPACE)
            }
            return XmlName(namespaceUri = namespace, localName = local, prefix = prefix)
        }
    }
}
