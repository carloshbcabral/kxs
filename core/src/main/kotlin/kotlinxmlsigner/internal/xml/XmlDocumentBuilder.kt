package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

/** End tags expose only their name. Check each part before requesting the next. */
internal interface XmlNameCursor {
    val namespaceUri: String
    val localName: String
    val prefix: String
}

/** Borrowed for one start tag. Read a declaration's URI only after checking its prefix. */
internal interface XmlElementCursor<D> : XmlNameCursor {
    val namespaceDecls: List<D>
    val attributeCount: Int

    fun declarationPrefix(source: D): String

    fun declarationUri(source: D): String

    fun getAttributeNamespace(index: Int): String

    fun getAttributeLocalName(index: Int): String

    fun getAttributePrefix(index: Int): String

    fun getAttributeValue(index: Int): String
}

private fun <D> XmlElementCursor<D>.checkStartTagLimits(limits: XmlLimits): List<D> {
    val declarations = namespaceDecls
    if (declarations.size > limits.maxNamespacesPerElement) {
        throw XmlProcessingException(XmlRejection.NAMESPACE_LIMIT)
    }
    if (attributeCount > limits.maxAttributesPerElement) {
        throw XmlProcessingException(XmlRejection.ATTRIBUTE_LIMIT)
    }
    return declarations
}

/** Owns the document stack and enforces the same resource limits for every element. */
internal class XmlDocumentBuilder(
    private val limits: XmlLimits,
    private val checkpoint: () -> Unit,
    private val workFrame: XmlWorkFrame?,
) {
    private val roots: MutableList<XmlNode> = mutableListOf()
    private val stack: ArrayDeque<Frame> = ArrayDeque()
    private var rootCount: Int = 0
    private val budget: XmlReadBudget = XmlReadBudget(limits, checkpoint, workFrame)

    fun document(): XmlDocument {
        if (stack.isNotEmpty() || rootCount != 1) {
            throw XmlProcessingException(XmlRejection.MALFORMED_XML)
        }
        workFrame?.tree(roots.size)
        return XmlDocument(roots.toList())
    }

    fun <D> start(reader: XmlElementCursor<D>) {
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
        val declarations = reader.checkStartTagLimits(limits)
        val context =
            (stack.lastOrNull()?.context ?: mapOf("xml" to XML_NAMESPACE, "" to "")).toMutableMap()
        val namespaces = readNamespaces(reader, declarations, context)
        val elementName =
            name(
                namespace = reader.namespaceUri,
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

    private fun <D> readNamespaces(
        reader: XmlElementCursor<D>,
        declarations: List<D>,
        context: MutableMap<String, String>,
    ): List<XmlNamespace> {
        val prefixes = mutableSetOf<String>()
        return declarations.map { source ->
            checkpoint()
            val prefix = reader.declarationPrefix(source)
            if (!prefixes.add(prefix)) {
                throw XmlProcessingException(XmlRejection.DUPLICATE_ATTRIBUTE)
            }
            val uri = reader.declarationUri(source)
            if (prefix.isNotEmpty()) XmlNames.requireNcName(prefix, checkpoint)
            XmlNamespaceBindings.validateDeclaration(prefix = prefix, uri = uri)
            budget.consumeText(uri)
            context[prefix] = uri
            XmlNamespace(prefix = prefix, uri = uri)
        }
    }

    private fun readAttributes(
        reader: XmlElementCursor<*>,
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
            if (!expandedAttributes.add(attributeName.namespaceUri to attributeName.localName)) {
                throw XmlProcessingException(XmlRejection.DUPLICATE_ATTRIBUTE)
            }
            val value = reader.getAttributeValue(index)
            budget.consumeText(value)
            XmlAttribute(attributeName, value)
        }
    }

    fun end(reader: XmlNameCursor) {
        val frame =
            stack.removeLastOrNull() ?: throw XmlProcessingException(XmlRejection.MALFORMED_XML)
        if (
            frame.name.localName != reader.localName ||
                frame.name.prefix != reader.prefix ||
                frame.name.namespaceUri != reader.namespaceUri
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

    fun comment(value: String) {
        budget.consumeText(value)
        add(XmlComment(value))
    }

    fun instruction(body: String) {
        val instruction = XmlInstructions.read(body, checkpoint)
        budget.consumeText(instruction.target)
        budget.consumeText(instruction.data)
        add(instruction)
    }

    fun text(value: String) {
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

    private data class Frame(
        val name: XmlName,
        val namespaces: List<XmlNamespace>,
        val attributes: List<XmlAttribute>,
        val context: Map<String, String>,
        val children: MutableList<XmlNode> = mutableListOf(),
    )

    private companion object {
        private const val XML_NAMESPACE: String = "http://www.w3.org/XML/1998/namespace"
        private const val XMLNS_NAMESPACE: String = "http://www.w3.org/2000/xmlns/"
        private const val XMLNS_PREFIX: String = "xmlns"
    }
}
