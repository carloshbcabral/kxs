package kotlinxmlsigner.internal.c14n

import java.net.URI
import java.net.URISyntaxException
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace

/** Scoped namespace bindings and Canonical XML 1.0 scalar ordering for whole documents. */
internal object CanonicalNamespaces {
    private const val XML_URI: String = "http://www.w3.org/XML/1998/namespace"
    private const val XMLNS_PREFIX: String = "xmlns"
    private const val XMLNS_URI: String = "http://www.w3.org/2000/xmlns/"

    fun context(
        declarations: List<XmlNamespace>,
        parent: Map<String, String>,
        checkpoint: () -> Unit,
    ): Map<String, String> {
        if (declarations.isEmpty()) return parent
        val declared = HashSet<String>()
        val result = parent.toMutableMap()
        for (declaration in declarations) {
            checkpoint()
            if (!declared.add(declaration.prefix)) {
                throw XmlProcessingException(XmlRejection.INVALID_NAMESPACE)
            }
            validateNamespace(declaration)
            result[declaration.prefix] = declaration.uri
        }
        return result.toMap()
    }

    fun validateBinding(
        name: XmlName,
        namespaces: Map<String, String>,
        isAttribute: Boolean,
    ): Unit {
        if (name.prefix == XMLNS_PREFIX) {
            throw XmlProcessingException(XmlRejection.INVALID_NAMESPACE)
        }
        val expected =
            if (isAttribute && name.prefix.isEmpty()) "" else namespaces[name.prefix].orEmpty()
        val isUnboundPrefix = name.prefix.isNotEmpty() && name.namespaceUri.isEmpty()
        val isDeclarationAttribute =
            isAttribute && name.prefix.isEmpty() && name.localName == XMLNS_PREFIX
        if (name.namespaceUri != expected || isUnboundPrefix || isDeclarationAttribute) {
            throw XmlProcessingException(XmlRejection.INVALID_NAMESPACE)
        }
    }

    fun validateAttributes(
        attributes: List<XmlAttribute>,
        namespaces: Map<String, String>,
        checkpoint: () -> Unit,
    ): Unit {
        val expandedNames = HashSet<Pair<String, String>>()
        for (attribute in attributes) {
            checkpoint()
            validateBinding(attribute.name, namespaces, isAttribute = true)
            if (!expandedNames.add(attribute.name.namespaceUri to attribute.name.localName)) {
                throw XmlProcessingException(XmlRejection.DUPLICATE_ATTRIBUTE)
            }
        }
    }

    fun namespaceOrder(checkpoint: () -> Unit): Comparator<XmlNamespace> =
        Comparator { left, right ->
            compareCodepoints(left = left.prefix, right = right.prefix, checkpoint = checkpoint)
        }

    fun attributeOrder(checkpoint: () -> Unit): Comparator<XmlAttribute> =
        Comparator { left, right ->
            val namespaceOrderResult =
                compareCodepoints(
                    left = left.name.namespaceUri,
                    right = right.name.namespaceUri,
                    checkpoint = checkpoint,
                )
            if (namespaceOrderResult == 0) {
                compareCodepoints(
                    left = left.name.localName,
                    right = right.name.localName,
                    checkpoint = checkpoint,
                )
            } else {
                namespaceOrderResult
            }
        }

    private fun validateNamespace(declaration: XmlNamespace): Unit {
        val prefix = declaration.prefix
        val uri = declaration.uri
        if (prefix == XMLNS_PREFIX || uri == XMLNS_URI || ((prefix == "xml") != (uri == XML_URI))) {
            throw XmlProcessingException(XmlRejection.INVALID_NAMESPACE)
        }
        val isValidUri =
            if (uri.isEmpty()) {
                prefix.isEmpty()
            } else {
                try {
                    URI(uri).isAbsolute
                } catch (_: URISyntaxException) {
                    false
                }
            }
        if (!isValidUri) {
            throw XmlProcessingException(XmlRejection.INVALID_NAMESPACE)
        }
    }

    private fun compareCodepoints(left: String, right: String, checkpoint: () -> Unit): Int {
        checkpoint()
        var leftIndex = 0
        var rightIndex = 0
        while (leftIndex < left.length && rightIndex < right.length) {
            checkpoint()
            val leftPoint = Character.codePointAt(left, leftIndex)
            val rightPoint = Character.codePointAt(right, rightIndex)
            val order = leftPoint.compareTo(rightPoint)
            if (order != 0) return order
            leftIndex += Character.charCount(leftPoint)
            rightIndex += Character.charCount(rightPoint)
        }
        return left.length.compareTo(right.length)
    }
}
