package kotlinxmlsigner.internal.xades.attachment

import kotlin.coroutines.coroutineContext
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlText
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

private const val DS = "http://www.w3.org/2000/09/xmldsig#"
private const val XADES = "http://uri.etsi.org/01903/v1.3.2#"

private fun identical(left: XmlName, right: XmlName): Boolean =
    left.localName == right.localName &&
        left.namespaceUri == right.namespaceUri &&
        left.prefix == right.prefix

private fun find(
    children: List<XmlNode>,
    ns: String?,
    local: String?,
    frame: XmlWorkFrame,
    checkpoint: () -> Unit,
): XmlElement {
    checkpoint()
    var found: XmlElement? = null
    for (child in children) {
        checkpoint()
        frame.tree()
        if (child !is XmlElement) continue
        if (ns == null || child.name.namespaceUri == ns && child.name.localName == local) {
            check(found == null)
            found = child
        }
    }
    return checkNotNull(found)
}

private class Comparison(
    private val parent: XmlElement,
    private val omitted: XmlElement,
    private val frame: XmlWorkFrame,
    private val checkpoint: () -> Unit,
) {
    fun children(original: List<XmlNode>, augmented: List<XmlNode>, skipLast: Boolean) {
        check(augmented.size == original.size + (if (skipLast) 1 else 0))
        if (skipLast) {
            checkpoint()
            frame.tree()
            check(augmented.last() === omitted)
        }
        for (i in original.indices) {
            checkpoint()
            frame.tree(2)
            compareNode(left = original[i], right = augmented[i])
        }
    }

    private fun compareNode(left: XmlNode, right: XmlNode) {
        when (left) {
            is XmlElement -> {
                check(right is XmlElement)
                compareElement(left = left, right = right)
            }
            is XmlText -> {
                check(right is XmlText && left.value == right.value)
            }
            is XmlComment -> {
                check(right is XmlComment && left.value == right.value)
            }
            is XmlInstruction -> {
                check(
                    right is XmlInstruction &&
                        left.target == right.target &&
                        left.data == right.data,
                )
            }
        }
    }

    private fun compareElement(left: XmlElement, right: XmlElement) {
        check(identical(left = left.name, right = right.name))
        check(
            left.namespaces.size == right.namespaces.size &&
                left.attributes.size == right.attributes.size,
        )
        for (namespace in left.namespaces) {
            checkpoint()
            frame.tree()
            check(hasNamespace(expected = namespace, candidates = right.namespaces))
        }
        for (attribute in left.attributes) {
            checkpoint()
            frame.tree()
            check(hasAttribute(expected = attribute, candidates = right.attributes))
        }
        children(original = left.children, augmented = right.children, skipLast = right === parent)
    }

    private fun hasNamespace(expected: XmlNamespace, candidates: List<XmlNamespace>): Boolean {
        for (candidate in candidates) {
            checkpoint()
            frame.tree()
            if (candidate.prefix == expected.prefix && candidate.uri == expected.uri) return true
        }
        return false
    }

    private fun hasAttribute(expected: XmlAttribute, candidates: List<XmlAttribute>): Boolean {
        for (candidate in candidates) {
            checkpoint()
            frame.tree()
            if (
                identical(left = candidate.name, right = expected.name) &&
                    candidate.value == expected.value
            ) {
                return true
            }
        }
        return false
    }
}

internal suspend fun comparePreservedDocument(
    original: String,
    augmented: String,
    limits: XmlLimits = XmlLimits(),
) {
    val ctx = coroutineContext
    val frame = checkNotNull(ctx[XmlWorkFrame])
    val first =
        SecureXmlReader.read(
            xml = original,
            limits = limits,
            checkpoint = ctx::ensureActive,
            frame = frame,
        )
    val last =
        SecureXmlReader.read(
            xml = augmented,
            limits = limits,
            checkpoint = ctx::ensureActive,
            frame = frame,
        )
    fun select(children: List<XmlNode>, ns: String? = null, local: String? = null): XmlElement =
        find(
            children = children,
            ns = ns,
            local = local,
            frame = frame,
            checkpoint = ctx::ensureActive,
        )

    val root = select(last.children)
    val signature = select(root.children, ns = DS, local = "Signature")
    val obj = select(signature.children, ns = DS, local = "Object")
    val properties = select(obj.children, ns = XADES, local = "QualifyingProperties")
    val omitted = select(properties.children, ns = XADES, local = "UnsignedProperties")
    Comparison(
            parent = properties,
            omitted = omitted,
            frame = frame,
            checkpoint = ctx::ensureActive,
        )
        .children(original = first.children, augmented = last.children, skipLast = false)
}
