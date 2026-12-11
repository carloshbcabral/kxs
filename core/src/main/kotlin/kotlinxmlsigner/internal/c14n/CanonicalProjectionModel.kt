package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.internal.xml.XmlAttributeKey
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Describes emitted values, never independent authenticity of original lexical source facts. */
internal enum class CanonicalProjectionOrigin {
    SOURCE_ATOM,
    CONTEXT_INHERITED,
    CONTEXT_DERIVED,
}

internal data class CanonicalProjectedAttribute(
    val name: XmlName,
    val value: String,
    val origin: CanonicalProjectionOrigin,
    val observedSource: XmlAttributeKey?,
)

/**
 * An emitted XML-namespace ancestor context, without implicitly inheriting xml:id or resolving URI.
 */
internal data class CanonicalProjectedXmlContext(
    val observedElement: XmlNodeKey,
    val attributes: List<CanonicalProjectedAttribute>,
    val enclosing: CanonicalProjectedXmlContext?,
) {
    /** Per-instance admission key. Never compare or hash an entire ancestor chain. */
    val identity: Any = Any()
}

internal sealed interface CanonicalProjectedNode

/** Owned output tree; its namespace map comes only from actual output ancestors/declarations. */
internal data class CanonicalProjectedElement(
    val observedSource: XmlNodeKey,
    val name: XmlName,
    val attributes: List<CanonicalProjectedAttribute>,
    val children: List<CanonicalProjectedNode>,
    val namespaces: Map<String, String>,
    val enclosingXmlContext: CanonicalProjectedXmlContext?,
) : CanonicalProjectedNode

internal data class CanonicalProjectedText(
    val value: String,
    val observedSources: List<XmlNodeKey>,
) : CanonicalProjectedNode

internal data class CanonicalProjectedComment(val observedSource: XmlNodeKey, val value: String) :
    CanonicalProjectedNode

internal data class CanonicalProjectedInstruction(
    val observedSource: XmlNodeKey,
    val target: String,
    val data: String,
) : CanonicalProjectedNode
