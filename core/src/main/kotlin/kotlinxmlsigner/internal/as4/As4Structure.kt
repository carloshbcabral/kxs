package kotlinxmlsigner.internal.as4

import java.net.URI
import java.net.URISyntaxException
import kotlinxmlsigner.XmlAs4UserMessageVerification.Rejected
import kotlinxmlsigner.XmlCanonicalComment
import kotlinxmlsigner.XmlCanonicalInstruction
import kotlinxmlsigner.XmlCanonicalText
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadElement

internal const val EBMS = "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/"
internal const val SOAP_12 = "http://www.w3.org/2003/05/soap-envelope"
internal val AS4_MESSAGING = XmlExpandedName(namespaceUri = EBMS, localName = "Messaging")
internal val SOAP_12_BODY = XmlExpandedName(namespaceUri = SOAP_12, localName = "Body")

internal class As4MessageRejection(val reason: Rejected) : RuntimeException()

internal fun rejectAs4(reason: Rejected): Nothing = throw As4MessageRejection(reason)

internal suspend fun XmlPayloadElement.attribute(name: String, namespace: String = ""): String? =
    attributes()
        .singleOrNull { it.name == XmlExpandedName(namespaceUri = namespace, localName = name) }
        ?.canonicalValue

internal suspend fun XmlPayloadElement.directElements(reason: Rejected): List<XmlPayloadElement> =
    buildList {
        for (node in content()) {
            when (node) {
                is XmlPayloadElement -> {
                    add(node)
                }
                is XmlCanonicalText -> {
                    if (!node.canonicalValue.all(::isXmlSpace)) rejectAs4(reason)
                }
                is XmlCanonicalComment,
                is XmlCanonicalInstruction -> {
                    rejectAs4(reason)
                }
            }
        }
    }

internal suspend fun XmlPayloadElement.simpleText(
    reason: Rejected = Rejected.INVALID_METADATA,
    allowEmpty: Boolean = false,
): String {
    val nodes = content()
    if (nodes.isEmpty() && allowEmpty) return ""
    val value = (nodes.singleOrNull() as? XmlCanonicalText)?.canonicalValue ?: rejectAs4(reason)
    if (!allowEmpty && value.isBlank()) rejectAs4(reason)
    return value
}

internal fun parseAs4Uri(value: String, reason: Rejected): URI =
    try {
        URI(value)
    } catch (_: URISyntaxException) {
        rejectAs4(reason)
    }

private fun isXmlSpace(character: Char): Boolean =
    character == ' ' || character == '\t' || character == '\n' || character == '\r'

internal class As4Children(
    private val elements: List<XmlPayloadElement>,
    private val reason: Rejected,
) {
    private var index = 0

    fun required(name: String): XmlPayloadElement = optional(name) ?: rejectAs4(reason)

    fun optional(name: String): XmlPayloadElement? {
        val expectedName = XmlExpandedName(namespaceUri = EBMS, localName = name)
        val current = elements.getOrNull(index)?.takeIf { it.name == expectedName } ?: return null
        index++
        return current
    }

    fun repeated(name: String): List<XmlPayloadElement> = buildList {
        while (true) add(optional(name) ?: break)
    }

    fun end() {
        if (index != elements.size) rejectAs4(reason)
    }
}
