package kotlinxmlsigner.internal.as4

import kotlinxmlsigner.XmlAs4BodyForm
import kotlinxmlsigner.XmlAs4PayloadRequirement
import kotlinxmlsigner.XmlAs4PayloadRequirementKind
import kotlinxmlsigner.XmlAs4UserMessageMetadata
import kotlinxmlsigner.XmlAs4UserMessageVerification
import kotlinxmlsigner.XmlAs4UserMessageVerification.Rejected
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadElement
import kotlinxmlsigner.XmlProtectedPayload

internal val as4Fault = XmlExpandedName(namespaceUri = SOAP_12, localName = "Fault")
private val xopInclude =
    XmlExpandedName(namespaceUri = "http://www.w3.org/2004/08/xop/include", localName = "Include")
private val encryptedData =
    XmlExpandedName(namespaceUri = "http://www.w3.org/2001/04/xmlenc#", localName = "EncryptedData")

internal data class PayloadDeclarations(
    val hasWholeBody: Boolean,
    val requirements: List<XmlAs4PayloadRequirement>,
    val partOrder: List<XmlAs4PayloadRequirement?> = emptyList(),
)

internal suspend fun evaluateAs4Payload(
    messaging: XmlProtectedPayload,
    body: XmlProtectedPayload,
    metadata: XmlAs4UserMessageMetadata,
    payload: XmlPayloadElement?,
): XmlAs4UserMessageVerification {
    val declared = readPayloadDeclarations(payload)
    val bodyChildren = body.root.directElements(Rejected.UNSUPPORTED_BODY_CONTENT)
    if (bodyChildren.size > 1 || bodyChildren.singleOrNull()?.name == as4Fault) {
        rejectAs4(Rejected.UNSUPPORTED_BODY_CONTENT)
    }
    val xop = bodyReferences(bodyChildren)
    val hasFragment =
        declared.requirements.any { it.kind == XmlAs4PayloadRequirementKind.BODY_FRAGMENT }
    if (bodyChildren.isNotEmpty() && !declared.hasWholeBody && !hasFragment) {
        rejectAs4(Rejected.UNDECLARED_BODY)
    }
    val requirements = declared.requirements + xop
    if (requirements.isNotEmpty()) {
        return XmlAs4UserMessageVerification.RequiresPayloadResolution(requirements)
    }
    val bodyForm =
        if (declared.hasWholeBody) {
            XmlAs4BodyForm.DECLARED_WHOLE_BODY
        } else {
            XmlAs4BodyForm.EMPTY_UNDECLARED_BODY
        }
    return XmlAs4UserMessageVerification.Authenticated(
        metadata = metadata,
        messaging = messaging,
        body = body,
        bodyForm = bodyForm,
    )
}

internal suspend fun readPayloadDeclarations(payload: XmlPayloadElement?): PayloadDeclarations {
    val reason = Rejected.PAYLOAD_DECLARATION
    if (payload == null) {
        return PayloadDeclarations(hasWholeBody = false, requirements = emptyList())
    }
    val children = As4Children(payload.directElements(reason), reason)
    val parts = children.repeated("PartInfo")
    children.end()
    val references = ArrayList<XmlAs4PayloadRequirement>()
    val partOrder = ArrayList<XmlAs4PayloadRequirement?>()
    var hasWholeBody = false
    for (part in parts) {
        val href = part.attribute("href")
        val properties = readPartMetadata(part)
        if (href == null) {
            if (hasWholeBody || "CompressionType" in properties) rejectAs4(reason)
            hasWholeBody = true
            partOrder.add(null)
        } else {
            val reference = classifyReference(href)
            references.add(reference)
            partOrder.add(reference)
        }
    }
    return PayloadDeclarations(
        hasWholeBody = hasWholeBody,
        requirements = references,
        partOrder = partOrder,
    )
}

private suspend fun readPartMetadata(part: XmlPayloadElement): List<String> {
    val reason = Rejected.PAYLOAD_DECLARATION
    val children = As4Children(part.directElements(reason), reason)
    for (schema in children.repeated("Schema")) {
        val location =
            schema.attribute("location")?.takeUnless(String::isBlank) ?: rejectAs4(reason)
        parseAs4Uri(location, reason)
        if (schema.directElements(reason).isNotEmpty()) rejectAs4(reason)
    }
    val properties = children.optional("PartProperties")?.let { validateProperties(it, reason) }
    children.end()
    return properties.orEmpty()
}

internal suspend fun bodyReferences(
    children: List<XmlPayloadElement>,
): List<XmlAs4PayloadRequirement> {
    val traversal = ArrayDeque(children.asReversed())
    return buildList {
        while (traversal.isNotEmpty()) {
            val current = traversal.removeLast()
            when (current.name) {
                encryptedData -> {
                    rejectAs4(Rejected.UNSUPPORTED_BODY_CONTENT)
                }
                xopInclude -> {
                    val href = current.attribute("href") ?: rejectAs4(Rejected.PAYLOAD_DECLARATION)
                    val requirement = classifyReference(href)
                    if (requirement.kind != XmlAs4PayloadRequirementKind.MIME_CONTENT_ID) {
                        rejectAs4(Rejected.PAYLOAD_DECLARATION)
                    }
                    add(requirement)
                }
            }
            val descendants = current.content().filterIsInstance<XmlPayloadElement>()
            for (element in descendants.asReversed()) traversal.addLast(element)
        }
    }
}

private fun classifyReference(href: String): XmlAs4PayloadRequirement {
    val reason = Rejected.PAYLOAD_DECLARATION
    val uri = parseAs4Uri(href, reason)
    val kind =
        when {
            href.startsWith('#') && !uri.rawFragment.isNullOrEmpty() ->
                XmlAs4PayloadRequirementKind.BODY_FRAGMENT
            uri.scheme.equals("cid", ignoreCase = true) &&
                !uri.rawSchemeSpecificPart.isNullOrEmpty() &&
                uri.rawFragment == null -> XmlAs4PayloadRequirementKind.MIME_CONTENT_ID
            uri.scheme.equals("cid", ignoreCase = true) -> rejectAs4(reason)
            uri.isAbsolute -> XmlAs4PayloadRequirementKind.EXTERNAL_RESOURCE
            else -> rejectAs4(reason)
        }
    return XmlAs4PayloadRequirement(kind = kind, href = href)
}
