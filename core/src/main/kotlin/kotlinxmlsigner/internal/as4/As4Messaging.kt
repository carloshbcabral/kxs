package kotlinxmlsigner.internal.as4

import java.time.Instant
import java.time.format.DateTimeParseException
import kotlinxmlsigner.XmlAs4Collaboration
import kotlinxmlsigner.XmlAs4MessageIdentity
import kotlinxmlsigner.XmlAs4Party
import kotlinxmlsigner.XmlAs4PartyId
import kotlinxmlsigner.XmlAs4UserMessageMetadata
import kotlinxmlsigner.XmlAs4UserMessageVerification
import kotlinxmlsigner.XmlAs4UserMessageVerification.Rejected
import kotlinxmlsigner.XmlPayloadElement
import kotlinxmlsigner.XmlProtectedPayload

internal suspend fun inspectAs4UserMessage(
    messaging: XmlProtectedPayload,
    body: XmlProtectedPayload,
): XmlAs4UserMessageVerification {
    val read = readAs4Message(messaging)
    return evaluateAs4Payload(
        messaging = messaging,
        body = body,
        metadata = read.metadata,
        payload = read.payload,
    )
}

internal data class As4ReadMessage(
    val metadata: XmlAs4UserMessageMetadata,
    val payload: XmlPayloadElement?,
)

internal suspend fun readAs4Message(messaging: XmlProtectedPayload): As4ReadMessage {
    if (
        messaging.root.attribute(name = "mustUnderstand", namespace = SOAP_12) !in
            setOf("true", "1")
    ) {
        rejectAs4(Rejected.MESSAGING_HEADER)
    }
    val structure = Rejected.USER_MESSAGE_STRUCTURE
    val container = As4Children(messaging.root.directElements(structure), structure)
    val user = container.required("UserMessage")
    container.end()
    val children = As4Children(user.directElements(structure), structure)
    val messageInfo = readIdentity(children.required("MessageInfo"))
    val (from, to) = readParties(children.required("PartyInfo"))
    val collaboration = readCollaboration(children.required("CollaborationInfo"))
    children.optional("MessageProperties")?.let { validateProperties(it, structure) }
    val payload = children.optional("PayloadInfo")
    children.end()
    val partition = user.attribute("mpc")
    if (partition != null) requireAbsoluteUri(partition)
    val metadata =
        XmlAs4UserMessageMetadata(
            message = messageInfo,
            from = from,
            to = to,
            collaboration = collaboration,
            messagePartitionChannel = partition,
        )
    return As4ReadMessage(metadata, payload)
}

private suspend fun readIdentity(element: XmlPayloadElement): XmlAs4MessageIdentity {
    val reason = Rejected.USER_MESSAGE_STRUCTURE
    val children = As4Children(element.directElements(reason), reason)
    val timestamp = dateTime(children.required("Timestamp").simpleText())
    val id = messageId(children.required("MessageId").simpleText())
    val reply = children.optional("RefToMessageId")?.let { messageId(it.simpleText()) }
    children.end()
    return XmlAs4MessageIdentity(id, timestamp, reply)
}

private suspend fun readParties(element: XmlPayloadElement): Pair<XmlAs4Party, XmlAs4Party> {
    val reason = Rejected.USER_MESSAGE_STRUCTURE
    val parties = As4Children(element.directElements(reason), reason)
    val from = readParty(parties.required("From"))
    val to = readParty(parties.required("To"))
    parties.end()
    return from to to
}

private suspend fun readParty(element: XmlPayloadElement): XmlAs4Party {
    val structure = Rejected.USER_MESSAGE_STRUCTURE
    val party = As4Children(element.directElements(structure), structure)
    val types = HashSet<String>()
    val ids =
        party.repeated("PartyId").map { field ->
            val value = field.simpleText()
            val type = field.attribute("type")
            if (type == null) requireAbsoluteUri(value)
            if (type != null && (type.isBlank() || !types.add(type))) {
                rejectAs4(Rejected.INVALID_METADATA)
            }
            XmlAs4PartyId(value, type)
        }
    if (ids.isEmpty()) rejectAs4(structure)
    val role = party.required("Role").simpleText()
    party.end()
    return XmlAs4Party(ids, role)
}

private suspend fun readCollaboration(element: XmlPayloadElement): XmlAs4Collaboration {
    val structure = Rejected.USER_MESSAGE_STRUCTURE
    val children = As4Children(element.directElements(structure), structure)
    val agreement = children.optional("AgreementRef")?.let { readTypedValue(it) }
    val service = children.required("Service")
    val action = children.required("Action").simpleText()
    val conversation = children.required("ConversationId").simpleText()
    children.end()
    return XmlAs4Collaboration(
        service = readTypedValue(service),
        serviceType = service.attribute("type"),
        action = action,
        conversationId = conversation,
        agreementRef = agreement,
    )
}

private suspend fun readTypedValue(element: XmlPayloadElement): String {
    val value = element.simpleText()
    if (element.attribute("type") == null) requireAbsoluteUri(value)
    return value
}

internal suspend fun validateProperties(
    element: XmlPayloadElement,
    reason: Rejected,
): List<String> {
    val children = As4Children(element.directElements(reason), reason)
    val names =
        children.repeated("Property").map { property ->
            val name = property.attribute("name")?.takeUnless(String::isBlank) ?: rejectAs4(reason)
            property.simpleText(reason = reason, allowEmpty = true)
            name
        }
    children.end()
    return names
}

private fun requireAbsoluteUri(value: String) {
    if (!parseAs4Uri(value, Rejected.INVALID_METADATA).isAbsolute) {
        rejectAs4(Rejected.INVALID_METADATA)
    }
}

private fun messageId(value: String): String {
    val separator = value.indexOf('@')
    if (separator !in 1 until value.lastIndex || separator != value.lastIndexOf('@')) {
        rejectAs4(Rejected.INVALID_METADATA)
    }
    if (value.any { it !in '!'..'~' || it == '<' || it == '>' }) {
        rejectAs4(Rejected.INVALID_METADATA)
    }
    return value
}

private val utcTime =
    Regex(
        "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-5][0-9](?:\\.[0-9]{1,9})?(?<zone>Z|[+-]00:00)?",
    )

private fun dateTime(value: String): Instant {
    val match = utcTime.matchEntire(value) ?: rejectAs4(Rejected.INVALID_METADATA)
    val hasExplicitZone = match.groups["zone"] != null
    return try {
        Instant.parse(if (hasExplicitZone) value else "${value}Z")
    } catch (_: DateTimeParseException) {
        rejectAs4(Rejected.INVALID_METADATA)
    }
}
