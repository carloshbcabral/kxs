package kotlinxmlsigner.internal.soap

import java.time.Instant
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeParseException
import kotlinxmlsigner.XmlCanonicalText
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadElement

internal data class SoapTimestampReadings(val createdAt: Instant?, val expiresAt: Instant?)

internal object SoapTimestampReader {
    private const val UTILITY =
        "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
    private const val MIN_UTC_LENGTH = 20
    private const val MAX_UTC_LENGTH = 35
    private val timestampName = XmlExpandedName(namespaceUri = UTILITY, localName = "Timestamp")
    private val identifierName = XmlExpandedName(namespaceUri = UTILITY, localName = "Id")
    private val createdName = XmlExpandedName(namespaceUri = UTILITY, localName = "Created")
    private val expiresName = XmlExpandedName(namespaceUri = UTILITY, localName = "Expires")
    private val supportedOrders =
        setOf(
            emptyList(),
            listOf(createdName),
            listOf(expiresName),
            listOf(createdName, expiresName),
        )
    private val utcDateTime =
        Regex(
            """[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-]00:00)""",
        )

    suspend fun read(root: XmlPayloadElement): SoapTimestampReadings? {
        if (
            root.name != timestampName ||
                root.attributes().any { attribute -> attribute.name != identifierName }
        ) {
            return null
        }
        val content =
            root.content().filterNot { it is XmlCanonicalText && it.canonicalValue.all(::xmlSpace) }
        val fields = content.filterIsInstance<XmlPayloadElement>()
        return if (fields.size == content.size && fields.map { it.name } in supportedOrders) {
            readFields(fields)
        } else {
            null
        }
    }

    private suspend fun readFields(fields: List<XmlPayloadElement>): SoapTimestampReadings? {
        val values = mutableMapOf<XmlExpandedName, Instant>()
        for (field in fields) {
            values[field.name] = readInstant(field) ?: return null
        }
        return SoapTimestampReadings(
            createdAt = values[createdName],
            expiresAt = values[expiresName],
        )
    }

    private suspend fun readInstant(element: XmlPayloadElement): Instant? =
        if (element.attributes().isEmpty()) {
            (element.content().singleOrNull() as? XmlCanonicalText)?.let {
                parseUtc(it.canonicalValue)
            }
        } else {
            null
        }

    internal fun parseUtc(value: String): Instant? {
        val trimmed = value.trim(::xmlSpace)
        if (
            trimmed.length !in MIN_UTC_LENGTH..MAX_UTC_LENGTH ||
                !utcDateTime.matches(trimmed) ||
                trimmed.startsWith("0000")
        ) {
            return null
        }
        val offsetLength = if (trimmed.endsWith('Z')) 1 else 6
        return try {
            LocalDateTime.parse(trimmed.dropLast(offsetLength)).toInstant(ZoneOffset.UTC)
        } catch (_: DateTimeParseException) {
            null
        }
    }

    private fun xmlSpace(character: Char): Boolean =
        character == ' ' || character == '\t' || character == '\r' || character == '\n'
}
