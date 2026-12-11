@file:OptIn(ExperimentalXmlUtilApi::class)

package kotlinxmlsigner.verification.coverage.raw

import java.io.StringReader
import java.security.MessageDigest
import java.util.HexFormat
import nl.adaptivity.xmlutil.EventType
import nl.adaptivity.xmlutil.ExperimentalXmlUtilApi
import nl.adaptivity.xmlutil.XmlException
import nl.adaptivity.xmlutil.XmlReader
import nl.adaptivity.xmlutil.core.KtXmlReader
import nl.adaptivity.xmlutil.xmlStreaming

internal data class RawExpected(val tokens: List<String>, val version: String?)

internal data class RawCase(
    val id: String,
    val xml: String,
    val expectation: String,
    val group: String,
    val expected: RawExpected,
    val adapter: String,
)

private data class Observation(val tokens: List<String>, val version: String?)

private data class RawResult(
    val case: RawCase,
    val status: String,
    val outcome: String,
    val observed: List<String>,
    val version: String?,
    val failureClass: String?,
)

/** Original raw150 requirements remain strict; the known14 failures remain failures. */
internal object RawParserObservations {
    private const val RAW_CASE_COUNT: Int = 150

    @JvmStatic
    fun main(arguments: Array<String>) {
        require(arguments.isEmpty()) { "Raw parser observations accept no arguments." }
        val cases = rawCases0 + rawCases1 + rawCases2
        check(cases.size == RAW_CASE_COUNT && cases.map { it.id }.distinct().size == RAW_CASE_COUNT)
        val results = cases.map(::evaluate)
        val rows = results.joinToString(",", transform = ::jsonResult)
        val isAllPassed = results.all { it.status == "PASS" }
        val origin = KtXmlReader::class.java.protectionDomain.codeSource.location
        val fingerprint = fingerprint(results)
        System.out.println(
            """{"completed":true,"allPassed":$isAllPassed,"matrix":"xmlutil-patch-quality-150-v1","observationSha256":"$fingerprint","loadedClassOrigin":${json(origin.toString())},"cases":[$rows]}""",
        )
        check(isAllPassed) { "The raw parser matrix retains required failing cases." }
    }

    private fun jsonResult(result: RawResult): String =
        """{"id":${json(result.case.id)},"group":${json(result.case.group)},"adapter":${json(result.case.adapter)},"status":${json(result.status)},"outcome":${json(result.outcome)},"observed":[${result.observed.joinToString(",", transform = ::json)}],"version":${result.version?.let(::json) ?: "null"},"failureClass":${result.failureClass?.let(::json) ?: "null"}}"""

    private fun fingerprint(results: List<RawResult>): String {
        val canonical = buildString {
            for (row in results) {
                for (value in
                    listOf(
                        row.case.id,
                        row.case.group,
                        row.case.adapter,
                        row.status,
                        row.outcome,
                        row.version,
                        row.failureClass,
                    )) {
                    appendFingerprintField(value)
                }
                appendFingerprintField(row.observed.size.toString())
                row.observed.forEach { appendFingerprintField(it) }
            }
        }
        return HexFormat.of()
            .formatHex(
                MessageDigest.getInstance("SHA-256")
                    .digest(canonical.toByteArray(Charsets.US_ASCII)),
            )
    }

    private fun StringBuilder.appendFingerprintField(value: String?) {
        if (value == null) {
            append("-1:")
        } else {
            append(value.length).append(':')
            value.forEach { append(it.code.toString(HEXADECIMAL).padStart(HEX_UNIT_WIDTH, '0')) }
        }
    }
}

private fun evaluate(case: RawCase): RawResult =
    try {
        accepted(case = case, observed = observe(xml = case.xml, adapter = case.adapter))
    } catch (failure: XmlException) {
        rejection(case, failure.javaClass.name)
    } catch (failure: IllegalArgumentException) {
        rejection(case, failure.javaClass.name)
    } catch (failure: IllegalStateException) {
        RawResult(
            case = case,
            status = "FAIL",
            outcome = "UNEXPECTED_EXCEPTION",
            observed = emptyList(),
            version = null,
            failureClass = failure.javaClass.name,
        )
    }

private fun accepted(case: RawCase, observed: Observation): RawResult {
    val isExpected =
        case.expectation == "ACCEPT_EXACT" &&
            observed.tokens == case.expected.tokens &&
            (case.expected.version == null || case.expected.version == observed.version)
    return RawResult(
        case = case,
        status = if (isExpected) "PASS" else "FAIL",
        outcome = "ACCEPTED",
        observed = observed.tokens,
        version = observed.version,
        failureClass = null,
    )
}

private fun rejection(case: RawCase, failureClass: String): RawResult =
    RawResult(
        case = case,
        status = if (case.expectation == "REJECT") "PASS" else "FAIL",
        outcome = "REJECTED",
        observed = emptyList(),
        version = null,
        failureClass = failureClass,
    )

private fun observe(xml: String, adapter: String): Observation =
    if (adapter == "STRING") {
        xmlStreaming.newGenericReader(xml, expandEntities = false).use(::observeReader)
    } else {
        xmlStreaming
            .newGenericReader(StringReader(xml), expandEntities = false)
            .use(::observeReader)
    }

private fun observeReader(reader: XmlReader): Observation {
    check(reader is KtXmlReader && !reader.relaxed && !reader.expandEntities)
    val tokens = RawTokens()
    while (reader.hasNext()) tokens.accept(reader = reader, event = reader.next())
    return tokens.finish(reader.version)
}

private class RawTokens {
    private val tokens: MutableList<String> = mutableListOf()
    private val text: StringBuilder = StringBuilder()

    fun accept(reader: KtXmlReader, event: EventType) {
        if (event in textEvents) {
            text.append(reader.text)
        } else {
            flush()
            structural(reader = reader, event = event)
        }
    }

    fun finish(version: String?): Observation {
        flush()
        return Observation(tokens.toList(), version)
    }

    private fun flush() {
        if (text.isNotEmpty()) {
            tokens.add("T|$text")
            text.setLength(0)
        }
    }

    private fun structural(reader: KtXmlReader, event: EventType) {
        when (event) {
            EventType.START_ELEMENT -> {
                tokens.add("S|${reader.namespaceURI}|${reader.prefix}|${reader.localName}")
                for (index in 0 until reader.attributeCount) {
                    tokens.add(
                        "A|${reader.getAttributeNamespace(index)}|${reader.getAttributePrefix(index)}|${reader.getAttributeLocalName(index)}|${reader.getAttributeValue(index)}",
                    )
                }
            }
            EventType.END_ELEMENT -> {
                tokens.add("E|${reader.namespaceURI}|${reader.prefix}|${reader.localName}")
            }
            EventType.PROCESSING_INSTRUCTION -> {
                tokens.add("P|${reader.piTarget}|${reader.piData}")
            }
            EventType.DOCDECL -> {
                tokens.add("D|${reader.docTypeName ?: "null"}")
            }
            EventType.START_DOCUMENT,
            EventType.END_DOCUMENT,
            EventType.TEXT,
            EventType.CDSECT,
            EventType.ENTITY_REF,
            EventType.IGNORABLE_WHITESPACE,
            EventType.COMMENT,
            EventType.ATTRIBUTE -> {
                // These events do not contribute a structural raw token.
            }
        }
    }
}

private val textEvents: Set<EventType> =
    setOf(EventType.TEXT, EventType.CDSECT, EventType.ENTITY_REF, EventType.IGNORABLE_WHITESPACE)
private const val HEXADECIMAL: Int = 16
private const val HEX_UNIT_WIDTH: Int = 4
private const val FIRST_PRINTABLE_ASCII: Int = 32
private const val LAST_PRINTABLE_ASCII: Int = 126

private fun json(value: String): String = buildString {
    append('"')
    for (character in value) {
        when (character) {
            '"' -> {
                append("\\\"")
            }
            '\\' -> {
                append("\\\\")
            }
            else -> {
                if (character.code !in FIRST_PRINTABLE_ASCII..LAST_PRINTABLE_ASCII) {
                    append("\\u")
                        .append(character.code.toString(HEXADECIMAL).padStart(HEX_UNIT_WIDTH, '0'))
                } else {
                    append(character)
                }
            }
        }
    }
    append('"')
}
