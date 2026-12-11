package kotlinxmlsigner.verification.octets

import java.nio.ByteBuffer
import java.nio.charset.Charset
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import kotlinxmlsigner.XmlCanonicalizer
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

private const val POSITIVE_ID_PREFIX: String = "P-"
private const val XML_UTF16_ENCODING: String = "UTF-16"
private const val UTF8_CONTINUATION: Int = 0x80
private const val UTF8_OVERLONG_LEAD: Int = 0xC0
private const val UTF8_OVERLONG_TRAIL: Int = 0xAF
private const val UTF8_SURROGATE_LEAD: Int = 0xED
private const val UTF8_SURROGATE_SECOND: Int = 0xA0
private const val UTF8_TOO_HIGH_LEAD: Int = 0xF4
private const val UTF8_TOO_HIGH_SECOND: Int = 0x90
private const val UTF8_TRUNCATED_LEAD: Int = 0xE2
private const val UTF8_TRUNCATED_SECOND: Int = 0x82
private const val UTF16_BOM_HIGH: Int = 0xFE
private const val UTF16_BOM_LOW: Int = 0xFF
private const val UTF16_HIGH_SURROGATE: Int = 0xD8
private const val UTF16_LOW_SURROGATE: Int = 0xDC
private const val ASCII_X: Int = 0x78
private const val UTF8_BOM_FIRST: Int = 0xEF
private const val UTF8_BOM_SECOND: Int = 0xBB
private const val UTF8_BOM_THIRD: Int = 0xBF

internal object OctetNegativeControls {
    private const val COMMENTS_LABEL: String = "/comments="
    private const val EMPTY_CANONICAL_ROOT: String = "<r></r>"
    private const val LONG_DECLARATION_PADDING: Int = 600
    private const val EMPTY_UTF8_INPUT_LIMIT: Int = 4
    private const val EMPTY_UTF16_INPUT_LIMIT: Int = 10
    private const val TEXT_UTF16_INPUT_LIMIT: Int = 34
    private const val EMPTY_BOM_UTF8_INPUT_LIMIT: Int = 7
    private const val EMPTY_OUTPUT_LIMIT: Int = 7

    private data class Context(
        val canonicalizer: XmlCanonicalizer,
        val route: OctetRoute,
        val hasComments: Boolean,
    )

    private data class Input(val path: List<Int>, val positive: String, val expected: String)

    private data class Limit(
        val id: String,
        val wire: ByteArray,
        val passLimit: Int,
        val failLimit: Int,
        val expected: String,
    )

    suspend fun run(): List<OctetObservation> {
        val observations = ArrayList<OctetObservation>()
        val canonicalizer = XmlCanonicalizer()
        for (route in OctetRoute.entries) {
            for (comments in listOf(false, true)) {
                val context =
                    Context(canonicalizer = canonicalizer, route = route, hasComments = comments)
                observations.addAll(runRejections(context))
                observations.addAll(limits(context))
                observations.addAll(declarationControls(context))
            }
        }
        return observations
    }

    private suspend fun runRejections(context: Context): List<OctetObservation> {
        val observations = ArrayList<OctetObservation>()
        for (negative in OctetNegativeCases.all()) {
            observations.addAll(runNegative(negative = negative, context = context))
        }
        return observations
    }

    private suspend fun runNegative(
        negative: NegativeCase,
        context: Context,
    ): List<OctetObservation> {
        val input = negativeInput(negative = negative, route = context.route)
        val label = negative.id + "/" + context.route + COMMENTS_LABEL + context.hasComments
        val control =
            context.route.fromBytes(
                canonicalizer = context.canonicalizer,
                xml = negative.positiveWire.bytes(input.positive),
                path = input.path,
                comments = context.hasComments,
                prefixes = emptySet(),
            )
        check(control.contentEquals(OctetNegativeWire.plain(input.expected))) {
            "Positive rejection control failed: $label"
        }
        val observations =
            arrayListOf(
                OctetObservation(
                    id = POSITIVE_ID_PREFIX + label,
                    actualUtf8 = control.decodeToString(),
                ),
            )
        expectRejection(negative.reason) {
            context.route.fromBytes(
                canonicalizer = context.canonicalizer,
                xml = negative.bytes,
                path = input.path,
                comments = context.hasComments,
                prefixes = emptySet(),
            )
        }
        observations.add(OctetObservation(id = label, actualUtf8 = null))
        val replacement = replacementWitness(negative = negative, context = context, label = label)
        if (replacement != null) {
            observations.add(replacement)
        }
        return observations
    }

    private fun negativeInput(negative: NegativeCase, route: OctetRoute): Input {
        val isChildContext = negative.id in setOf("N006a", "N006b", "N008a", "N008b")
        val path = if (isChildContext && route.isElement) listOf(0) else emptyList()
        val positive = if (isChildContext) "<r><l/></r>" else "<r/>"
        val expected =
            when {
                isChildContext && route.isElement -> "<l></l>"
                isChildContext -> "<r><l></l></r>"
                else -> EMPTY_CANONICAL_ROOT
            }
        return Input(path = path, positive = positive, expected = expected)
    }

    private suspend fun replacementWitness(
        negative: NegativeCase,
        context: Context,
        label: String,
    ): OctetObservation? {
        val charset = negative.replacementCharset ?: return null
        val decoded =
            charset
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPLACE)
                .onUnmappableCharacter(CodingErrorAction.REPLACE)
                .decode(ByteBuffer.wrap(negative.bytes))
                .toString()
        val logical = decoded.removePrefix("\uFEFF")
        check(logical.startsWith("<r>") && logical.endsWith("</r>"))
        check(logical.contains('\uFFFD'))
        val result =
            context.route.fromString(
                canonicalizer = context.canonicalizer,
                xml = decoded,
                path = emptyList(),
                comments = context.hasComments,
                prefixes = emptySet(),
            )
        check(result.contentEquals(OctetNegativeWire.plain(logical))) {
            "Replacement-decoded strictness control was not valid canonical XML: $label"
        }
        return OctetObservation(id = "R-$label", actualUtf8 = result.decodeToString())
    }

    private suspend fun limits(context: Context): List<OctetObservation> {
        val observations = ArrayList<OctetObservation>()
        for (limit in inputLimits()) {
            observations.addAll(checkInputLimit(context = context, limit = limit))
        }
        observations.addAll(outputLimit(context))
        return observations
    }

    private fun inputLimits(): List<Limit> =
        listOf(
            Limit(
                id = "L001",
                wire = OctetNegativeWire.plain("<r/>"),
                passLimit = EMPTY_UTF8_INPUT_LIMIT,
                failLimit = EMPTY_UTF8_INPUT_LIMIT - 1,
                expected = EMPTY_CANONICAL_ROOT,
            ),
            Limit(
                id = "L002",
                wire = OctetWire.UTF16BE_BOM.bytes("<r/>"),
                passLimit = EMPTY_UTF16_INPUT_LIMIT,
                failLimit = EMPTY_UTF16_INPUT_LIMIT - 1,
                expected = EMPTY_CANONICAL_ROOT,
            ),
            Limit(
                id = "L003",
                wire = OctetWire.UTF16BE_BOM.bytes("<r>漢漢漢漢漢漢漢漢</r>"),
                passLimit = TEXT_UTF16_INPUT_LIMIT,
                failLimit = TEXT_UTF16_INPUT_LIMIT - 1,
                expected = "<r>漢漢漢漢漢漢漢漢</r>",
            ),
            Limit(
                id = "L004",
                wire = OctetWire.UTF8_BOM.bytes("<r/>"),
                passLimit = EMPTY_BOM_UTF8_INPUT_LIMIT,
                failLimit = EMPTY_BOM_UTF8_INPUT_LIMIT - 1,
                expected = EMPTY_CANONICAL_ROOT,
            ),
        )

    private suspend fun checkInputLimit(context: Context, limit: Limit): List<OctetObservation> {
        val label = limit.id + "/" + context.route + COMMENTS_LABEL + context.hasComments
        val pass =
            context.route.fromBytes(
                canonicalizer = XmlCanonicalizer(XmlLimits(maxInputBytes = limit.passLimit)),
                xml = limit.wire,
                path = emptyList(),
                comments = context.hasComments,
                prefixes = emptySet(),
            )
        check(pass.contentEquals(OctetNegativeWire.plain(limit.expected))) {
            "Exact input limit failed: $label"
        }
        val observations =
            arrayListOf(
                OctetObservation(
                    id = POSITIVE_ID_PREFIX + label,
                    actualUtf8 = pass.decodeToString(),
                ),
            )
        expectRejection(XmlRejection.INPUT_LIMIT) {
            context.route.fromBytes(
                canonicalizer = XmlCanonicalizer(XmlLimits(maxInputBytes = limit.failLimit)),
                xml = limit.wire,
                path = emptyList(),
                comments = context.hasComments,
                prefixes = emptySet(),
            )
        }
        observations.add(OctetObservation(id = label, actualUtf8 = null))
        return observations
    }

    private suspend fun outputLimit(context: Context): List<OctetObservation> {
        val label = "L005/" + context.route + COMMENTS_LABEL + context.hasComments
        val pass =
            context.route.fromBytes(
                canonicalizer = XmlCanonicalizer(XmlLimits(maxOutputBytes = EMPTY_OUTPUT_LIMIT)),
                xml = OctetNegativeWire.plain("<r/>"),
                path = emptyList(),
                comments = context.hasComments,
                prefixes = emptySet(),
            )
        check(pass.contentEquals(OctetNegativeWire.plain(EMPTY_CANONICAL_ROOT))) {
            "Exact output limit failed: $label"
        }
        val observations =
            arrayListOf(
                OctetObservation(
                    id = POSITIVE_ID_PREFIX + label,
                    actualUtf8 = pass.decodeToString(),
                ),
            )
        expectRejection(XmlRejection.OUTPUT_LIMIT) {
            context.route.fromBytes(
                canonicalizer =
                    XmlCanonicalizer(XmlLimits(maxOutputBytes = EMPTY_OUTPUT_LIMIT - 1)),
                xml = OctetNegativeWire.plain("<r/>"),
                path = emptyList(),
                comments = context.hasComments,
                prefixes = emptySet(),
            )
        }
        observations.add(OctetObservation(id = label, actualUtf8 = null))
        return observations
    }

    private suspend fun declarationControls(context: Context): List<OctetObservation> {
        val declared =
            OctetNegativeWire.wireText(declaration = "ISO-8859-1", charset = StandardCharsets.UTF_8)
                .decodeToString()
        val old =
            context.route.fromString(
                canonicalizer = context.canonicalizer,
                xml = declared,
                path = emptyList(),
                comments = context.hasComments,
                prefixes = emptySet(),
            )
        check(old.contentEquals(OctetNegativeWire.plain(EMPTY_CANONICAL_ROOT))) {
            "Existing String encoding-declaration semantics changed."
        }
        val observations =
            arrayListOf(
                OctetObservation(
                    id = "OLD001/" + context.route + COMMENTS_LABEL + context.hasComments,
                    actualUtf8 = old.decodeToString(),
                ),
            )
        val longDeclaration =
            """<?xml version="1.0" """ +
                " ".repeat(LONG_DECLARATION_PADDING) +
                """encoding="UTF-8"?><r/>"""
        val result =
            context.route.fromBytes(
                canonicalizer = context.canonicalizer,
                xml = OctetNegativeWire.plain(longDeclaration),
                path = emptyList(),
                comments = context.hasComments,
                prefixes = emptySet(),
            )
        check(result.contentEquals(OctetNegativeWire.plain(EMPTY_CANONICAL_ROOT))) {
            "Valid declaration exceeded an unadvertised sniff bound."
        }
        observations.add(
            OctetObservation(
                id = "LONG001/" + context.route + COMMENTS_LABEL + context.hasComments,
                actualUtf8 = result.decodeToString(),
            ),
        )
        return observations
    }

    private suspend fun expectRejection(reason: XmlRejection, operation: suspend () -> ByteArray) {
        try {
            operation()
        } catch (failure: XmlProcessingException) {
            check(failure.reason == reason) { "Unexpected wire-input rejection category." }
            check(failure.cause == null) { "Wire rejection leaked nested diagnostics." }
            return
        }
        error("Expected wire-input rejection.")
    }
}

private data class NegativeCase(
    val id: String,
    val bytes: ByteArray,
    val reason: XmlRejection,
    val positiveWire: OctetWire = OctetWire.UTF8,
    val replacementCharset: Charset? = null,
)

private object OctetNegativeCases {
    fun all(): List<NegativeCase> =
        malformedUtf8() +
            malformedUtf16() +
            mismatchedDeclarations() +
            missingBom() +
            unsupportedDeclarations() +
            structuralXml() +
            listOf(repeatedBom()) +
            utf8Witnesses() +
            utf16Witnesses()

    private fun malformedUtf8(): List<NegativeCase> =
        listOf(
            NegativeCase(
                id = "N001a",
                bytes = byteArrayOf(UTF8_CONTINUATION.toByte()),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N001b",
                bytes = byteArrayOf(UTF8_OVERLONG_LEAD.toByte(), UTF8_OVERLONG_TRAIL.toByte()),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N001c",
                bytes =
                    byteArrayOf(
                        UTF8_SURROGATE_LEAD.toByte(),
                        UTF8_SURROGATE_SECOND.toByte(),
                        UTF8_CONTINUATION.toByte(),
                    ),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N001d",
                bytes =
                    byteArrayOf(
                        UTF8_TOO_HIGH_LEAD.toByte(),
                        UTF8_TOO_HIGH_SECOND.toByte(),
                        UTF8_CONTINUATION.toByte(),
                        UTF8_CONTINUATION.toByte(),
                    ),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N001e",
                bytes = byteArrayOf(UTF8_TRUNCATED_LEAD.toByte(), UTF8_TRUNCATED_SECOND.toByte()),
                reason = XmlRejection.MALFORMED_XML,
            ),
        )

    private fun malformedUtf16(): List<NegativeCase> =
        listOf(
            NegativeCase(
                id = "N002a",
                bytes = byteArrayOf(UTF16_BOM_HIGH.toByte(), UTF16_BOM_LOW.toByte(), 0x00),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N002b",
                bytes = byteArrayOf(UTF16_BOM_LOW.toByte(), UTF16_BOM_HIGH.toByte(), 0x00),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N002c",
                bytes =
                    byteArrayOf(
                        UTF16_BOM_HIGH.toByte(),
                        UTF16_BOM_LOW.toByte(),
                        UTF16_HIGH_SURROGATE.toByte(),
                        0x00,
                    ),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N002d",
                bytes =
                    byteArrayOf(
                        UTF16_BOM_LOW.toByte(),
                        UTF16_BOM_HIGH.toByte(),
                        0x00,
                        UTF16_LOW_SURROGATE.toByte(),
                    ),
                reason = XmlRejection.MALFORMED_XML,
            ),
        )

    private fun mismatchedDeclarations(): List<NegativeCase> =
        listOf(
            NegativeCase(
                id = "N003a",
                bytes = OctetNegativeWire.wireText(XML_UTF16_ENCODING, StandardCharsets.UTF_8),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N003b",
                bytes =
                    byteArrayOf(UTF16_BOM_HIGH.toByte(), UTF16_BOM_LOW.toByte()) +
                        OctetNegativeWire.wireText("UTF-16LE", StandardCharsets.UTF_16BE),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N003c",
                bytes =
                    byteArrayOf(UTF16_BOM_LOW.toByte(), UTF16_BOM_HIGH.toByte()) +
                        OctetNegativeWire.wireText("UTF-8", StandardCharsets.UTF_16LE),
                reason = XmlRejection.MALFORMED_XML,
            ),
        )

    private fun missingBom(): List<NegativeCase> =
        listOf(
            NegativeCase(
                id = "N004a",
                bytes = OctetNegativeWire.wireText(XML_UTF16_ENCODING, StandardCharsets.UTF_16BE),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N004b",
                bytes = OctetNegativeWire.wireText(XML_UTF16_ENCODING, StandardCharsets.UTF_16LE),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N004c",
                bytes = OctetNegativeWire.plain("<r/>", StandardCharsets.UTF_16BE),
                reason = XmlRejection.INVALID_CHARACTER,
            ),
            NegativeCase(
                id = "N004d",
                bytes = OctetNegativeWire.plain("<r/>", StandardCharsets.UTF_16LE),
                reason = XmlRejection.INVALID_CHARACTER,
            ),
        )

    private fun unsupportedDeclarations(): List<NegativeCase> =
        listOf(
            NegativeCase(
                id = "N005a",
                bytes = OctetNegativeWire.wireText("ISO-8859-1", StandardCharsets.UTF_8),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N005b",
                bytes = OctetNegativeWire.wireText("UTF-32", StandardCharsets.UTF_8),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N005c",
                bytes = OctetNegativeWire.wireText("x-unknown", StandardCharsets.UTF_8),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N005d",
                bytes = byteArrayOf(UTF16_BOM_LOW.toByte(), UTF16_BOM_HIGH.toByte(), 0x00, 0x00),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N005e",
                bytes = byteArrayOf(0x00, 0x00, UTF16_BOM_HIGH.toByte(), UTF16_BOM_LOW.toByte()),
                reason = XmlRejection.MALFORMED_XML,
            ),
        )

    private fun structuralXml(): List<NegativeCase> =
        listOf(
            NegativeCase(
                id = "N006a",
                bytes =
                    OctetNegativeWire.plain(
                        """<!DOCTYPE r SYSTEM "https://example.invalid/never"><r><l/></r>""",
                    ),
                reason = XmlRejection.DTD_FORBIDDEN,
            ),
            NegativeCase(
                id = "N006b",
                bytes =
                    OctetNegativeWire.plain(
                        """<!DOCTYPE r [<!ENTITY x SYSTEM "file:///never">]><r><l/></r>""",
                    ),
                reason = XmlRejection.DTD_FORBIDDEN,
            ),
            NegativeCase(
                id = "N007a",
                bytes = OctetNegativeWire.plain("<r>\u0000</r>"),
                reason = XmlRejection.INVALID_CHARACTER,
            ),
            NegativeCase(
                id = "N007b",
                bytes = OctetNegativeWire.plain("""<?xml version="1.1"?><r/>"""),
                reason = XmlRejection.UNSUPPORTED_XML_VERSION,
            ),
            NegativeCase(
                id = "N007c",
                bytes = OctetNegativeWire.plain("""<?xml encoding="UTF-8" version="1.0"?><r/>"""),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N008a",
                bytes = OctetNegativeWire.plain("<r><l/></broken>"),
                reason = XmlRejection.MALFORMED_XML,
            ),
            NegativeCase(
                id = "N008b",
                bytes = OctetNegativeWire.plain("""<r xmlns:p="relative"><l/></r>"""),
                reason = XmlRejection.INVALID_NAMESPACE,
            ),
        )

    private fun repeatedBom(): NegativeCase =
        NegativeCase(
            id = "N009a",
            bytes =
                byteArrayOf(
                    UTF8_BOM_FIRST.toByte(),
                    UTF8_BOM_SECOND.toByte(),
                    UTF8_BOM_THIRD.toByte(),
                    UTF8_BOM_FIRST.toByte(),
                    UTF8_BOM_SECOND.toByte(),
                    UTF8_BOM_THIRD.toByte(),
                ) + OctetNegativeWire.plain("<r/>"),
            reason = XmlRejection.MALFORMED_XML,
        )

    private fun utf8Witnesses(): List<NegativeCase> =
        listOf(
            NegativeCase(
                id = "N010a",
                bytes = OctetNegativeWire.insideUtf8(byteArrayOf(UTF8_CONTINUATION.toByte())),
                reason = XmlRejection.MALFORMED_XML,
                replacementCharset = StandardCharsets.UTF_8,
            ),
            NegativeCase(
                id = "N010b",
                bytes =
                    OctetNegativeWire.insideUtf8(
                        byteArrayOf(UTF8_OVERLONG_LEAD.toByte(), UTF8_OVERLONG_TRAIL.toByte()),
                    ),
                reason = XmlRejection.MALFORMED_XML,
                replacementCharset = StandardCharsets.UTF_8,
            ),
            NegativeCase(
                id = "N010c",
                bytes =
                    OctetNegativeWire.insideUtf8(
                        byteArrayOf(
                            UTF8_SURROGATE_LEAD.toByte(),
                            UTF8_SURROGATE_SECOND.toByte(),
                            UTF8_CONTINUATION.toByte(),
                        ),
                    ),
                reason = XmlRejection.MALFORMED_XML,
                replacementCharset = StandardCharsets.UTF_8,
            ),
            NegativeCase(
                id = "N010d",
                bytes =
                    OctetNegativeWire.insideUtf8(
                        byteArrayOf(
                            UTF8_TOO_HIGH_LEAD.toByte(),
                            UTF8_TOO_HIGH_SECOND.toByte(),
                            UTF8_CONTINUATION.toByte(),
                            UTF8_CONTINUATION.toByte(),
                        ),
                    ),
                reason = XmlRejection.MALFORMED_XML,
                replacementCharset = StandardCharsets.UTF_8,
            ),
            NegativeCase(
                id = "N010e",
                bytes =
                    OctetNegativeWire.insideUtf8(
                        byteArrayOf(UTF8_TRUNCATED_LEAD.toByte(), UTF8_TRUNCATED_SECOND.toByte()),
                    ),
                reason = XmlRejection.MALFORMED_XML,
                replacementCharset = StandardCharsets.UTF_8,
            ),
        )

    private fun utf16Witnesses(): List<NegativeCase> =
        listOf(
            NegativeCase(
                id = "N011a",
                bytes =
                    OctetNegativeWire.insideUtf16(
                        byteArrayOf(UTF16_HIGH_SURROGATE.toByte(), 0x00, 0x00, ASCII_X.toByte()),
                        bigEndian = true,
                    ),
                reason = XmlRejection.MALFORMED_XML,
                positiveWire = OctetWire.UTF16BE_BOM,
                replacementCharset = StandardCharsets.UTF_16BE,
            ),
            NegativeCase(
                id = "N011b",
                bytes =
                    OctetNegativeWire.insideUtf16(
                        byteArrayOf(UTF16_LOW_SURROGATE.toByte(), 0x00),
                        bigEndian = true,
                    ),
                reason = XmlRejection.MALFORMED_XML,
                positiveWire = OctetWire.UTF16BE_BOM,
                replacementCharset = StandardCharsets.UTF_16BE,
            ),
            NegativeCase(
                id = "N011c",
                bytes =
                    OctetNegativeWire.insideUtf16(
                        byteArrayOf(0x00, UTF16_HIGH_SURROGATE.toByte(), ASCII_X.toByte(), 0x00),
                        bigEndian = false,
                    ),
                reason = XmlRejection.MALFORMED_XML,
                positiveWire = OctetWire.UTF16LE_BOM,
                replacementCharset = StandardCharsets.UTF_16LE,
            ),
            NegativeCase(
                id = "N011d",
                bytes =
                    OctetNegativeWire.insideUtf16(
                        byteArrayOf(0x00, UTF16_LOW_SURROGATE.toByte()),
                        bigEndian = false,
                    ),
                reason = XmlRejection.MALFORMED_XML,
                positiveWire = OctetWire.UTF16LE_BOM,
                replacementCharset = StandardCharsets.UTF_16LE,
            ),
        )
}

private object OctetNegativeWire {
    fun insideUtf8(payload: ByteArray): ByteArray = plain("<r>") + payload + plain("</r>")

    fun insideUtf16(payload: ByteArray, bigEndian: Boolean): ByteArray {
        val charset = if (bigEndian) StandardCharsets.UTF_16BE else StandardCharsets.UTF_16LE
        val bom =
            if (bigEndian) {
                byteArrayOf(UTF16_BOM_HIGH.toByte(), UTF16_BOM_LOW.toByte())
            } else {
                byteArrayOf(UTF16_BOM_LOW.toByte(), UTF16_BOM_HIGH.toByte())
            }
        return bom +
            plain(xml = "<r>", charset = charset) +
            payload +
            plain(xml = "</r>", charset = charset)
    }

    fun plain(xml: String, charset: Charset = StandardCharsets.UTF_8): ByteArray =
        xml.toByteArray(charset)

    fun wireText(declaration: String, charset: Charset): ByteArray =
        plain(xml = """<?xml version="1.0" encoding="$declaration"?><r/>""", charset = charset)
}
