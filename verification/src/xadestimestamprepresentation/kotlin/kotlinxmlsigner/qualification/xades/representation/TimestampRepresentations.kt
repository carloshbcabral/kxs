package kotlinxmlsigner.qualification.xades.representation

import java.util.Base64
import kotlinxmlsigner.XmlSignatureRejection

internal const val ENVELOPE_NS = "urn:kotlinxmlsigner:synthetic:xades"
private const val INCLUSIVE = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
private const val EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#"
private const val DER = "http://uri.etsi.org/01903/v1.2.2#DER"
private const val OPEN = "<xades:UnsignedSignatureProperties>"
private const val CLOSE = "</xades:UnsignedSignatureProperties>"
private const val FIRST_TOKEN_GROUP = 4
private const val EXACT_TOKENS = 8
private const val EXCESS_TOKENS = 9

internal enum class CanonicalInput {
    INCLUSIVE,
    EXCLUSIVE,
}

internal enum class WireLimit {
    DEFAULT,
    EXACT,
    BELOW,
}

internal class Token(private val bytes: ByteArray, val encoding: String? = null) {
    fun encodes(candidate: ByteArray): Boolean = bytes.contentEquals(candidate)

    fun base64(): String = Base64.getEncoder().encodeToString(bytes)
}

internal data class Stamp(
    val algorithm: String? = null,
    val canonical: CanonicalInput = CanonicalInput.INCLUSIVE,
    val tokens: List<Token>,
)

internal data class Scenario(
    val id: String,
    val stamps: List<Stamp>,
    val rejection: XmlSignatureRejection? = null,
    val wireLimit: WireLimit = WireLimit.DEFAULT,
)

internal fun scenarios(originalToken: ByteArray): List<Scenario> {
    val real = Token(originalToken)
    val declared = Token(bytes = originalToken, encoding = DER)
    val explicit = Stamp(algorithm = INCLUSIVE, tokens = listOf(declared))
    val default = Stamp(tokens = listOf(real))
    val mixed =
        listOf(
            Stamp(
                algorithm = EXCLUSIVE,
                canonical = CanonicalInput.EXCLUSIVE,
                tokens = listOf(opaqueToken("first"), declared),
            ),
            Stamp(tokens = listOf(opaqueToken("last"))),
        )
    val alternative = Token(bytes = originalToken, encoding = "urn:example:unavailable-encoding")
    return listOf(
        Scenario(id = "XD001", stamps = listOf(explicit)),
        Scenario(id = "XD002", stamps = listOf(default)),
        Scenario(id = "XD003", stamps = mixed),
        Scenario(
            id = "XD004",
            stamps = listOf(explicit.copy(algorithm = "urn:example:additional-canonicalizer")),
            rejection = XmlSignatureRejection.UNSUPPORTED_CANONICALIZATION,
        ),
        Scenario(
            id = "XD005",
            stamps = listOf(explicit.copy(tokens = listOf(alternative))),
            rejection = XmlSignatureRejection.UNSUPPORTED_PARAMETERS,
        ),
        Scenario(
            id = "XD006",
            stamps = listOf(explicit.copy(tokens = emptyList())),
            rejection = XmlSignatureRejection.STRUCTURE,
        ),
        Scenario(id = "XD007", stamps = groupedTokens(EXACT_TOKENS)),
        Scenario(
            id = "XD008",
            stamps = groupedTokens(EXCESS_TOKENS),
            rejection = XmlSignatureRejection.VALUE_LIMIT,
        ),
        Scenario(id = "XD009", stamps = mixed, wireLimit = WireLimit.EXACT),
        Scenario(id = "XD010", stamps = mixed, wireLimit = WireLimit.BELOW),
    )
}

private fun groupedTokens(count: Int): List<Stamp> {
    val items = List(count) { index -> opaqueToken("Opaque timestamp sample " + (index + 1)) }
    return listOf(
        Stamp(tokens = items.take(FIRST_TOKEN_GROUP)),
        Stamp(tokens = items.drop(FIRST_TOKEN_GROUP)),
    )
}

private fun opaqueToken(text: String) = Token(text.encodeToByteArray())

internal fun representStamps(original: String, scenario: Scenario): String {
    val first = original.indexOf(OPEN)
    val last = original.indexOf(CLOSE)
    check(
        first >= 0 &&
            last > first &&
            first == original.lastIndexOf(OPEN) &&
            last == original.lastIndexOf(CLOSE),
    )
    val contents =
        scenario.stamps
            .mapIndexed { index, stamp -> stampXml(index = index, stamp = stamp) }
            .joinToString("")
    return original.substring(startIndex = 0, endIndex = first + OPEN.length) +
        contents +
        original.substring(last)
}

private fun stampXml(index: Int, stamp: Stamp): String {
    val method =
        stamp.algorithm?.let { """<ds:CanonicalizationMethod Algorithm="$it"/>""" }.orEmpty()
    val tokens = stamp.tokens.joinToString(separator = "", transform = ::tokenXml)
    return """<xades:SignatureTimeStamp Id="timestamp-$index">$method$tokens</xades:SignatureTimeStamp>"""
}

private fun tokenXml(token: Token): String {
    val encoding = token.encoding?.let { """ Encoding="$it"""" }.orEmpty()
    return "<xades:EncapsulatedTimeStamp$encoding>" +
        token.base64() +
        "</xades:EncapsulatedTimeStamp>"
}
