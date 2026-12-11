package kotlinxmlsigner.internal.xml

import java.nio.charset.Charset
import java.nio.charset.CharsetDecoder
import java.nio.charset.StandardCharsets
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

/**
 * XML Appendix F wire signatures for the three admitted platform charsets. This detects framing
 * only; CharsetDecoder handles every code unit and scalar.
 */
internal class XmlOctetFormat
private constructor(
    private val charset: Charset,
    private val isBomPresent: Boolean,
) {
    fun decoder(): CharsetDecoder = charset.newDecoder()

    fun requireDeclaration(declared: String?): Unit {
        val isMatching = declared?.equals(charset.name(), ignoreCase = true) == true
        val isBomUtf16 =
            isBomPresent &&
                charset != StandardCharsets.UTF_8 &&
                declared?.equals("UTF-16", ignoreCase = true) == true
        val isUndeclared = declared == null && (isBomPresent || charset == StandardCharsets.UTF_8)
        if (!isMatching && !isBomUtf16 && !isUndeclared) malformed()
    }

    companion object {
        private const val ZERO_OCTET: Int = 0x00
        private const val XML_LESS_THAN_OCTET: Int = 0x3C
        private const val XML_QUESTION_MARK_OCTET: Int = 0x3F
        private const val UTF8_BOM_FIRST_OCTET: Int = 0xEF
        private const val UTF8_BOM_SECOND_OCTET: Int = 0xBB
        private const val UTF8_BOM_THIRD_OCTET: Int = 0xBF
        private const val UTF16_BOM_HIGH_OCTET: Int = 0xFE
        private const val UTF16_BOM_LOW_OCTET: Int = 0xFF
        private const val UNSIGNED_OCTET_MASK: Int = 0xFF

        fun detect(bytes: ByteArray): XmlOctetFormat {
            if (isUnsupportedSignature(bytes)) malformed()
            return when {
                starts(bytes, UTF8_BOM_FIRST_OCTET, UTF8_BOM_SECOND_OCTET, UTF8_BOM_THIRD_OCTET) ->
                    XmlOctetFormat(StandardCharsets.UTF_8, isBomPresent = true)
                starts(bytes, UTF16_BOM_HIGH_OCTET, UTF16_BOM_LOW_OCTET) ->
                    XmlOctetFormat(StandardCharsets.UTF_16BE, isBomPresent = true)
                starts(bytes, UTF16_BOM_LOW_OCTET, UTF16_BOM_HIGH_OCTET) ->
                    XmlOctetFormat(StandardCharsets.UTF_16LE, isBomPresent = true)
                starts(
                    bytes,
                    ZERO_OCTET,
                    XML_LESS_THAN_OCTET,
                    ZERO_OCTET,
                    XML_QUESTION_MARK_OCTET,
                ) -> XmlOctetFormat(StandardCharsets.UTF_16BE, isBomPresent = false)
                starts(
                    bytes,
                    XML_LESS_THAN_OCTET,
                    ZERO_OCTET,
                    XML_QUESTION_MARK_OCTET,
                    ZERO_OCTET,
                ) -> XmlOctetFormat(StandardCharsets.UTF_16LE, isBomPresent = false)
                else -> XmlOctetFormat(StandardCharsets.UTF_8, isBomPresent = false)
            }
        }

        private fun isUnsupportedSignature(bytes: ByteArray): Boolean =
            starts(bytes, ZERO_OCTET, ZERO_OCTET, UTF16_BOM_HIGH_OCTET, UTF16_BOM_LOW_OCTET) ||
                starts(bytes, UTF16_BOM_LOW_OCTET, UTF16_BOM_HIGH_OCTET, ZERO_OCTET, ZERO_OCTET) ||
                starts(bytes, ZERO_OCTET, ZERO_OCTET, UTF16_BOM_LOW_OCTET, UTF16_BOM_HIGH_OCTET) ||
                starts(bytes, UTF16_BOM_HIGH_OCTET, UTF16_BOM_LOW_OCTET, ZERO_OCTET, ZERO_OCTET) ||
                starts(bytes, ZERO_OCTET, ZERO_OCTET, ZERO_OCTET, XML_LESS_THAN_OCTET) ||
                starts(bytes, XML_LESS_THAN_OCTET, ZERO_OCTET, ZERO_OCTET, ZERO_OCTET) ||
                starts(bytes, ZERO_OCTET, ZERO_OCTET, XML_LESS_THAN_OCTET, ZERO_OCTET) ||
                starts(bytes, ZERO_OCTET, XML_LESS_THAN_OCTET, ZERO_OCTET, ZERO_OCTET)

        private fun starts(bytes: ByteArray, vararg prefix: Int): Boolean =
            bytes.size >= prefix.size &&
                prefix.indices.all { index ->
                    (bytes[index].toInt() and UNSIGNED_OCTET_MASK) == prefix[index]
                }

        private fun malformed(): Nothing = throw XmlProcessingException(XmlRejection.MALFORMED_XML)
    }
}
