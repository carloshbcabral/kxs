package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

/** XML 1.0 Fifth Edition name ranges; namespace separators are validated separately. */
internal object XmlNames {
    private val startRanges: List<IntRange> =
        listOf(
            'A'.code..'Z'.code,
            'a'.code..'z'.code,
            '_'.code..'_'.code,
            0xC0..0xD6,
            0xD8..0xF6,
            0xF8..0x2FF,
            0x370..0x37D,
            0x37F..0x1FFF,
            0x200C..0x200D,
            0x2070..0x218F,
            0x2C00..0x2FEF,
            0x3001..0xD7FF,
            0xF900..0xFDCF,
            0xFDF0..0xFFFD,
            0x10000..0xEFFFF,
        )
    private val continuationRanges: List<IntRange> =
        listOf(
            '0'.code..'9'.code,
            0x300..0x36F,
            0x203F..0x2040,
        )
    private val continuationSingles: Set<Int> = setOf('-'.code, '.'.code, 0xB7)

    fun isStart(codePoint: Int): Boolean = startRanges.any { range -> codePoint in range }

    fun isContinuation(codePoint: Int): Boolean =
        isStart(codePoint) ||
            codePoint in continuationSingles ||
            continuationRanges.any { range -> codePoint in range }

    fun requireNcName(name: String, checkpoint: () -> Unit): Unit {
        if (name.isEmpty()) throw XmlProcessingException(XmlRejection.MALFORMED_XML)
        var index = 0
        while (index < name.length) {
            checkpoint()
            val scalar = name.xmlCodePointAt(index)
            if (if (index == 0) !isStart(scalar) else !isContinuation(scalar)) {
                throw XmlProcessingException(XmlRejection.MALFORMED_XML)
            }
            index += xmlCodePointWidth(scalar)
        }
    }

    fun requireQualifiedName(name: String, checkpoint: () -> Unit): Unit {
        val colon = name.indexOf(':')
        if (colon < 0) {
            requireNcName(name, checkpoint)
        } else {
            if (name.indexOf(':', colon + 1) >= 0) {
                throw XmlProcessingException(XmlRejection.MALFORMED_XML)
            }
            requireNcName(name.substring(startIndex = 0, endIndex = colon), checkpoint)
            requireNcName(name.substring(colon + 1), checkpoint)
        }
    }
}
