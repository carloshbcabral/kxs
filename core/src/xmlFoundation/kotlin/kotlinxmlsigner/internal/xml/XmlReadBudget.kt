package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

/** Inclusive logical-node and aggregate UTF16 textual-content budgets. */
internal class XmlReadBudget(
    private val limits: XmlLimits,
    private val checkpoint: () -> Unit,
    private val frame: XmlWorkFrame?,
) {
    private var nodes: Int = 0
    private var textCharacters: Int = 0

    fun countNode() {
        if (nodes >= limits.maxNodes) throw XmlProcessingException(XmlRejection.NODE_LIMIT)
        frame?.tree()
        nodes++
    }

    fun consumeText(value: String) {
        if (value.length > limits.maxTextCharacters - textCharacters) {
            throw XmlProcessingException(XmlRejection.TEXT_LIMIT)
        }
        textCharacters += value.length
        var index = 0
        while (index < value.length) {
            checkpoint()
            val scalar = value.xmlCodePointAt(index)
            if (!XmlInputPreflight.isXmlCharacter(scalar)) {
                throw XmlProcessingException(XmlRejection.INVALID_CHARACTER)
            }
            index += xmlCodePointWidth(scalar)
        }
    }
}
