package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.xmlCodePointAt
import kotlinxmlsigner.internal.xml.xmlCodePointWidth

/** Canonical XML ordering by Unicode code point. */
internal object CanonicalNamespaces {
    fun namespaceOrder(checkpoint: () -> Unit): Comparator<XmlNamespace> =
        Comparator { left, right ->
            compareCodepoints(left = left.prefix, right = right.prefix, checkpoint = checkpoint)
        }

    fun attributeOrder(checkpoint: () -> Unit): Comparator<XmlAttribute> =
        Comparator { left, right ->
            val namespaceOrderResult =
                compareCodepoints(
                    left = left.name.namespaceUri,
                    right = right.name.namespaceUri,
                    checkpoint = checkpoint,
                )
            if (namespaceOrderResult == 0) {
                compareCodepoints(
                    left = left.name.localName,
                    right = right.name.localName,
                    checkpoint = checkpoint,
                )
            } else {
                namespaceOrderResult
            }
        }

    private fun compareCodepoints(left: String, right: String, checkpoint: () -> Unit): Int {
        checkpoint()
        var leftIndex = 0
        var rightIndex = 0
        while (leftIndex < left.length && rightIndex < right.length) {
            checkpoint()
            val leftPoint = left.xmlCodePointAt(leftIndex)
            val rightPoint = right.xmlCodePointAt(rightIndex)
            val order = leftPoint.compareTo(rightPoint)
            if (order != 0) return order
            leftIndex += xmlCodePointWidth(leftPoint)
            rightIndex += xmlCodePointWidth(rightPoint)
        }
        return left.length.compareTo(right.length)
    }
}
