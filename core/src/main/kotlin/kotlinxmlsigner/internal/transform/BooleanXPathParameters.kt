package kotlinxmlsigner.internal.transform

import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal class BooleanXPathParameters
private constructor(
    private val expression: String,
    private val expressionElement: XmlNodeKey,
    private val tree: SignatureTree,
) {
    fun apply(input: XmlNodeSelection, work: XmlSelectionWork): XmlNodeSelection =
        BoundedBooleanXPathFilter.apply(
            input = input,
            expression = expression,
            namespaces = tree.snapshot.namespaceContext(expressionElement, tree.work),
            work = work,
        )

    companion object {
        internal const val ALGORITHM = "http://www.w3.org/TR/1999/REC-xpath-19991116"
        private const val MAX_EXPRESSION_CHARACTERS = 1_024

        fun read(tree: SignatureTree, transform: XmlNodeKey): BooleanXPathParameters {
            tree.element(transform, "Transform")
            val unsupported = SignatureRejection.UNSUPPORTED_PARAMETERS
            val algorithm = tree.attributes(transform, setOf("Algorithm"), unsupported)["Algorithm"]
            if (algorithm != ALGORITHM) rejectSignature(unsupported)

            val xpath =
                tree.elements(transform, unsupported).singleOrNull() ?: rejectSignature(unsupported)
            tree.element(xpath, "XPath")
            tree.attributes(xpath, emptySet(), unsupported)
            val expression = tree.text(xpath, maximumCharacters = MAX_EXPRESSION_CHARACTERS)
            if (expression.isBlank()) rejectSignature(unsupported)
            return BooleanXPathParameters(
                expression = expression,
                expressionElement = xpath,
                tree = tree,
            )
        }
    }
}
