package kotlinxmlsigner.verification

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlText

private const val BOUNDARY_DOCUMENT_WIRE_TEXT: String = "WIRE_TEXT"

internal object XmlSelectionBoundaryProbeDocument {
    fun execute(vector: XmlSelectionBoundaryVector, checkpoint: () -> Unit) {
        val document = document(vector)
        val limits =
            when (vector.variant) {
                "ATTRIBUTES_ZERO" -> XmlLimits(maxAttributesPerElement = vector.numbers.first())
                "NAMESPACES_ZERO" -> XmlLimits(maxNamespacesPerElement = vector.numbers.first())
                BOUNDARY_DOCUMENT_WIRE_TEXT -> XmlLimits(maxInputBytes = vector.numbers.first())
                else -> XmlLimits()
            }
        val snapshot =
            XmlSnapshot.fromDocument(
                document = document,
                limits = limits,
                work = XmlSelectionWork(XmlReferenceLimits(), checkpoint),
            )
        check(vector.variant == BOUNDARY_DOCUMENT_WIRE_TEXT) {
            "An invalid builder document was accepted."
        }
        val text = snapshot.element(snapshot.rootKey).children.single()
        check(text is XmlText)
        check(text.value == "é") { "The builder changed valid text at its logical UTF-8 bound." }
    }

    private fun document(vector: XmlSelectionBoundaryVector): XmlDocument =
        when (vector.variant) {
            "EMPTY" -> XmlDocument(emptyList())
            "TWO_ROOTS" -> XmlDocument(listOf(element(), element()))
            "OUTSIDE_TEXT" -> XmlDocument(listOf(XmlText("boundary-private-text"), element()))
            "COMMENT_DASH" ->
                XmlDocument(listOf(element(children = listOf(XmlComment("boundary-private-")))))
            "PI_XML" ->
                XmlDocument(
                    listOf(element(children = listOf(XmlInstruction(target = "XmL", data = "")))),
                )
            "PI_END" ->
                XmlDocument(
                    listOf(
                        element(
                            children =
                                listOf(XmlInstruction(target = "p", data = "boundary-private?>")),
                        ),
                    ),
                )
            "ATTRIBUTES_ZERO" ->
                XmlDocument(
                    listOf(
                        element(
                            attributes =
                                listOf(
                                    XmlAttribute(
                                        name =
                                            XmlName(
                                                namespaceUri = "",
                                                localName = "a",
                                                prefix = "",
                                            ),
                                        value = "v",
                                    ),
                                ),
                        ),
                    ),
                )
            "NAMESPACES_ZERO" ->
                XmlDocument(
                    listOf(element(namespaces = listOf(XmlNamespace(prefix = "p", uri = "urn:p")))),
                )
            BOUNDARY_DOCUMENT_WIRE_TEXT ->
                XmlDocument(listOf(element(children = listOf(XmlText("é")))))
            "BAD_UTF16" ->
                XmlDocument(
                    listOf(
                        element(
                            children =
                                listOf(XmlText(XmlSelectionBoundaryProbeOperations.text(vector))),
                        ),
                    ),
                )
            else -> error("The boundary builder operation is unknown.")
        }

    private fun element(
        children: List<XmlNode> = emptyList(),
        attributes: List<XmlAttribute> = emptyList(),
        namespaces: List<XmlNamespace> = emptyList(),
    ): XmlElement =
        XmlElement(
            name = XmlName(namespaceUri = "", localName = "r", prefix = ""),
            namespaces = namespaces,
            attributes = attributes,
            children = children,
        )
}
