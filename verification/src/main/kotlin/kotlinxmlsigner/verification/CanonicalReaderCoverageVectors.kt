package kotlinxmlsigner.verification

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlText

private data class ReaderAccepted(
    val xml: String,
    val root: String = "r",
    val attribute: String? = null,
    val text: String? = null,
)

/** Additional real XML states selected from the measured boundary gaps. */
internal object ReaderCoverageVectors {
    private val accepted: List<ReaderAccepted> =
        listOf(
            ReaderAccepted("<?xml version='1.0' standalone='yes'?><r/>"),
            ReaderAccepted("<?xml version='1.0' standalone='no'?><r/>"),
            ReaderAccepted("<?xml version='1.0' encoding='UTF-8' standalone='yes' ?><r/>"),
            ReaderAccepted("<?xml version='1.0' encoding='UTF-8' standalone='no'?><r/>"),
            ReaderAccepted("<?xml version='1.0' ?><r/>"),
            ReaderAccepted(xml = "<A0/>", root = "A0"),
            ReaderAccepted(xml = "<a\u0300/>", root = "a\u0300"),
            ReaderAccepted(xml = "<a\u203F/>", root = "a\u203F"),
            ReaderAccepted(xml = "<a·-./>", root = "a·-."),
            ReaderAccepted(
                xml = "<p:r xmlns:p='urn:p' p:a='value'/>",
                root = "p:r",
                attribute = "p:a",
            ),
            ReaderAccepted(xml = "<r a0='x'/>", attribute = "a0"),
            ReaderAccepted(xml = "<r>&#x3a;&#x3f;&#x4A;&#x4F;</r>", text = ":?JO"),
            ReaderAccepted(
                xml = "<r>&#x9;&#xA;&#x20;&#xD7FF;&#xE000;&#xFFFD;&#x10000;&#x10FFFF;</r>",
                text = "\t\n \uD7FF\uE000\uFFFD\uD800\uDC00\uDBFF\uDFFF",
            ),
            ReaderAccepted(xml = "<r xml:lang='en'/>", attribute = "xml:lang"),
            ReaderAccepted(xml = "<r/>\r"),
            ReaderAccepted(xml = "<r a='&apos;&quot;&amp;&lt;&gt;'/>", attribute = "a"),
            ReaderAccepted(xml = "<r />"),
            ReaderAccepted(xml = "<r><![CDATA[]]></r>", text = ""),
        )
    private val rejected: List<String> =
        listOf(
            "<?xml version='&#49;.0'?><r/>",
            "<r a=",
            "<r>&#",
            "<r>&#xＦＦ;</r>",
            "<r>&#١٢;</r>",
            "<r><?p?bad?></r>",
            "<r>&a:b;</r>",
        )

    fun cases(): List<() -> Unit> =
        accepted.map { vector -> { verifyAccepted(vector) } } +
            rejected.map { xml -> { expectReaderFailure(xml, XmlRejection.MALFORMED_XML) } }

    private fun verifyAccepted(vector: ReaderAccepted) {
        val document = SecureXmlReader.read(vector.xml, XmlLimits()) {}
        val element = document.children.filterIsInstance<XmlElement>().single()
        check(element.name.qualifiedName == vector.root)
        val attribute = vector.attribute
        if (attribute != null) check(element.attributes.single().name.qualifiedName == attribute)
        val text = vector.text
        if (text != null) {
            check(
                element.children.filterIsInstance<XmlText>().joinToString("") { node ->
                    node.value
                } == text,
            )
        }
    }
}
