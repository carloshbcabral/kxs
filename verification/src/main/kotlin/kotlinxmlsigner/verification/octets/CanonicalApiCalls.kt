package kotlinxmlsigner.verification.octets

import kotlinxmlsigner.CanonicalXmlVersion
import kotlinxmlsigner.XmlCanonicalizer

/** No-friend source/API checks, compiled normally in both actual Android applications. */
public object CanonicalApiCalls {
    /** Runs twelve typed API operations and checks their exact canonical output bytes. */
    public suspend fun run(): Int {
        val canonicalizer = XmlCanonicalizer()
        val document: suspend (String, Boolean) -> ByteArray = canonicalizer::canonicalizeDocument
        val versionedDocument: suspend (String, CanonicalXmlVersion, Boolean) -> ByteArray =
            canonicalizer::canonicalizeDocument
        val exclusiveDocument: suspend (String, Boolean, Set<String>) -> ByteArray =
            canonicalizer::canonicalizeExclusiveDocument
        val element: suspend (String, List<Int>, Boolean) -> ByteArray =
            canonicalizer::canonicalizeElement
        val versionedElement:
            suspend (String, List<Int>, CanonicalXmlVersion, Boolean) -> ByteArray =
            canonicalizer::canonicalizeElement
        val exclusiveElement: suspend (String, List<Int>, Boolean, Set<String>) -> ByteArray =
            canonicalizer::canonicalizeExclusiveElement
        val wireDocument: suspend (ByteArray, Boolean) -> ByteArray =
            canonicalizer::canonicalizeDocument
        val wireVersionedDocument: suspend (ByteArray, CanonicalXmlVersion, Boolean) -> ByteArray =
            canonicalizer::canonicalizeDocument
        val wireExclusiveDocument: suspend (ByteArray, Boolean, Set<String>) -> ByteArray =
            canonicalizer::canonicalizeExclusiveDocument
        val wireElement: suspend (ByteArray, List<Int>, Boolean) -> ByteArray =
            canonicalizer::canonicalizeElement
        val wireVersionedElement:
            suspend (ByteArray, List<Int>, CanonicalXmlVersion, Boolean) -> ByteArray =
            canonicalizer::canonicalizeElement
        val wireExclusiveElement:
            suspend (ByteArray, List<Int>, Boolean, Set<String>) -> ByteArray =
            canonicalizer::canonicalizeExclusiveElement
        val xml = "<r/>"
        val wire = xml.toByteArray()
        val outputs =
            listOf(
                document(xml, false),
                versionedDocument(xml, CanonicalXmlVersion.XML_1_1, false),
                exclusiveDocument(xml, false, emptySet()),
                element(xml, emptyList(), false),
                versionedElement(xml, emptyList(), CanonicalXmlVersion.XML_1_1, false),
                exclusiveElement(xml, emptyList(), false, emptySet()),
                wireDocument(wire, false),
                wireVersionedDocument(wire, CanonicalXmlVersion.XML_1_1, false),
                wireExclusiveDocument(wire, false, emptySet()),
                wireElement(wire, emptyList(), false),
                wireVersionedElement(wire, emptyList(), CanonicalXmlVersion.XML_1_1, false),
                wireExclusiveElement(wire, emptyList(), false, emptySet()),
            )
        check(outputs.all { it.contentEquals("<r></r>".toByteArray()) })
        return outputs.size
    }
}
