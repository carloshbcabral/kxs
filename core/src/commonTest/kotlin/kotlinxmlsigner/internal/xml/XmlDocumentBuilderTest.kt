package kotlinxmlsigner.internal.xml

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

/** A single borrowed tag lets the builder guards be tested independently of parser dispatch. */
private class BuilderTag(
    override val localName: String = "r",
    override val prefix: String = "",
    override val namespaceUri: String = "",
    override val namespaceDecls: List<XmlNamespace> = emptyList(),
    private val attributes: List<XmlAttribute> = emptyList(),
) : XmlElementCursor<XmlNamespace> {
    val uriReads = mutableListOf<String>()
    val valueReads = mutableListOf<Int>()

    override val attributeCount: Int
        get() = attributes.size

    override fun declarationPrefix(source: XmlNamespace): String = source.prefix

    override fun declarationUri(source: XmlNamespace): String {
        uriReads.add(source.prefix)
        return source.uri
    }

    override fun getAttributeNamespace(index: Int): String = attributes[index].name.namespaceUri

    override fun getAttributeLocalName(index: Int): String = attributes[index].name.localName

    override fun getAttributePrefix(index: Int): String = attributes[index].name.prefix

    override fun getAttributeValue(index: Int): String {
        valueReads.add(index)
        return attributes[index].value
    }
}

private const val TAG_URI = "urn:tag"
private const val DECLARATION_URI = "http://www.w3.org/2000/xmlns/"

private fun builderAttribute(local: String, prefix: String = "", uri: String = "") =
    XmlAttribute(XmlName(namespaceUri = uri, localName = local, prefix = prefix), "v")

private fun documentBuilder(limits: XmlLimits = XmlLimits()) =
    XmlDocumentBuilder(limits = limits, checkpoint = {}, workFrame = null)

private fun builderRejects(reason: XmlRejection, action: XmlDocumentBuilder.() -> Unit) {
    val failure = assertFailsWith<XmlProcessingException> { documentBuilder().action() }
    assertEquals(expected = reason, actual = failure.reason)
}

internal class XmlDocumentBuilderTest {
    private val root = BuilderTag()

    @Test
    fun requiresOneClosedRoot() {
        builderRejects(XmlRejection.MALFORMED_XML) {
            comment("no root")
            document()
        }
        builderRejects(XmlRejection.MALFORMED_XML) {
            start(root)
            document()
        }
        builderRejects(XmlRejection.MALFORMED_XML) {
            start(root)
            end(root)
            start(BuilderTag(localName = "next"))
        }
        builderRejects(XmlRejection.MALFORMED_XML) { end(root) }
        builderRejects(XmlRejection.MALFORMED_XML) { text(" \tx") }
    }

    @Test
    fun matchesEachPartOfTheEndTag() {
        val open =
            BuilderTag(
                prefix = "p",
                namespaceUri = TAG_URI,
                namespaceDecls =
                    listOf(
                        XmlNamespace(prefix = "p", uri = TAG_URI),
                        XmlNamespace(prefix = "q", uri = TAG_URI),
                    ),
            )
        val mismatches =
            listOf(
                BuilderTag(localName = "s", prefix = "p", namespaceUri = TAG_URI),
                BuilderTag(prefix = "q", namespaceUri = TAG_URI),
                BuilderTag(prefix = "p", namespaceUri = "urn:other"),
            )
        for (close in mismatches) {
            builderRejects(XmlRejection.MALFORMED_XML) {
                start(open)
                end(close)
            }
        }
    }

    @Test
    fun keepsMiscNodesInSourceOrder() {
        val builder = documentBuilder(XmlLimits(maxNodes = 4, maxTextCharacters = 8))
        builder.text("")
        builder.text(" \t\n")
        builder.comment("c")
        builder.start(root)
        builder.text("")
        builder.text("😀")
        builder.end(root)
        builder.instruction("p  v")
        val children = builder.document().children
        assertEquals(expected = 3, actual = children.size)
        assertEquals(expected = XmlComment("c"), actual = children.first())
        val element = assertIs<XmlElement>(children[1])
        assertEquals(expected = XmlText("😀"), actual = element.children.single())
        assertEquals(expected = XmlInstruction(target = "p", data = "v"), actual = children.last())
    }

    @Test
    fun stopsBeforeDuplicateUri() {
        val tag =
            BuilderTag(
                namespaceDecls =
                    listOf(
                        XmlNamespace(prefix = "p", uri = TAG_URI),
                        XmlNamespace(prefix = "p", uri = "relative"),
                    ),
            )
        builderRejects(XmlRejection.DUPLICATE_ATTRIBUTE) { start(tag) }
        assertEquals(expected = listOf("p"), actual = tag.uriReads)
    }

    @Test
    fun stopsBeforeDuplicateValue() {
        val tag =
            BuilderTag(
                namespaceDecls =
                    listOf(
                        XmlNamespace(prefix = "p", uri = TAG_URI),
                        XmlNamespace(prefix = "q", uri = TAG_URI),
                    ),
                attributes =
                    listOf(
                        builderAttribute(local = "a", prefix = "p", uri = TAG_URI),
                        builderAttribute(local = "a", prefix = "q", uri = TAG_URI),
                    ),
            )
        builderRejects(XmlRejection.DUPLICATE_ATTRIBUTE) { start(tag) }
        assertEquals(expected = listOf(0), actual = tag.valueReads)
    }

    @Test
    fun refusesInconsistentNames() {
        val tags =
            listOf(
                BuilderTag(prefix = "xmlns"),
                BuilderTag(namespaceUri = DECLARATION_URI),
                BuilderTag(prefix = "p"),
                BuilderTag(namespaceUri = TAG_URI),
                BuilderTag(attributes = listOf(builderAttribute("xmlns"))),
                BuilderTag(
                    attributes = listOf(builderAttribute(local = "a", prefix = "p", uri = TAG_URI)),
                ),
                BuilderTag(
                    attributes = listOf(builderAttribute(local = "a", uri = DECLARATION_URI)),
                ),
            )
        for (tag in tags) {
            builderRejects(XmlRejection.INVALID_NAMESPACE) { start(tag) }
            assertEquals(expected = emptyList(), actual = tag.valueReads)
        }
    }

    @Test
    fun readerRestoresParentContext() {
        val xml = "<r xmlns='urn:tag' a='v'><x xmlns=''/><y xml:lang='en'/></r>"
        val document = SecureXmlReader.read(xml, XmlLimits()) {}
        val element = assertIs<XmlElement>(document.children.single())
        val first = assertIs<XmlElement>(element.children.first())
        val second = assertIs<XmlElement>(element.children.last())
        assertEquals(expected = TAG_URI, actual = element.name.namespaceUri)
        assertEquals(expected = "", actual = element.attributes.single().name.namespaceUri)
        assertEquals(expected = "", actual = first.name.namespaceUri)
        assertEquals(expected = TAG_URI, actual = second.name.namespaceUri)
        val language = second.attributes.single()
        assertEquals(expected = "xml:lang", actual = language.name.qualifiedName)
        assertEquals(
            expected = "http://www.w3.org/XML/1998/namespace",
            actual = language.name.namespaceUri,
        )
        assertEquals(expected = "en", actual = language.value)
    }

    @Test
    fun readerHonorsExactLimits() {
        val xml = "<r xmlns:p='urn:tag' a='v'><p:c>😀</p:c></r>"
        val exact =
            XmlLimits(
                maxDepth = 2,
                maxNodes = 3,
                maxAttributesPerElement = 1,
                maxNamespacesPerElement = 1,
                maxTextCharacters = 10,
            )
        val rootElement =
            assertIs<XmlElement>(SecureXmlReader.read(xml, exact) {}.children.single())
        val child = assertIs<XmlElement>(rootElement.children.single())
        assertEquals(expected = TAG_URI, actual = child.name.namespaceUri)
        assertEquals(expected = XmlText("😀"), actual = child.children.single())
        val limits =
            listOf(
                XmlLimits(maxDepth = 1) to XmlRejection.DEPTH_LIMIT,
                XmlLimits(maxNodes = 2) to XmlRejection.NODE_LIMIT,
                XmlLimits(maxAttributesPerElement = 0) to XmlRejection.ATTRIBUTE_LIMIT,
                XmlLimits(maxNamespacesPerElement = 0) to XmlRejection.NAMESPACE_LIMIT,
                XmlLimits(maxTextCharacters = 9) to XmlRejection.TEXT_LIMIT,
            )
        for ((bound, reason) in limits) {
            val failure =
                assertFailsWith<XmlProcessingException> { SecureXmlReader.read(xml, bound) {} }
            assertEquals(expected = reason, actual = failure.reason)
        }
    }
}
