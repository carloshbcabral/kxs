package kotlinxmlsigner.verification.canonicalwire

import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.CanonicalXmlVersion
import kotlinxmlsigner.XmlCanonicalizer
import kotlinxmlsigner.XmlLimits

internal object CanonicalWireDefaults {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.isEmpty())
        val canonicalizer = XmlCanonicalizer()
        canonicalizer.observeDocumentDefaults()
        canonicalizer.observeSubtreeDefaults()
        canonicalizer.observeSubtreeMembership()
        observeExactWireBudgets()
    }
}

private suspend fun XmlCanonicalizer.observeDocumentDefaults() {
    val framedOrders =
        "<!--before--><?stage?><orders><!--inside--><order/></orders><?end?><!--after-->"
    val versioned =
        canonicalizeDocument(framedOrders.encodeToByteArray(), CanonicalXmlVersion.XML_1_1)
    observe("CWIRE001", versioned, "<?stage?>\n<orders><order></order></orders>\n<?end?>")

    val namespaced =
        "<order xmlns='urn:orders' xmlns:t='urn:types' kind='t:Retail'><entry/></order>"
    val exclusive = canonicalizeExclusiveDocument(namespaced.encodeToByteArray())
    observe(
        "CWIRE002",
        exclusive,
        """<order xmlns="urn:orders" kind="t:Retail"><entry></entry></order>""",
    )
}

private suspend fun XmlCanonicalizer.observeSubtreeDefaults() {
    val members =
        "<root xmlns:t='urn:types' xml:space='preserve'>lead<!--skip--><skip/><?route?>" +
            "<entry><!--omit--><line>v</line></entry></root>"
    val ordinal = canonicalizeElement(members.encodeToByteArray(), listOf(1))
    observe(
        "CWIRE003",
        ordinal,
        """<entry xmlns:t="urn:types" xml:space="preserve"><line>v</line></entry>""",
    )

    val relativeBase =
        "<root xml:base='https://example.test/catalog/' base='ordinary'>" +
            "<entry base='local' xml:base='docs/release:notes'/></root>"
    val fixed =
        canonicalizeElement(
            xml = relativeBase.encodeToByteArray(),
            elementPath = listOf(0),
            version = CanonicalXmlVersion.XML_1_1,
        )
    observe(
        "CWIRE004",
        fixed,
        """<entry base="local" xml:base="https://example.test/catalog/docs/release:notes"></entry>""",
    )

    val context =
        "<scope xmlns='urn:d' xmlns:p='urn:parts' xml:lang='en'>" +
            "<p:part><!--note--><item/></p:part></scope>"
    val exclusive = canonicalizeExclusiveElement(context.encodeToByteArray(), listOf(0))
    observe(
        "CWIRE005",
        exclusive,
        """<p:part xmlns:p="urn:parts"><item xmlns="urn:d"></item></p:part>""",
    )
}

private suspend fun XmlCanonicalizer.observeSubtreeMembership() {
    val source =
        "<scope xmlns='urn:d' xmlns:p='urn:parts' xmlns:type='urn:types'>" +
            "<other xmlns:outside='urn:outside'/>" +
            "<p:part kind='type:Retail'><p:item xmlns:format='urn:format' value='format:text'/></p:part>" +
            "</scope>"
    val membership = ObservedPrefixSet(setOf("#default", "type", "outside"))
    val actual =
        canonicalizeExclusiveElement(
            xml = source.encodeToByteArray(),
            elementPath = listOf(1),
            inclusiveNamespacePrefixes = membership,
        )
    check(membership.queried.containsAll(setOf("#default", "p", "type", "format")))
    check("outside" !in membership.queried)
    observe(
        "CWIRE006",
        actual,
        """<p:part xmlns="urn:d" xmlns:p="urn:parts" xmlns:type="urn:types" kind="type:Retail">""" +
            """<p:item value="format:text"></p:item></p:part>""",
    )
}

private suspend fun observeExactWireBudgets() {
    val source = "<r a='&#9;&#10;&#13;'>&#9;&#10;&#13;</r>".encodeToByteArray()
    val expected = """<r a="&#x9;&#xA;&#xD;">""" + '\t' + '\n' + "&#xD;</r>"
    val limits =
        XmlLimits(maxInputBytes = source.size, maxOutputBytes = expected.encodeToByteArray().size)
    val actual = XmlCanonicalizer(limits = limits).canonicalizeExclusiveDocument(source)
    observe("CWIRE007", actual, expected)
}

private fun observe(id: String, actual: ByteArray, expected: String) {
    check(actual.contentEquals(expected.encodeToByteArray())) { "Canonical bytes differ for $id." }
    System.out.println("PASS $id")
}

private class ObservedPrefixSet(private val selected: Set<String>) : AbstractSet<String>() {
    val queried = mutableSetOf<String>()

    override val size: Int
        get() = selected.size

    override fun contains(element: String): Boolean {
        queried.add(element)
        return element in selected
    }

    override fun iterator(): Iterator<String> = error("Prefix queries must use membership only.")
}
