package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xmlwork.XmlCost
import kotlinxmlsigner.internal.xmlwork.XmlPhase
import kotlinxmlsigner.internal.xmlwork.XmlWorkBudget
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame
import kotlinxmlsigner.internal.xmlwork.XmlWorkPolicy

private const val URI: String = "urn:shared"

private class Cursor(
    var declarations: List<String> = emptyList(),
    var attributes: List<String> = emptyList(),
    var local: String = "r",
    var tagPrefix: String = "",
    var uri: String = "",
) : XmlElementCursor<Int> {
    val accesses = mutableListOf<String>()

    private fun <T> read(label: String, value: T): T {
        accesses.add(label)
        return value
    }

    override val namespaceDecls: List<Int>
        get() = read("declarations", declarations.indices.toList())

    override val attributeCount: Int
        get() = read("count", attributes.size)

    override val namespaceUri: String
        get() = read("uri", uri)

    override val localName: String
        get() = read("local", local)

    override val prefix: String
        get() = read("prefix", tagPrefix)

    override fun declarationPrefix(source: Int): String =
        read("prefix$source", declarations[source])

    override fun declarationUri(source: Int): String = read("uri$source", URI)

    override fun getAttributeNamespace(index: Int): String = URI

    override fun getAttributeLocalName(index: Int): String = "id"

    override fun getAttributePrefix(index: Int): String = attributes[index]

    override fun getAttributeValue(index: Int): String = read("value$index", "first")
}

private fun builder(limits: XmlLimits = XmlLimits()): XmlDocumentBuilder =
    XmlDocumentBuilder(limits, {}, null)

private inline fun expect(reason: XmlRejection, action: () -> Unit) {
    try {
        action()
        error("Expected $reason")
    } catch (failure: XmlProcessingException) {
        check(failure.reason == reason && failure.cause == null)
    }
}

private fun admissionOrder() {
    val cursor = Cursor(declarations = listOf("p", "q"), attributes = listOf("p", "q"))
    expect(XmlRejection.DEPTH_LIMIT) { builder(XmlLimits(maxDepth = 0)).start(cursor) }
    expect(XmlRejection.NODE_LIMIT) { builder(XmlLimits(maxNodes = 0)).start(cursor) }
    check(cursor.accesses.isEmpty())
    expect(XmlRejection.NAMESPACE_LIMIT) {
        builder(XmlLimits(maxNamespacesPerElement = 1, maxAttributesPerElement = 0)).start(cursor)
    }
    check(cursor.accesses == listOf("declarations"))
    cursor.accesses.clear()
    expect(XmlRejection.ATTRIBUTE_LIMIT) {
        builder(XmlLimits(maxAttributesPerElement = 1)).start(cursor)
    }
    check(cursor.accesses == listOf("declarations", "count"))
    cursor.accesses.clear()
    expect(XmlRejection.DUPLICATE_ATTRIBUTE) { builder().start(cursor) }
    check(cursor.accesses.last() == "value0" && "value1" !in cursor.accesses)
    cursor.declarations = listOf("p", "p")
    cursor.accesses.clear()
    expect(XmlRejection.DUPLICATE_ATTRIBUTE) { builder().start(cursor) }
    check(cursor.accesses == listOf("declarations", "count", "prefix0", "uri0", "prefix1"))
}

private fun structuralErrors() {
    val empty = Cursor()
    expect(XmlRejection.MALFORMED_XML) { builder().end(empty) }
    check(empty.accesses.isEmpty())
    expect(XmlRejection.MALFORMED_XML) { builder().document() }
    expect(XmlRejection.MALFORMED_XML) { builder().apply { start(empty) }.document() }
    val complete =
        builder().apply {
            start(empty)
            end(empty)
        }
    empty.accesses.clear()
    expect(XmlRejection.MALFORMED_XML) { complete.start(empty) }
    check(empty.accesses.isEmpty())
    val mismatches =
        listOf(
            Cursor(local = "x") to listOf("local"),
            Cursor(tagPrefix = "p") to listOf("local", "prefix"),
            Cursor(uri = URI) to listOf("local", "prefix", "uri"),
        )
    for ((end, expected) in mismatches) {
        expect(XmlRejection.MALFORMED_XML) { builder().apply { start(empty) }.end(end) }
        check(end.accesses == expected)
    }
}

private fun ownershipAndWork() {
    val work = XmlWorkBudget(XmlWorkPolicy.defaults)
    val tree = XmlDocumentBuilder(XmlLimits(maxNodes = 5), {}, XmlWorkFrame(work, XmlPhase.BASE))
    val root = Cursor(declarations = listOf("p"), attributes = listOf("p"))
    val child = Cursor(local = "inner", tagPrefix = "p", uri = URI)
    tree.text("")
    tree.text(" ")
    tree.comment("before")
    tree.instruction("go  now")
    tree.start(root)
    tree.start(child)
    tree.text("inside")
    check(work.total(XmlCost.TREE) == 5L)
    tree.end(child)
    tree.end(root)
    check(work.total(XmlCost.TREE) == 7L)
    root.declarations = emptyList()
    root.attributes = emptyList()
    child.local = "changed"
    val nodes = tree.document().children
    check(work.total(XmlCost.TREE) == 10L)
    check(nodes.size == 3 && nodes.first() == XmlComment("before"))
    check(nodes[1] == XmlInstruction("go", "now"))
    val element = nodes.last()
    check(element is XmlElement && element.namespaces == listOf(XmlNamespace("p", URI)))
    val attribute = element.attributes.single()
    check(attribute.name.qualifiedName == "p:id" && attribute.value == "first")
    val nested = element.children.single()
    check(nested is XmlElement && nested.name.qualifiedName == "p:inner")
    check(nested.name.namespaceUri == URI && nested.children == listOf(XmlText("inside")))
}

private fun textBudget() {
    val tree = builder(XmlLimits(maxTextCharacters = 1))
    tree.text("")
    tree.text(" ")
    expect(XmlRejection.TEXT_LIMIT) { tree.text(" ") }
    expect(XmlRejection.MALFORMED_XML) { builder().text("x") }
    var visits = 0
    XmlInstructions.read("go now") { visits++ }
    val parsing = visits
    visits = 0
    val limited = XmlDocumentBuilder(XmlLimits(maxTextCharacters = 2), { visits++ }, null)
    expect(XmlRejection.TEXT_LIMIT) { limited.instruction("go now") }
    check(visits == parsing + "go".length)
}

/** Exercises the tree builder with no parser on the classpath. */
public fun main() {
    admissionOrder()
    structuralErrors()
    ownershipAndWork()
    textBudget()
    println("XML model checks passed.")
}
