package kotlinxmlsigner.internal.payload

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinxmlsigner.CanonicalXmlVersion
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlPayloadComments
import kotlinxmlsigner.XmlPayloadElement
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.internal.c14n.CanonicalProjectedElement
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.c14n.CanonicalProjectionCollector
import kotlinxmlsigner.internal.c14n.CanonicalProjectionLimits
import kotlinxmlsigner.internal.c14n.CanonicalProjectionReceipt
import kotlinxmlsigner.internal.c14n.CanonicalSelectionOptions
import kotlinxmlsigner.internal.c14n.CanonicalSelectionWriter
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.elementAtPath

internal const val OV_XML_URI: String = "http://www.w3.org/XML/1998/namespace"
internal const val OV_C14N_URI: String = "http://www.w3.org/2006/12/xml-c14n11"
internal const val OV_EXCLUSIVE_URI: String = "http://www.w3.org/2001/10/xml-exc-c14n#"

internal enum class OutputFixture {
    ATTRIBUTES,
    OMITTED_CONTEXT,
    COMMENTS,
    BOUNDARIES,
    CDATA,
    PLAIN_ABC,
    UNUSED_NAMESPACE,
    XML_ID,
    XML_BASE_FRAMES,
    LOCATIONS,
    FOREIGN,
    TINY_TEXT,
    EMPTY,
    DEEP_70,
}

private data class FixtureRecipe(
    val xml: String,
    val expected: String,
    val path: List<Int> = emptyList(),
)

private const val OV_DEEP_FIXTURE_DEPTH: Int = 70
private const val OV_PLAIN_ABC_XML: String = "<p>abc</p>"

private fun fixtureRecipe(fixture: OutputFixture): FixtureRecipe =
    when (fixture) {
        OutputFixture.ATTRIBUTES,
        OutputFixture.OMITTED_CONTEXT,
        OutputFixture.COMMENTS,
        OutputFixture.BOUNDARIES,
        OutputFixture.CDATA,
        OutputFixture.PLAIN_ABC,
        OutputFixture.UNUSED_NAMESPACE -> directFixtureRecipe(fixture)
        OutputFixture.XML_ID,
        OutputFixture.XML_BASE_FRAMES,
        OutputFixture.LOCATIONS,
        OutputFixture.FOREIGN,
        OutputFixture.TINY_TEXT,
        OutputFixture.EMPTY -> contextFixtureRecipe(fixture)
        OutputFixture.DEEP_70 ->
            FixtureRecipe(
                xml =
                    "<r>" +
                        "<n>".repeat(OV_DEEP_FIXTURE_DEPTH) +
                        "</n>".repeat(OV_DEEP_FIXTURE_DEPTH) +
                        "</r>",
                expected =
                    "<r>" +
                        "<n>".repeat(OV_DEEP_FIXTURE_DEPTH) +
                        "</n>".repeat(OV_DEEP_FIXTURE_DEPTH) +
                        "</r>",
                path = List(OV_DEEP_FIXTURE_DEPTH) { 0 },
            )
    }

private fun directFixtureRecipe(fixture: OutputFixture): FixtureRecipe =
    when (fixture) {
        OutputFixture.ATTRIBUTES ->
            FixtureRecipe(
                xml = """<p xmlns:b="urn:b" xmlns:a="urn:a" z="&amp;" a:q="A" b:a="B" a:b="C"/>""",
                expected =
                    """<p xmlns:a="urn:a" xmlns:b="urn:b" z="&amp;" a:b="C" a:q="A" b:a="B"></p>""",
            )
        OutputFixture.OMITTED_CONTEXT ->
            FixtureRecipe(
                xml = """<r xml:lang="en"><skip xml:base="a/"><p a="v"/></skip></r>""",
                expected = """<r xml:lang="en"><p a="v" xml:base="a/" xml:lang="en"></p></r>""",
                path = listOf(0, 0),
            )
        OutputFixture.COMMENTS ->
            FixtureRecipe(xml = "<p>a<!--c-->b</p>", expected = "<p>a<!--c-->b</p>")
        OutputFixture.BOUNDARIES ->
            FixtureRecipe(xml = "<p>a<n/>b<?i d?>c</p>", expected = "<p>a<n></n>b<?i d?>c</p>")
        OutputFixture.CDATA ->
            FixtureRecipe(xml = "<p>a<![CDATA[b]]>c</p>", expected = OV_PLAIN_ABC_XML)
        OutputFixture.PLAIN_ABC ->
            FixtureRecipe(xml = OV_PLAIN_ABC_XML, expected = OV_PLAIN_ABC_XML)
        OutputFixture.UNUSED_NAMESPACE ->
            FixtureRecipe(xml = """<p xmlns:u="urn:unused">x</p>""", expected = "<p>x</p>")
        OutputFixture.XML_ID,
        OutputFixture.XML_BASE_FRAMES,
        OutputFixture.LOCATIONS,
        OutputFixture.FOREIGN,
        OutputFixture.TINY_TEXT,
        OutputFixture.EMPTY,
        OutputFixture.DEEP_70 -> error("Fixture does not belong to the direct-view recipe group.")
    }

private fun contextFixtureRecipe(fixture: OutputFixture): FixtureRecipe =
    when (fixture) {
        OutputFixture.XML_ID ->
            FixtureRecipe(
                xml = """<r xml:id="root" xml:lang="en"><p xml:id="payload"/></r>""",
                expected = """<r xml:id="root" xml:lang="en"><p xml:id="payload"></p></r>""",
                path = listOf(0),
            )
        OutputFixture.XML_BASE_FRAMES ->
            FixtureRecipe(
                xml = """<r xml:base="a/"><m xml:base="../b/"><p xml:base="c"/></m></r>""",
                expected = """<r xml:base="a/"><m xml:base="../b/"><p xml:base="c"></p></m></r>""",
                path = listOf(0, 0),
            )
        OutputFixture.LOCATIONS ->
            FixtureRecipe(
                xml = "<r><i/><p><n/></p></r>",
                expected = "<r><i></i><p><n></n></p></r>",
                path = listOf(1),
            )
        OutputFixture.FOREIGN ->
            FixtureRecipe(
                xml = """<r xml:lang="en"><p a="v">a<!--c--><?i d?>b</p></r>""",
                expected = """<r xml:lang="en"><p a="v">a<!--c--><?i d?>b</p></r>""",
                path = listOf(0),
            )
        OutputFixture.TINY_TEXT -> FixtureRecipe(xml = "<p>ab</p>", expected = "<p>ab</p>")
        OutputFixture.EMPTY -> FixtureRecipe(xml = "<p/>", expected = "<p></p>")
        OutputFixture.ATTRIBUTES,
        OutputFixture.OMITTED_CONTEXT,
        OutputFixture.COMMENTS,
        OutputFixture.BOUNDARIES,
        OutputFixture.CDATA,
        OutputFixture.PLAIN_ABC,
        OutputFixture.UNUSED_NAMESPACE,
        OutputFixture.DEEP_70 ->
            error("Fixture does not belong to the observed-context recipe group.")
    }

internal class OutputViewFixture(
    val snapshot: XmlSnapshot,
    val target: XmlNodeKey,
    val receipt: CanonicalProjectionReceipt,
    val canonicalBytes: ByteArray,
) {
    val projected: CanonicalProjectedElement = checkNotNull(receipt.root)

    fun reads(
        comments: XmlPayloadComments = XmlPayloadComments.EXCLUDE,
        limits: XmlSignatureReceiptLimits = XmlSignatureReceiptLimits(),
        worker: CoroutineDispatcher = Dispatchers.Default,
    ): PayloadReadContext =
        PayloadReadContext(
            snapshot = snapshot,
            worker = CoroutinePayloadReadWorker(worker),
            receiptLimits = limits,
            commentsPolicy = comments,
        )

    suspend fun view(
        comments: XmlPayloadComments = XmlPayloadComments.EXCLUDE,
        limits: XmlSignatureReceiptLimits = XmlSignatureReceiptLimits(),
        worker: CoroutineDispatcher = Dispatchers.Default,
        projection: CanonicalProjectedElement = projected,
    ): XmlPayloadElement {
        val reads = reads(comments = comments, limits = limits, worker = worker)
        return reads.read { work -> reads.element(projection, work) }
    }
}

internal fun outputFixture(fixture: OutputFixture): OutputViewFixture {
    val recipe = fixtureRecipe(fixture)
    val work = XmlSelectionWork(limits = XmlReferenceLimits(), checkpoint = {})
    val snapshot =
        XmlSnapshot.prepare(xml = recipe.xml, limits = XmlLimits(maxDepth = 80), work = work)
    val target = snapshot.elementAtPath(path = recipe.path, checkpoint = work.checkpoint)
    val builder = XmlNodeSelection.Builder(snapshot = snapshot, work = work)
    if (fixture == OutputFixture.OMITTED_CONTEXT) {
        builder.includeElementShell(snapshot.rootKey).includeSubtree(target)
    } else {
        builder.includeSubtree(snapshot.documentKey)
    }
    val collector =
        CanonicalProjectionCollector(
            snapshot = snapshot,
            target = target,
            budget =
                CanonicalProjectionBudget(
                    limits = CanonicalProjectionLimits(),
                    checkpoint = work.checkpoint,
                ),
        )
    val bytes =
        CanonicalSelectionWriter.write(
            selection = builder.build(targetKey = target),
            options =
                CanonicalSelectionOptions(
                    inclusiveVersion = CanonicalXmlVersion.XML_1_1,
                    isIncludingComments = true,
                    inclusiveNamespacePrefixes =
                        if (fixture == OutputFixture.UNUSED_NAMESPACE) emptySet() else null,
                    maxOutputBytes = 131_072,
                ),
            work = work,
            projection = collector,
        )
    check(bytes.contentEquals(recipe.expected.encodeToByteArray()))
    val receipt = collector.receipt()
    check(receipt.hasNode(target) && receipt.element(target) === receipt.root)
    return OutputViewFixture(
        snapshot = snapshot,
        target = target,
        receipt = receipt,
        canonicalBytes = bytes,
    )
}
