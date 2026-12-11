package kotlinxmlsigner.verification

import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlCanonicalizer
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

private const val EMPTY_XML: String = "<r/>"
private const val EMPTY_CANONICAL: String = "<r></r>"
private const val DOCUMENT_CASE_COUNT: Int = 66
private const val ESCAPED_CONTENT: String = "<r>A&amp;B&lt;Z&gt;</r>"
private const val SUPPLEMENTARY_SCALAR: String = "\uD800\uDC00"
private const val HIGH_BMP_SCALAR: String = "\uE000"
private const val LINE_FEED: Char = '\n'
private const val CARRIAGE_RETURN: Char = '\r'
private const val TAB: Char = '\t'

private data class DocumentVector(
    val id: String,
    val xml: String,
    val expected: String,
    val isIncludingComments: Boolean = false,
)

private data class RejectionVector(
    val id: String,
    val xml: String,
    val expected: Set<XmlRejection>,
    val limits: XmlLimits = XmlLimits(),
)

private data class DocumentCaseResult(val id: String, val status: String)

private object DocumentVectors {
    fun documents(): List<DocumentVector> =
        contentVectors() +
            namespaceScopeVectors() +
            namespaceUnicodeVectors() +
            surroundingVectors()

    fun rejections(): List<RejectionVector> =
        declarationRejections() +
            documentSyntaxRejections() +
            byteBudgetRejections() +
            structureBudgetRejections()

    private fun contentVectors(): List<DocumentVector> =
        listOf(
            DocumentVector(id = "D01", xml = EMPTY_XML, expected = EMPTY_CANONICAL),
            DocumentVector(
                id = "D02",
                xml = """<?xml version="1.0"?><r />""",
                expected = EMPTY_CANONICAL,
            ),
            DocumentVector(
                id = "D03",
                xml = """<r z='2' a="1"/>""",
                expected = """<r a="1" z="2"></r>""",
            ),
            DocumentVector(
                id = "D04",
                xml = ESCAPED_CONTENT,
                expected = ESCAPED_CONTENT,
            ),
            DocumentVector(
                id = "D05",
                xml = "<r><![CDATA[A&B<Z>]]></r>",
                expected = ESCAPED_CONTENT,
            ),
            DocumentVector(
                id = "D06",
                xml = "<r a='&quot;&lt;&amp;&gt;&#x9;&#xA;&#xD;'/>",
                expected = """<r a="&quot;&lt;&amp;>&#x9;&#xA;&#xD;"></r>""",
            ),
            DocumentVector(
                id = "D07",
                xml = "<r>é😀&#xD;\t\n</r>",
                expected = "<r>é😀&#xD;\t\n</r>",
            ),
            DocumentVector(id = "D08", xml = "<r>a\r\nb\rc</r>", expected = "<r>a\nb\nc</r>"),
            DocumentVector(
                id = "D09",
                xml = """<r a='a${CARRIAGE_RETURN}${LINE_FEED}b${TAB}c${LINE_FEED}d'/>""",
                expected = """<r a="a b c d"></r>""",
            ),
            DocumentVector(id = "D10", xml = "<r>e\u0301</r>", expected = "<r>e\u0301</r>"),
            DocumentVector(id = "D11", xml = "\uFEFF<r/>", expected = EMPTY_CANONICAL),
            DocumentVector(
                id = "D12",
                xml = "<r>&#x1F600;&#65;&apos;&quot;</r>",
                expected = """<r>😀A'"</r>""",
            ),
        )

    private fun namespaceScopeVectors(): List<DocumentVector> =
        listOf(
            DocumentVector(
                id = "D13",
                xml = "<r xmlns='urn:r'><c/></r>",
                expected = """<r xmlns="urn:r"><c></c></r>""",
            ),
            DocumentVector(
                id = "D14",
                xml = "<r xmlns='urn:r'><c xmlns=''/></r>",
                expected = """<r xmlns="urn:r"><c xmlns=""></c></r>""",
            ),
            DocumentVector(
                id = "D15",
                xml = "<r xmlns=''><c xmlns=''/></r>",
                expected = "<r><c></c></r>",
            ),
            DocumentVector(
                id = "D16",
                xml = "<r xmlns:p='urn:p'><p:c xmlns:p='urn:p'/></r>",
                expected = """<r xmlns:p="urn:p"><p:c></p:c></r>""",
            ),
            DocumentVector(
                id = "D17",
                xml = "<r xmlns:p='urn:a'><p:c xmlns:p='urn:b'/><p:c/></r>",
                expected = """<r xmlns:p="urn:a"><p:c xmlns:p="urn:b"></p:c><p:c></p:c></r>""",
            ),
            DocumentVector(
                id = "D18",
                xml = "<r xmlns:z='urn:z' xmlns:a='urn:a' z:b='3' a:z='2' x='1'/>",
                expected = """<r xmlns:a="urn:a" xmlns:z="urn:z" x="1" a:z="2" z:b="3"></r>""",
            ),
            DocumentVector(
                id = "D19",
                xml = "<r xmlns:xml='http://www.w3.org/XML/1998/namespace' xml:lang='en'/>",
                expected = """<r xml:lang="en"></r>""",
            ),
            DocumentVector(
                id = "D20",
                xml = "<r xmlns:p='urn:unused'/>",
                expected = """<r xmlns:p="urn:unused"></r>""",
            ),
            DocumentVector(
                id = "D21",
                xml = "<r xmlns='urn:r' a='1'/>",
                expected = """<r xmlns="urn:r" a="1"></r>""",
            ),
        )

    private fun namespaceUnicodeVectors(): List<DocumentVector> =
        listOf(
            DocumentVector(
                id = "D22",
                xml = "<é:根 xmlns:é='urn:unicode' é:属性='値'/>",
                expected = """<é:根 xmlns:é="urn:unicode" é:属性="値"></é:根>""",
            ),
            DocumentVector(
                id = "D23",
                xml = "<r xmlns:z='urn:\uD800\uDC00' xmlns:a='urn:\uE000' z:x='2' a:x='1'/>",
                expected =
                    """<r xmlns:a="urn:$HIGH_BMP_SCALAR" xmlns:z="urn:$SUPPLEMENTARY_SCALAR" a:x="1" z:x="2"></r>""",
            ),
            DocumentVector(
                id = "D24",
                xml = "<\uD800\uDC00/>",
                expected = "<\uD800\uDC00></\uD800\uDC00>",
            ),
        )

    private fun surroundingVectors(): List<DocumentVector> =
        listOf(
            DocumentVector(
                id = "D25",
                xml = """ ${LINE_FEED}<?a x?>${LINE_FEED}<r/> ${LINE_FEED}<?b y?> """,
                expected = "<?a x?>\n<r></r>\n<?b y?>",
            ),
            DocumentVector(
                id = "D26",
                xml = "<!--before--><r><!--inside--></r><!--after-->",
                expected = EMPTY_CANONICAL,
            ),
            DocumentVector(
                id = "D27",
                xml = "<!--before--><r><!--inside--></r><!--after-->",
                expected = "<!--before-->\n<r><!--inside--></r>\n<!--after-->",
                isIncludingComments = true,
            ),
            DocumentVector(
                id = "D28",
                xml = "<?a?><r><?b?></r><?c?>",
                expected = "<?a?>\n<r><?b?></r>\n<?c?>",
            ),
            DocumentVector(
                id = "D29",
                xml = "<r><!--literal &amp; and &#xD;--><?a &amp;?></r>",
                expected = "<r><!--literal &amp; and &#xD;--><?a &amp;?></r>",
                isIncludingComments = true,
            ),
            DocumentVector(
                id = "D30",
                xml = "<r><!--literal <!DOCTYPE ignored>--><![CDATA[<!DOCTYPE literal>]]></r>",
                expected = "<r>&lt;!DOCTYPE literal&gt;</r>",
            ),
            DocumentVector(
                id = "D31",
                xml =
                    "<r xmlns:xi='http://www.w3.org/2001/XInclude'><xi:include href='https://invalid.example/no-network'/></r>",
                expected =
                    """<r xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="https://invalid.example/no-network"></xi:include></r>""",
            ),
            DocumentVector(
                id = "D32",
                xml = "<r a='&apos;'>a<![CDATA[b]]>c</r>",
                expected = """<r a="'">abc</r>""",
            ),
            DocumentVector(
                id = "D33",
                xml =
                    """<?a${TAB} ${LINE_FEED} data?><r><?b${TAB} ${LINE_FEED} value $TAB?><?c $TAB?></r>""",
                expected = "<?a data?>\n<r><?b value \t?><?c?></r>",
            ),
        )

    private fun declarationRejections(): List<RejectionVector> =
        listOf(
            RejectionVector(
                id = "N01",
                xml = "<?xml version='1.1'?><r/>",
                expected = setOf(XmlRejection.UNSUPPORTED_XML_VERSION),
            ),
            RejectionVector(
                id = "N02",
                xml = "<!DOCTYPE r [<!ENTITY e 'secret'>]><r>&e;</r>",
                expected = setOf(XmlRejection.DTD_FORBIDDEN),
            ),
            RejectionVector(
                id = "N03",
                xml = "<!DOCTYPE r SYSTEM 'https://invalid.example/no-network'><r/>",
                expected = setOf(XmlRejection.DTD_FORBIDDEN),
            ),
            RejectionVector(
                id = "N04",
                xml = "<r>&unknown;</r>",
                expected = setOf(XmlRejection.UNRESOLVED_ENTITY, XmlRejection.MALFORMED_XML),
            ),
            RejectionVector(
                id = "N05",
                xml = "<r a='1' a='2'/>",
                expected = setOf(XmlRejection.DUPLICATE_ATTRIBUTE),
            ),
            RejectionVector(
                id = "N06",
                xml = "<r xmlns:a='urn:x' xmlns:b='urn:x' a:x='1' b:x='2'/>",
                expected = setOf(XmlRejection.DUPLICATE_ATTRIBUTE),
            ),
            RejectionVector(
                id = "N07",
                xml = "<r xmlns:p='urn:a' xmlns:p='urn:b'/>",
                expected = setOf(XmlRejection.INVALID_NAMESPACE, XmlRejection.DUPLICATE_ATTRIBUTE),
            ),
            RejectionVector(
                id = "N08",
                xml = "<p:r/>",
                expected = setOf(XmlRejection.INVALID_NAMESPACE, XmlRejection.MALFORMED_XML),
            ),
            RejectionVector(
                id = "N09",
                xml = "<r xmlns:xml='urn:wrong'/>",
                expected = setOf(XmlRejection.INVALID_NAMESPACE),
            ),
            RejectionVector(
                id = "N10",
                xml = "<r xmlns:p='relative/path'/>",
                expected = setOf(XmlRejection.INVALID_NAMESPACE),
            ),
        )

    private fun documentSyntaxRejections(): List<RejectionVector> =
        listOf(
            RejectionVector(
                id = "N11",
                xml = "<r/><s/>",
                expected = setOf(XmlRejection.MALFORMED_XML),
            ),
            RejectionVector(
                id = "N12",
                xml = "outside<r/>",
                expected = setOf(XmlRejection.MALFORMED_XML),
            ),
            RejectionVector(
                id = "N13",
                xml = "<r/>outside",
                expected = setOf(XmlRejection.MALFORMED_XML),
            ),
            RejectionVector(
                id = "N14",
                xml = "<r><c></r>",
                expected = setOf(XmlRejection.MALFORMED_XML),
            ),
            RejectionVector(
                id = "N15",
                xml = "<r a='1'b='2'/>",
                expected = setOf(XmlRejection.MALFORMED_XML),
            ),
            RejectionVector(
                id = "N16",
                xml = "<r>\u0000</r>",
                expected = setOf(XmlRejection.INVALID_CHARACTER, XmlRejection.MALFORMED_XML),
            ),
            RejectionVector(
                id = "N17",
                xml = "<r>\uD800</r>",
                expected = setOf(XmlRejection.INVALID_CHARACTER),
            ),
            RejectionVector(
                id = "N18",
                xml = "<r>&#0;</r>",
                expected = setOf(XmlRejection.INVALID_CHARACTER, XmlRejection.MALFORMED_XML),
            ),
            RejectionVector(
                id = "N19",
                xml = "<1bad/>",
                expected = setOf(XmlRejection.MALFORMED_XML),
            ),
            RejectionVector(
                id = "N20",
                xml = "<r><!--bad--comment--></r>",
                expected = setOf(XmlRejection.MALFORMED_XML),
            ),
        )

    private fun byteBudgetRejections(): List<RejectionVector> =
        listOf(
            RejectionVector(
                id = "N21",
                xml = EMPTY_XML,
                expected = setOf(XmlRejection.INPUT_LIMIT),
                limits = XmlLimits(maxInputBytes = 3),
            ),
            RejectionVector(
                id = "N22",
                xml = "<r>é</r>",
                expected = setOf(XmlRejection.INPUT_LIMIT),
                limits = XmlLimits(maxInputBytes = 8),
            ),
            RejectionVector(
                id = "N23",
                xml = EMPTY_XML,
                expected = setOf(XmlRejection.OUTPUT_LIMIT),
                limits = XmlLimits(maxOutputBytes = 6),
            ),
        )

    private fun structureBudgetRejections(): List<RejectionVector> =
        listOf(
            RejectionVector(
                id = "N24",
                xml = "<r><c/></r>",
                expected = setOf(XmlRejection.DEPTH_LIMIT),
                limits = XmlLimits(maxDepth = 1),
            ),
            RejectionVector(
                id = "N25",
                xml = "<r><c/></r>",
                expected = setOf(XmlRejection.NODE_LIMIT),
                limits = XmlLimits(maxNodes = 1),
            ),
            RejectionVector(
                id = "N26",
                xml = "<r a='1' b='2'/>",
                expected = setOf(XmlRejection.ATTRIBUTE_LIMIT),
                limits = XmlLimits(maxAttributesPerElement = 1),
            ),
            RejectionVector(
                id = "N27",
                xml = "<r xmlns:a='urn:a' xmlns:b='urn:b'/>",
                expected = setOf(XmlRejection.NAMESPACE_LIMIT),
                limits = XmlLimits(maxNamespacesPerElement = 1),
            ),
            RejectionVector(
                id = "N28",
                xml = "<r>abcd</r>",
                expected = setOf(XmlRejection.TEXT_LIMIT),
                limits = XmlLimits(maxTextCharacters = 3),
            ),
            RejectionVector(
                id = "N29",
                xml = EMPTY_XML,
                expected = setOf(XmlRejection.DEPTH_LIMIT),
                limits = XmlLimits(maxDepth = 0),
            ),
            RejectionVector(
                id = "N30",
                xml = EMPTY_XML,
                expected = setOf(XmlRejection.NODE_LIMIT),
                limits = XmlLimits(maxNodes = 0),
            ),
        )
}

private suspend fun assertRejection(vector: RejectionVector): Unit {
    try {
        XmlCanonicalizer(limits = vector.limits).canonicalizeDocument(vector.xml)
    } catch (failure: XmlProcessingException) {
        check(failure.reason in vector.expected) {
            "Unexpected rejection category for ${vector.id}."
        }
        check(failure.cause == null) { "Input parser diagnostics were exposed as a cause." }
        check(!failure.message.orEmpty().contains(vector.xml)) {
            "Input content leaked in diagnostics."
        }
        return
    }
    error("Expected XML rejection for ${vector.id}.")
}

private suspend fun ownershipAndCancellation(): List<String> = coroutineScope {
    val canonicalizer = XmlCanonicalizer()
    val first = canonicalizer.canonicalizeDocument(EMPTY_XML)
    first[0] = 0
    check(
        canonicalizer
            .canonicalizeDocument(EMPTY_XML)
            .contentEquals(EMPTY_CANONICAL.encodeToByteArray()),
    )
    val canceled = Job().apply { cancel() }
    val operation = async {
        withContext(canceled) { canonicalizer.canonicalizeDocument(EMPTY_XML) }
    }
    operation.join()
    check(operation.isCancelled) { "Cancellation was not propagated." }
    listOf("L01", "L02")
}

private class TrackingDispatcher(private val delegate: CoroutineDispatcher = Dispatchers.Default) :
    CoroutineDispatcher() {
    var calls: Int = 0
        private set

    override fun dispatch(context: CoroutineContext, block: Runnable): Unit {
        calls += 1
        delegate.dispatch(context, block)
    }
}

private suspend fun injectedExecution(): Unit {
    val dispatcher = TrackingDispatcher()
    val bytes = XmlCanonicalizer(workerDispatcher = dispatcher).canonicalizeDocument(EMPTY_XML)
    check(bytes.contentEquals(EMPTY_CANONICAL.encodeToByteArray()))
    check(dispatcher.calls > 0) { "Injected worker dispatcher was not used." }
}

private suspend fun evaluateDocument(
    canonicalizer: XmlCanonicalizer,
    vector: DocumentVector,
): DocumentCaseResult {
    val status =
        try {
            val actual =
                canonicalizer.canonicalizeDocument(
                    vector.xml,
                    includeComments = vector.isIncludingComments,
                )
            if (actual.contentEquals(vector.expected.encodeToByteArray())) "PASS" else "FAIL"
        } catch (failure: XmlProcessingException) {
            if (failure.reason == XmlRejection.UNSUPPORTED_XML_NAME) "UNSUPPORTED" else "FAIL"
        } catch (failure: CancellationException) {
            throw failure
        } catch (_: Exception) {
            "FAIL"
        }
    return DocumentCaseResult(id = vector.id, status = status)
}

private suspend fun evaluateRejection(vector: RejectionVector): DocumentCaseResult {
    val status =
        try {
            assertRejection(vector)
            "PASS"
        } catch (failure: CancellationException) {
            throw failure
        } catch (_: Exception) {
            "FAIL"
        }
    return DocumentCaseResult(id = vector.id, status = status)
}

/** Original byte-exact whole-document contract vectors shared by host and Android consumers. */
public suspend fun runCanonicalDocumentProbe(): String {
    val results = mutableListOf<DocumentCaseResult>()
    val canonicalizer = XmlCanonicalizer()
    for (vector in DocumentVectors.documents()) {
        results.add(evaluateDocument(canonicalizer, vector))
    }
    for (vector in DocumentVectors.rejections()) {
        results.add(evaluateRejection(vector))
    }
    results.addAll(ownershipAndCancellation().map { DocumentCaseResult(id = it, status = "PASS") })
    injectedExecution()
    results.add(DocumentCaseResult(id = "L03", status = "PASS"))
    check(
        results.size == DOCUMENT_CASE_COUNT &&
            results.map { it.id }.distinct().size == DOCUMENT_CASE_COUNT,
    ) {
        "Incomplete canonical document corpus."
    }
    val rows = results.joinToString(",") { """{"id":"${it.id}","status":"${it.status}"}""" }
    val isAllPassed = results.all { it.status == "PASS" }
    return """{"completed":true,"allPassed":$isAllPassed,"matrix":"canonical-document-v2","scope":"whole-document C14N1.0 only","cases":[$rows]}"""
}
