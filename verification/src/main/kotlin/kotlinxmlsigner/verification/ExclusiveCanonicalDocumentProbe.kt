package kotlinxmlsigner.verification

import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlCanonicalizer
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

private const val EXCLUSIVE_CASE_COUNT: Int = 45
private const val EMPTY_EXCLUSIVE: String = "<r></r>"
private const val EMPTY_EXCLUSIVE_INPUT: String = "<r/>"
private const val INCLUDED_PREFIX: String = "p"
private const val DEFAULT_PREFIX: String = "#default"
private const val SUPPLEMENTARY_PREFIX: String = "\uD800\uDC00"
private const val HIGH_BMP_PREFIX: String = "\uF900"
private const val VECTOR_ARGUMENT: String = "--vectors"

private data class ExclusiveVector(
    val id: String,
    val xml: String,
    val expected: String,
    val prefixes: Set<String> = emptySet(),
    val isIncludingComments: Boolean = false,
    val limits: XmlLimits = XmlLimits(),
)

private data class ExclusiveRejection(
    val id: String,
    val xml: String,
    val reason: XmlRejection,
    val limits: XmlLimits = XmlLimits(),
)

private data class ExclusiveResult(val id: String, val status: String)

/** Standalone entry point; the suspending probe is also reusable in Android consumers. */
internal object ExclusiveCanonicalDocumentProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        if (arguments.isEmpty()) {
            val report = runExclusiveDocumentProbe()
            System.out.println(report)
            check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
                "Exclusive document corpus failed."
            }
        } else {
            require(arguments.contentEquals(arrayOf(VECTOR_ARGUMENT))) {
                "The exclusive document probe accepts only the vector export option."
            }
            System.out.println(exportVectors())
        }
    }

    private fun exportVectors(): String {
        val encoder = Base64.getEncoder()
        return ExclusiveVectors.documents().joinToString("\n") { vector ->
            val prefixValues =
                vector.prefixes.joinToString(",") { prefix ->
                    encoder.encodeToString(prefix.encodeToByteArray())
                }
            listOf(
                    vector.id,
                    encoder.encodeToString(vector.xml.encodeToByteArray()),
                    encoder.encodeToString(vector.expected.encodeToByteArray()),
                    vector.isIncludingComments.toString(),
                    prefixValues,
                )
                .joinToString("\t")
        }
    }
}

private object ExclusiveVectors {
    fun documents(): List<ExclusiveVector> =
        visibleVectors() +
            scopeVectors() +
            inclusiveVectors() +
            commentVectors() +
            characterVectors() +
            deferredScopeVectors()

    fun rejections(): List<ExclusiveRejection> =
        listOf(
            ExclusiveRejection(
                id = "E029",
                xml = EMPTY_EXCLUSIVE_INPUT,
                reason = XmlRejection.OUTPUT_LIMIT,
                limits = XmlLimits(maxOutputBytes = 6),
            ),
            ExclusiveRejection(
                id = "E030",
                xml = "<r xmlns:unused='relative/path'/>",
                reason = XmlRejection.INVALID_NAMESPACE,
            ),
            ExclusiveRejection(
                id = "E031",
                xml = "<r xmlns:xml='urn:wrong'/>",
                reason = XmlRejection.INVALID_NAMESPACE,
            ),
            ExclusiveRejection(
                id = "E032",
                xml = "<!DOCTYPE r SYSTEM 'https://invalid.example/no-network'><r/>",
                reason = XmlRejection.DTD_FORBIDDEN,
            ),
            ExclusiveRejection(
                id = "E033",
                xml = "<r a='1' a='2'/>",
                reason = XmlRejection.DUPLICATE_ATTRIBUTE,
            ),
            ExclusiveRejection(
                id = "E034",
                xml = "<r xmlns:a='urn:a' xmlns:b='urn:b'/>",
                reason = XmlRejection.NAMESPACE_LIMIT,
                limits = XmlLimits(maxNamespacesPerElement = 1),
            ),
            ExclusiveRejection(
                id = "E035",
                xml = "<r><c/></r>",
                reason = XmlRejection.DEPTH_LIMIT,
                limits = XmlLimits(maxDepth = 1),
            ),
            ExclusiveRejection(
                id = "E036",
                xml = "<?xml version='1.1'?><r/>",
                reason = XmlRejection.UNSUPPORTED_XML_VERSION,
            ),
        )

    private fun visibleVectors(): List<ExclusiveVector> =
        listOf(
            ExclusiveVector(
                id = "E001",
                xml = "<r xmlns:p='urn:unused'/>",
                expected = EMPTY_EXCLUSIVE,
            ),
            ExclusiveVector(
                id = "E002",
                xml = "<r xmlns:p='urn:p'><p:c/></r>",
                expected = """<r><p:c xmlns:p="urn:p"></p:c></r>""",
            ),
            ExclusiveVector(
                id = "E003",
                xml = "<r xmlns:p='urn:p'><p:a/><p:b/></r>",
                expected = """<r><p:a xmlns:p="urn:p"></p:a><p:b xmlns:p="urn:p"></p:b></r>""",
            ),
            ExclusiveVector(
                id = "E004",
                xml = "<p:r xmlns:p='urn:p' xmlns:q='urn:unused'/>",
                expected = """<p:r xmlns:p="urn:p"></p:r>""",
            ),
            ExclusiveVector(
                id = "E005",
                xml = "<r xmlns:p='urn:p' p:a='v'/>",
                expected = """<r xmlns:p="urn:p" p:a="v"></r>""",
            ),
            ExclusiveVector(
                id = "E006",
                xml = "<r xmlns:xml='http://www.w3.org/XML/1998/namespace' xml:lang='en'/>",
                expected = """<r xml:lang="en"></r>""",
            ),
            ExclusiveVector(
                id = "E007",
                xml = "<r xmlns:p='urn:p' type='p:Thing'/>",
                expected = """<r type="p:Thing"></r>""",
            ),
            ExclusiveVector(
                id = "E008",
                xml = "<r xmlns:p='urn:p' type='p:Thing'/>",
                expected = """<r xmlns:p="urn:p" type="p:Thing"></r>""",
                prefixes = setOf(INCLUDED_PREFIX),
            ),
        )

    private fun scopeVectors(): List<ExclusiveVector> =
        listOf(
            ExclusiveVector(
                id = "E009",
                xml = "<r xmlns='urn:r'><c xmlns=''/><d/></r>",
                expected = """<r xmlns="urn:r"><c xmlns=""></c><d></d></r>""",
            ),
            ExclusiveVector(
                id = "E010",
                xml = "<p:r xmlns:p='urn:p' xmlns='urn:def'><c/></p:r>",
                expected = """<p:r xmlns:p="urn:p"><c xmlns="urn:def"></c></p:r>""",
            ),
            ExclusiveVector(
                id = "E011",
                xml = "<p:r xmlns:p='urn:a'><p:c xmlns:p='urn:b'/><p:d/></p:r>",
                expected = """<p:r xmlns:p="urn:a"><p:c xmlns:p="urn:b"></p:c><p:d></p:d></p:r>""",
            ),
            ExclusiveVector(
                id = "E012",
                xml = "<r><c xmlns:p='urn:p'><d><p:e/></d></c></r>",
                expected = """<r><c><d><p:e xmlns:p="urn:p"></p:e></d></c></r>""",
            ),
            ExclusiveVector(
                id = "E013",
                xml = "<r xmlns:z='urn:z' xmlns:a='urn:a' z:b='3' a:z='2' x='1'/>",
                expected = """<r xmlns:a="urn:a" xmlns:z="urn:z" x="1" a:z="2" z:b="3"></r>""",
            ),
            ExclusiveVector(
                id = "E014",
                xml = "<r xmlns:a='urn:x' xmlns:b='urn:x'><b:c/></r>",
                expected = """<r><b:c xmlns:b="urn:x"></b:c></r>""",
            ),
        )

    private fun inclusiveVectors(): List<ExclusiveVector> =
        listOf(
            ExclusiveVector(
                id = "E015",
                xml = "<r xmlns:p='urn:p'><c/></r>",
                expected = """<r xmlns:p="urn:p"><c></c></r>""",
                prefixes = setOf(INCLUDED_PREFIX),
            ),
            ExclusiveVector(
                id = "E016",
                xml = "<r xmlns:p='urn:a'><c xmlns:p='urn:b'/><d/></r>",
                expected = """<r xmlns:p="urn:a"><c xmlns:p="urn:b"></c><d></d></r>""",
                prefixes = setOf(INCLUDED_PREFIX),
            ),
            ExclusiveVector(
                id = "E017",
                xml = "<p:r xmlns:p='urn:p' xmlns='urn:def'><p:c xmlns=''/><p:d/></p:r>",
                expected =
                    """<p:r xmlns="urn:def" xmlns:p="urn:p"><p:c xmlns=""></p:c><p:d></p:d></p:r>""",
                prefixes = setOf(DEFAULT_PREFIX),
            ),
            ExclusiveVector(
                id = "E018",
                xml = EMPTY_EXCLUSIVE_INPUT,
                expected = EMPTY_EXCLUSIVE,
                prefixes = setOf("unbound", "never-declared"),
            ),
            ExclusiveVector(
                id = "E019",
                xml = "<p:r xmlns:p='urn:p' xmlns='urn:def'/>",
                expected = """<p:r xmlns:p="urn:p"></p:r>""",
                prefixes = setOf("", "xml"),
            ),
        )

    private fun commentVectors(): List<ExclusiveVector> =
        listOf(
            ExclusiveVector(
                id = "E020",
                xml = "<!--before--><?a x?><r><!--inside--></r><?b y?><!--after-->",
                expected =
                    """
                    <!--before-->
                    <?a x?>
                    <r><!--inside--></r>
                    <?b y?>
                    <!--after-->
                    """
                        .trimIndent(),
                isIncludingComments = true,
            ),
            ExclusiveVector(
                id = "E021",
                xml = "<!--before--><?a x?><r><!--inside--></r><?b y?><!--after-->",
                expected = "<?a x?>\n<r></r>\n<?b y?>",
            ),
        )

    private fun characterVectors(): List<ExclusiveVector> =
        listOf(
            ExclusiveVector(
                id = "E022",
                xml = "<r a='&quot;&lt;&amp;&gt;&#x9;&#xA;&#xD;'>é😀&amp;&lt;&gt;&#xD;\t\n</r>",
                expected =
                    """<r a="&quot;&lt;&amp;>&#x9;&#xA;&#xD;">""" + "é😀&amp;&lt;&gt;&#xD;\t\n</r>",
            ),
            ExclusiveVector(
                id = "E023",
                xml = "<$SUPPLEMENTARY_PREFIX:r xmlns:$SUPPLEMENTARY_PREFIX='urn:s' />",
                expected =
                    """<$SUPPLEMENTARY_PREFIX:r xmlns:$SUPPLEMENTARY_PREFIX="urn:s"></$SUPPLEMENTARY_PREFIX:r>""",
            ),
            ExclusiveVector(
                id = "E024",
                xml = "<r xmlns:$SUPPLEMENTARY_PREFIX='urn:s' xmlns:$HIGH_BMP_PREFIX='urn:b'/>",
                expected =
                    """<r xmlns:$HIGH_BMP_PREFIX="urn:b" xmlns:$SUPPLEMENTARY_PREFIX="urn:s"></r>""",
                prefixes = setOf(SUPPLEMENTARY_PREFIX, HIGH_BMP_PREFIX),
            ),
            ExclusiveVector(
                id = "E025",
                xml = "<r xmlns='urn:r' xmlns:p='urn:p' xmlns:q='urn:unused' p:a='1'/>",
                expected = """<r xmlns="urn:r" xmlns:p="urn:p" p:a="1"></r>""",
            ),
            ExclusiveVector(
                id = "E026",
                xml = "<r xml:lang='en' xml:space='preserve'><c/></r>",
                expected = """<r xml:lang="en" xml:space="preserve"><c></c></r>""",
            ),
            ExclusiveVector(
                id = "E027",
                xml = "<p:r xmlns:p='urn:p'><p:c xmlns:p='urn:p'/></p:r>",
                expected = """<p:r xmlns:p="urn:p"><p:c></p:c></p:r>""",
            ),
            ExclusiveVector(
                id = "E028",
                xml = EMPTY_EXCLUSIVE_INPUT,
                expected = EMPTY_EXCLUSIVE,
                limits = XmlLimits(maxOutputBytes = 7),
            ),
        )

    private fun deferredScopeVectors(): List<ExclusiveVector> =
        listOf(
            ExclusiveVector(
                id = "E041",
                xml = "<r xmlns='urn:d' xmlns:p='urn:p'><p:a xmlns=''><b/></p:a><c/></r>",
                expected =
                    """<r xmlns="urn:d"><p:a xmlns:p="urn:p"><b xmlns=""></b></p:a><c></c></r>""",
            ),
            ExclusiveVector(
                id = "E042",
                xml = "<p:r xmlns:p='urn:old'><x xmlns:p='urn:new'><p:y/></x><p:z/></p:r>",
                expected =
                    """<p:r xmlns:p="urn:old"><x><p:y xmlns:p="urn:new"></p:y></x><p:z></p:z></p:r>""",
            ),
            ExclusiveVector(
                id = "E043",
                xml = "<r><a xmlns:p='urn:p'/><b/></r>",
                expected = """<r><a xmlns:p="urn:p"></a><b></b></r>""",
                prefixes = setOf(INCLUDED_PREFIX),
            ),
        )
}

private suspend fun evaluateExclusive(vector: ExclusiveVector): ExclusiveResult {
    val status =
        try {
            val actual =
                XmlCanonicalizer(limits = vector.limits)
                    .canonicalizeExclusiveDocument(
                        xml = vector.xml,
                        includeComments = vector.isIncludingComments,
                        inclusiveNamespacePrefixes = vector.prefixes,
                    )
            if (actual.contentEquals(vector.expected.encodeToByteArray())) "PASS" else "FAIL"
        } catch (failure: CancellationException) {
            throw failure
        } catch (_: Exception) {
            "FAIL"
        }
    return ExclusiveResult(vector.id, status)
}

private suspend fun requireExclusiveRejection(vector: ExclusiveRejection): Unit {
    try {
        XmlCanonicalizer(limits = vector.limits).canonicalizeExclusiveDocument(vector.xml)
    } catch (failure: XmlProcessingException) {
        check(failure.reason == vector.reason) { "Unexpected exclusive rejection category." }
        check(failure.message == "XML document rejected: ${vector.reason.name}.")
        check(failure.cause == null && failure.suppressed.isEmpty()) {
            "Exclusive rejection exposed nested diagnostics."
        }
        return
    }
    error("Expected exclusive XML rejection.")
}

private suspend fun evaluateExclusiveFailure(vector: ExclusiveRejection): ExclusiveResult {
    val status =
        try {
            requireExclusiveRejection(vector)
            "PASS"
        } catch (failure: CancellationException) {
            throw failure
        } catch (_: Exception) {
            "FAIL"
        }
    return ExclusiveResult(vector.id, status)
}

private class ExclusiveDispatcher(
    private val delegate: CoroutineDispatcher = Dispatchers.Default,
) : CoroutineDispatcher() {
    var calls: Int = 0
        private set

    override fun dispatch(context: CoroutineContext, block: Runnable): Unit {
        calls += 1
        delegate.dispatch(context, block)
    }
}

private suspend fun exclusiveCancellation(): Unit = coroutineScope {
    val canceled = Job().apply { cancel() }
    val operation = async {
        withContext(canceled) {
            XmlCanonicalizer().canonicalizeExclusiveDocument(EMPTY_EXCLUSIVE_INPUT)
        }
    }
    operation.join()
    check(operation.isCancelled) { "Exclusive cancellation was not propagated." }
}

private suspend fun exclusiveWorker(): Unit {
    val dispatcher = ExclusiveDispatcher()
    val actual =
        XmlCanonicalizer(workerDispatcher = dispatcher)
            .canonicalizeExclusiveDocument(EMPTY_EXCLUSIVE_INPUT)
    check(actual.contentEquals(EMPTY_EXCLUSIVE.encodeToByteArray()))
    check(dispatcher.calls > 0) { "Exclusive operation did not use the supplied worker." }
}

private suspend fun exclusiveOwnership(): Unit {
    val canonicalizer = XmlCanonicalizer()
    val first = canonicalizer.canonicalizeExclusiveDocument(EMPTY_EXCLUSIVE_INPUT)
    first[0] = 0
    val second = canonicalizer.canonicalizeExclusiveDocument(EMPTY_EXCLUSIVE_INPUT)
    check(second.contentEquals(EMPTY_EXCLUSIVE.encodeToByteArray())) {
        "Exclusive result storage leaked between operations."
    }
}

private suspend fun exclusiveIsolation(): Unit = coroutineScope {
    val canonicalizer = XmlCanonicalizer()
    val xml = "<r xmlns:p='urn:p'/>"
    val included = async {
        canonicalizer.canonicalizeExclusiveDocument(
            xml = xml,
            inclusiveNamespacePrefixes = setOf(INCLUDED_PREFIX),
        )
    }
    val excluded = async { canonicalizer.canonicalizeExclusiveDocument(xml) }
    check(included.await().decodeToString() == """<r xmlns:p="urn:p"></r>""")
    check(excluded.await().decodeToString() == EMPTY_EXCLUSIVE) {
        "Exclusive namespace state leaked between operations."
    }
}

private class LookupOnlyPrefixes(private val lookup: (String) -> Boolean) : AbstractSet<String>() {
    override val size: Int = 1

    override fun contains(element: String): Boolean = lookup(element)

    override fun iterator(): Iterator<String> =
        error("Exclusive prefix selection must not enumerate caller tokens.")
}

private suspend fun exclusiveMembership(): Unit {
    val hasLookup = AtomicBoolean()
    val prefixes = LookupOnlyPrefixes { prefix ->
        if (prefix == INCLUDED_PREFIX) hasLookup.set(true)
        prefix == INCLUDED_PREFIX
    }
    val actual =
        XmlCanonicalizer()
            .canonicalizeExclusiveDocument(
                xml = "<r xmlns:p='urn:p'/>",
                inclusiveNamespacePrefixes = prefixes,
            )
    check(hasLookup.get()) { "Exclusive prefix membership was not inspected." }
    check(actual.decodeToString() == """<r xmlns:p="urn:p"></r>""")
}

private suspend fun exclusiveMidCancellation(): Unit = coroutineScope {
    val hasLookup = AtomicBoolean()
    val hasOutput = AtomicBoolean()
    val operation = async {
        val operationJob = currentCoroutineContext().job
        val prefixes = LookupOnlyPrefixes { prefix ->
            if (prefix == INCLUDED_PREFIX) {
                hasLookup.set(true)
                operationJob.cancel()
            }
            prefix == INCLUDED_PREFIX
        }
        XmlCanonicalizer()
            .canonicalizeExclusiveDocument(
                xml = "<r xmlns:p='urn:p'><c/></r>",
                inclusiveNamespacePrefixes = prefixes,
            )
        hasOutput.set(true)
    }
    operation.join()
    check(hasLookup.get()) { "Exclusive cancellation did not reach actual prefix processing." }
    check(operation.isCancelled) { "Exclusive in-flight cancellation was not propagated." }
    check(!hasOutput.get()) { "Exclusive in-flight cancellation returned an output." }
}

private suspend fun exclusiveLifecycle(): List<ExclusiveResult> {
    val operations =
        listOf<Pair<String, suspend () -> Unit>>(
            "E037" to ::exclusiveCancellation,
            "E038" to ::exclusiveWorker,
            "E039" to ::exclusiveOwnership,
            "E040" to ::exclusiveIsolation,
            "E044" to ::exclusiveMembership,
            "E045" to ::exclusiveMidCancellation,
        )
    return operations.map { (id, operation) ->
        val status =
            try {
                operation()
                "PASS"
            } catch (failure: CancellationException) {
                throw failure
            } catch (_: Exception) {
                "FAIL"
            }
        ExclusiveResult(id, status)
    }
}

/** Original byte-exact and negative whole-document Exclusive C14N 1.0 vectors. */
public suspend fun runExclusiveDocumentProbe(): String {
    val results = mutableListOf<ExclusiveResult>()
    for (vector in ExclusiveVectors.documents()) {
        results.add(evaluateExclusive(vector))
    }
    for (vector in ExclusiveVectors.rejections()) {
        results.add(evaluateExclusiveFailure(vector))
    }
    results.addAll(exclusiveLifecycle())
    results.sortBy { it.id }
    check(results.size == EXCLUSIVE_CASE_COUNT)
    val requiredIds =
        (1..EXCLUSIVE_CASE_COUNT).map { "E" + it.toString().padStart(length = 3, padChar = '0') }
    check(results.map { it.id } == requiredIds) { "Incomplete exclusive document corpus." }
    val rows = results.joinToString(",") { """{"id":"${it.id}","status":"${it.status}"}""" }
    val isAllPassed = results.all { it.status == "PASS" }
    return """{"completed":true,"allPassed":$isAllPassed,"matrix":"exclusive-document-v2","scope":"whole-document Exclusive C14N1.0 only","cases":[$rows]}"""
}
