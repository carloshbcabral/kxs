package kotlinxmlsigner.verification

import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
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

private const val SUBTREE_CASE_COUNT: Int = 48
private const val SIMPLE_SOURCE: String = "<a><l/></a>"
private const val LEAF_OUTPUT: String = "<l></l>"
private const val NAMESPACE_SOURCE: String = "<a xmlns:p='urn:p'><p:l/></a>"
private const val NAMESPACE_OUTPUT: String = """<p:l xmlns:p="urn:p"></p:l>"""
private const val OVERRIDDEN_PREFIX_OUTPUT: String =
    """<p:l xmlns:p="urn:p" xmlns:q="urn:new"></p:l>"""
private const val DEFAULT_NAMESPACE_OUTPUT: String = """<p:l xmlns="urn:d" xmlns:p="urn:p"></p:l>"""
private const val SMALL_INPUT_BYTES: Int = 15
private const val SMALL_TEXT_UNITS: Int = 6
private const val SUPPLEMENTARY_PREFIX: String = "\uD800\uDC00"
private const val BMP_PREFIX: String = "\uF900"
private const val VECTOR_ARGUMENT: String = "--vectors"

private enum class SubtreeMode(val token: String) {
    INCLUSIVE("inclusive"),
    EXCLUSIVE("exclusive"),
}

private data class SubtreeInput(
    val xml: String,
    val path: List<Int> = listOf(0),
    val isIncludingComments: Boolean = false,
    val prefixes: Set<String> = emptySet(),
    val limits: XmlLimits = XmlLimits(),
)

private data class SubtreeVector(
    val id: String,
    val input: SubtreeInput,
    val inclusive: String,
    val exclusive: String,
)

private data class SubtreeFailure(
    val id: String,
    val input: SubtreeInput,
    val reason: XmlRejection,
)

private data class SubtreeResult(val id: String, val status: String)

/**
 * Standalone paired-algorithm corpus and exact positive-vector export for an independent oracle.
 */
internal object CanonicalSubtreeProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        if (arguments.isEmpty()) {
            val report = runCanonicalSubtreeProbe()
            System.out.println(report)
            check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
                "Canonical subtree corpus failed."
            }
        } else {
            require(arguments.contentEquals(arrayOf(VECTOR_ARGUMENT))) {
                "The subtree probe accepts only the vector export option."
            }
            System.out.println(exportVectors())
        }
    }

    private fun exportVectors(): String {
        val encoder = Base64.getEncoder()
        return SubtreeVectors.documents()
            .flatMap { vector ->
                SubtreeMode.entries.map { mode ->
                    val expected =
                        if (mode == SubtreeMode.INCLUSIVE) vector.inclusive else vector.exclusive
                    val prefixes =
                        vector.input.prefixes.joinToString(",") {
                            encoder.encodeToString(it.encodeToByteArray())
                        }
                    listOf(
                            vector.id,
                            encoder.encodeToString(vector.input.xml.encodeToByteArray()),
                            encoder.encodeToString(expected.encodeToByteArray()),
                            vector.input.isIncludingComments.toString(),
                            prefixes,
                            vector.input.path.joinToString(","),
                            mode.token,
                        )
                        .joinToString("\t")
                }
            }
            .joinToString("\n")
    }
}

private object SubtreeVectors {
    fun documents(): List<SubtreeVector> =
        (namespaceVectors() +
                defaultVectors() +
                inheritedVectors() +
                identityVectors() +
                descendantVectors() +
                rootVectors())
            .sortedBy { it.id }

    private fun namespaceVectors(): List<SubtreeVector> =
        listOf(
            SubtreeVector(
                id = "T001",
                input = SubtreeInput(xml = "<a xmlns:p='urn:p'><l/></a>"),
                inclusive = """<l xmlns:p="urn:p"></l>""",
                exclusive = LEAF_OUTPUT,
            ),
            SubtreeVector(
                id = "T002",
                input = SubtreeInput(xml = NAMESPACE_SOURCE),
                inclusive = NAMESPACE_OUTPUT,
                exclusive = NAMESPACE_OUTPUT,
            ),
            SubtreeVector(
                id = "T012",
                input =
                    SubtreeInput(
                        xml = "<a xmlns:p='urn:p' xmlns:q='urn:old'><p:l xmlns:q='urn:new'/></a>",
                    ),
                inclusive = OVERRIDDEN_PREFIX_OUTPUT,
                exclusive = NAMESPACE_OUTPUT,
            ),
            SubtreeVector(
                id = "T013",
                input =
                    SubtreeInput(
                        xml = "<a xmlns:p='urn:p' xmlns:q='urn:old'><p:l xmlns:q='urn:new'/></a>",
                        prefixes = setOf("q", "absent"),
                    ),
                inclusive = OVERRIDDEN_PREFIX_OUTPUT,
                exclusive = OVERRIDDEN_PREFIX_OUTPUT,
            ),
        )

    private fun defaultVectors(): List<SubtreeVector> =
        listOf(
            SubtreeVector(
                id = "T014",
                input = SubtreeInput(xml = "<a xmlns='urn:d' xmlns:p='urn:p'><p:l/></a>"),
                inclusive = DEFAULT_NAMESPACE_OUTPUT,
                exclusive = NAMESPACE_OUTPUT,
            ),
            SubtreeVector(
                id = "T015",
                input =
                    SubtreeInput(
                        xml = "<a xmlns='urn:d' xmlns:p='urn:p'><p:l/></a>",
                        prefixes = setOf("#default"),
                    ),
                inclusive = DEFAULT_NAMESPACE_OUTPUT,
                exclusive = DEFAULT_NAMESPACE_OUTPUT,
            ),
            SubtreeVector(
                id = "T016",
                input =
                    SubtreeInput(
                        xml = "<a xmlns='urn:d' xmlns:p='urn:p'><b xmlns=''><l/></b></a>",
                        path = listOf(0, 0),
                    ),
                inclusive = """<l xmlns:p="urn:p"></l>""",
                exclusive = LEAF_OUTPUT,
            ),
        )

    private fun inheritedVectors(): List<SubtreeVector> =
        listOf(
            SubtreeVector(
                id = "T003",
                input = SubtreeInput(xml = "<a xml:lang='en'><l/></a>"),
                inclusive = """<l xml:lang="en"></l>""",
                exclusive = LEAF_OUTPUT,
            ),
            SubtreeVector(
                id = "T004",
                input =
                    SubtreeInput(
                        xml = "<a xml:lang='en'><b xml:lang='pt'><l/></b></a>",
                        path = listOf(0, 0),
                    ),
                inclusive = """<l xml:lang="pt"></l>""",
                exclusive = LEAF_OUTPUT,
            ),
            SubtreeVector(
                id = "T005",
                input =
                    SubtreeInput(
                        xml = "<a xml:lang='en'><b xml:lang='pt'><l xml:lang='es'/></b></a>",
                        path = listOf(0, 0),
                    ),
                inclusive = """<l xml:lang="es"></l>""",
                exclusive = """<l xml:lang="es"></l>""",
            ),
            SubtreeVector(
                id = "T006",
                input = SubtreeInput(xml = "<a xml:space='preserve'><l/></a>"),
                inclusive = """<l xml:space="preserve"></l>""",
                exclusive = LEAF_OUTPUT,
            ),
        )

    private fun identityVectors(): List<SubtreeVector> =
        listOf(
            SubtreeVector(
                id = "T007",
                input =
                    SubtreeInput(
                        xml =
                            "<a xml:base='https://example.invalid/root/'><b xml:base='../next/'><l/></b></a>",
                        path = listOf(0, 0),
                    ),
                inclusive = """<l xml:base="../next/"></l>""",
                exclusive = LEAF_OUTPUT,
            ),
            SubtreeVector(
                id = "T008",
                input =
                    SubtreeInput(
                        xml =
                            "<a xml:base='https://example.invalid/root/' xml:id='owner'><b xml:base='../next/'><l xml:base='leaf' xml:id='chosen'/></b></a>",
                        path = listOf(0, 0),
                    ),
                inclusive = """<l xml:base="leaf" xml:id="chosen"></l>""",
                exclusive = """<l xml:base="leaf" xml:id="chosen"></l>""",
            ),
            SubtreeVector(
                id = "T009",
                input = SubtreeInput(xml = "<a xml:id='owner'><l/></a>"),
                inclusive = """<l xml:id="owner"></l>""",
                exclusive = LEAF_OUTPUT,
            ),
            SubtreeVector(
                id = "T011",
                input = SubtreeInput(xml = "<a xml:custom='v' ordinary='not-inherited'><l/></a>"),
                inclusive = """<l xml:custom="v"></l>""",
                exclusive = LEAF_OUTPUT,
            ),
        )

    private fun descendantVectors(): List<SubtreeVector> =
        listOf(
            SubtreeVector(
                id = "T017",
                input = SubtreeInput(xml = "<a xmlns:p='urn:p'><s><p:x/><p:y/></s></a>"),
                inclusive = """<s xmlns:p="urn:p"><p:x></p:x><p:y></p:y></s>""",
                exclusive = """<s><p:x xmlns:p="urn:p"></p:x><p:y xmlns:p="urn:p"></p:y></s>""",
            ),
            SubtreeVector(
                id = "T018",
                input =
                    SubtreeInput(
                        xml = "<a>before<!--ignore--><?i ignore?><x/><l a='1'/>after</a>",
                        path = listOf(1),
                    ),
                inclusive = """<l a="1"></l>""",
                exclusive = """<l a="1"></l>""",
            ),
            SubtreeVector(
                id = "T019",
                input = SubtreeInput(xml = "<a><!--outside--><l>x<!--inside--><?i y?>z</l></a>"),
                inclusive = "<l>x<?i y?>z</l>",
                exclusive = "<l>x<?i y?>z</l>",
            ),
            SubtreeVector(
                id = "T020",
                input =
                    SubtreeInput(
                        xml = "<a><!--outside--><l>x<!--inside--><?i y?>z</l></a>",
                        isIncludingComments = true,
                    ),
                inclusive = "<l>x<!--inside--><?i y?>z</l>",
                exclusive = "<l>x<!--inside--><?i y?>z</l>",
            ),
        )

    private fun rootVectors(): List<SubtreeVector> =
        listOf(
            SubtreeVector(
                id = "T010",
                input =
                    SubtreeInput(
                        xml =
                            "<a xmlns:$SUPPLEMENTARY_PREFIX='urn:s' xmlns:$BMP_PREFIX='urn:b'><l $SUPPLEMENTARY_PREFIX:n='s' $BMP_PREFIX:n='b'>é😀&#xD;</l></a>",
                    ),
                inclusive =
                    """<l xmlns:$BMP_PREFIX="urn:b" xmlns:$SUPPLEMENTARY_PREFIX="urn:s" $BMP_PREFIX:n="b" $SUPPLEMENTARY_PREFIX:n="s">é😀&#xD;</l>""",
                exclusive =
                    """<l xmlns:$BMP_PREFIX="urn:b" xmlns:$SUPPLEMENTARY_PREFIX="urn:s" $BMP_PREFIX:n="b" $SUPPLEMENTARY_PREFIX:n="s">é😀&#xD;</l>""",
            ),
            SubtreeVector(
                id = "T021",
                input =
                    SubtreeInput(
                        xml = "<?pre outside?><a><!--inside--><l/></a><?post outside?>",
                        path = emptyList(),
                        isIncludingComments = true,
                    ),
                inclusive = "<a><!--inside--><l></l></a>",
                exclusive = "<a><!--inside--><l></l></a>",
            ),
            SubtreeVector(
                id = "T022",
                input =
                    SubtreeInput(
                        xml =
                            "<a xmlns:z='urn:z' xml:lang='en' xml:base='../a' xml:id='owner'><l a='1' z:n='2' xml:space='preserve'/></a>",
                    ),
                inclusive =
                    """<l xmlns:z="urn:z" a="1" xml:base="../a" xml:id="owner" xml:lang="en" xml:space="preserve" z:n="2"></l>""",
                exclusive = """<l xmlns:z="urn:z" a="1" xml:space="preserve" z:n="2"></l>""",
            ),
        )
}

private object SubtreeFailures {
    fun documents(): List<SubtreeFailure> =
        pathFailures() + syntaxFailures() + documentBudgetFailures() + outputBudgetFailures()

    private fun pathFailures(): List<SubtreeFailure> =
        listOf(
            SubtreeFailure(
                "T023",
                SubtreeInput(xml = SIMPLE_SOURCE, path = listOf(-1)),
                XmlRejection.INVALID_ELEMENT_PATH,
            ),
            SubtreeFailure(
                "T024",
                SubtreeInput(xml = "<a><b><l/></b></a>", path = listOf(0, -1)),
                XmlRejection.INVALID_ELEMENT_PATH,
            ),
            SubtreeFailure(
                "T025",
                SubtreeInput(xml = SIMPLE_SOURCE, path = listOf(2)),
                XmlRejection.ELEMENT_NOT_FOUND,
            ),
            SubtreeFailure(
                "T026",
                SubtreeInput(xml = SIMPLE_SOURCE, path = listOf(0, 0)),
                XmlRejection.ELEMENT_NOT_FOUND,
            ),
            SubtreeFailure(
                "T027",
                SubtreeInput(xml = SIMPLE_SOURCE, path = listOf(Int.MAX_VALUE)),
                XmlRejection.ELEMENT_NOT_FOUND,
            ),
        )

    private fun syntaxFailures(): List<SubtreeFailure> =
        listOf(
            SubtreeFailure(
                "T028",
                SubtreeInput(
                    xml = "<!DOCTYPE a SYSTEM 'https://invalid.example/no-network'><a><l/></a>",
                    path = listOf(-1),
                ),
                XmlRejection.DTD_FORBIDDEN,
            ),
            SubtreeFailure(
                "T029",
                SubtreeInput(xml = "<a><l/><bad></a>"),
                XmlRejection.MALFORMED_XML,
            ),
            SubtreeFailure(
                "T030",
                SubtreeInput(xml = "<a><l/><bad xmlns:q='relative'/></a>"),
                XmlRejection.INVALID_NAMESPACE,
            ),
            SubtreeFailure(
                "T031",
                SubtreeInput(xml = "<a><l/><bad xmlns:xml='urn:wrong'/></a>"),
                XmlRejection.INVALID_NAMESPACE,
            ),
            SubtreeFailure(
                "T032",
                SubtreeInput(xml = "<a><l/><bad x='1' x='2'/></a>"),
                XmlRejection.DUPLICATE_ATTRIBUTE,
            ),
            SubtreeFailure(
                "T033",
                SubtreeInput(xml = "<?xml version='1.1'?><a><l/></a>"),
                XmlRejection.UNSUPPORTED_XML_VERSION,
            ),
        )

    private fun documentBudgetFailures(): List<SubtreeFailure> =
        listOf(
            SubtreeFailure(
                "T034",
                SubtreeInput(
                    xml = "<a><l/><bad>outside</bad></a>",
                    limits = XmlLimits(maxInputBytes = SMALL_INPUT_BYTES),
                ),
                XmlRejection.INPUT_LIMIT,
            ),
            SubtreeFailure(
                "T035",
                SubtreeInput(
                    xml = "<a><l/><bad><nested/></bad></a>",
                    limits = XmlLimits(maxDepth = 2),
                ),
                XmlRejection.DEPTH_LIMIT,
            ),
            SubtreeFailure(
                "T036",
                SubtreeInput(xml = "<a><l/><bad/></a>", limits = XmlLimits(maxNodes = 2)),
                XmlRejection.NODE_LIMIT,
            ),
            SubtreeFailure(
                "T037",
                SubtreeInput(
                    xml = "<a><l/><bad>outside</bad></a>",
                    limits = XmlLimits(maxTextCharacters = SMALL_TEXT_UNITS),
                ),
                XmlRejection.TEXT_LIMIT,
            ),
        )

    private fun outputBudgetFailures(): List<SubtreeFailure> =
        listOf(
            SubtreeFailure(
                "T038",
                SubtreeInput(
                    xml = "<a><l/><bad x='1' y='2'/></a>",
                    limits = XmlLimits(maxAttributesPerElement = 1),
                ),
                XmlRejection.ATTRIBUTE_LIMIT,
            ),
            SubtreeFailure(
                "T039",
                SubtreeInput(
                    xml = "<a><l/><bad xmlns:p='urn:p' xmlns:q='urn:q'/></a>",
                    limits = XmlLimits(maxNamespacesPerElement = 1),
                ),
                XmlRejection.NAMESPACE_LIMIT,
            ),
            SubtreeFailure(
                "T040",
                SubtreeInput(
                    xml = NAMESPACE_SOURCE,
                    limits = XmlLimits(maxOutputBytes = NAMESPACE_OUTPUT.length - 1),
                ),
                XmlRejection.OUTPUT_LIMIT,
            ),
        )
}

private suspend fun XmlCanonicalizer.readSubtree(
    mode: SubtreeMode,
    input: SubtreeInput,
): ByteArray =
    when (mode) {
        SubtreeMode.INCLUSIVE ->
            canonicalizeElement(
                xml = input.xml,
                elementPath = input.path,
                includeComments = input.isIncludingComments,
            )
        SubtreeMode.EXCLUSIVE ->
            canonicalizeExclusiveElement(
                xml = input.xml,
                elementPath = input.path,
                includeComments = input.isIncludingComments,
                inclusiveNamespacePrefixes = input.prefixes,
            )
    }

private suspend fun evaluateSubtree(vector: SubtreeVector): Unit {
    val results =
        SubtreeMode.entries.map { mode ->
            subtreeResult(mode.token) {
                val expected =
                    if (mode == SubtreeMode.INCLUSIVE) vector.inclusive else vector.exclusive
                val actual =
                    XmlCanonicalizer(limits = vector.input.limits).readSubtree(mode, vector.input)
                check(actual.contentEquals(expected.encodeToByteArray())) {
                    "Canonical subtree bytes differ."
                }
            }
        }
    check(results.all { it.status == "PASS" }) { "Paired subtree bytes differ." }
}

private suspend fun rejectSubtree(vector: SubtreeFailure): Unit {
    val results =
        SubtreeMode.entries.map { mode ->
            subtreeResult(mode.token) { requireSubtreeFailure(mode, vector) }
        }
    check(results.all { it.status == "PASS" }) { "Paired subtree rejection differs." }
}

private suspend fun requireSubtreeFailure(mode: SubtreeMode, vector: SubtreeFailure): Unit {
    try {
        XmlCanonicalizer(limits = vector.input.limits).readSubtree(mode, vector.input)
    } catch (failure: XmlProcessingException) {
        check(failure.reason == vector.reason) { "Unexpected subtree rejection category." }
        check(failure.message == "XML document rejected: ${vector.reason.name}.")
        check(failure.cause == null && failure.suppressed.isEmpty()) {
            "Subtree rejection exposed nested diagnostics."
        }
        return
    }
    error("Expected canonical subtree rejection.")
}

private suspend fun subtreeResult(id: String, operation: suspend () -> Unit): SubtreeResult {
    val status =
        try {
            operation()
            "PASS"
        } catch (failure: CancellationException) {
            throw failure
        } catch (_: Exception) {
            "FAIL"
        }
    return SubtreeResult(id, status)
}

private class SubtreeDispatcher(
    private val delegate: CoroutineDispatcher = Dispatchers.Default,
) : CoroutineDispatcher() {
    val calls: AtomicInteger = AtomicInteger()

    override fun dispatch(context: CoroutineContext, block: Runnable): Unit {
        calls.incrementAndGet()
        delegate.dispatch(context, block)
    }
}

private class CallbackPath(private val selected: () -> Unit) : AbstractList<Int>() {
    override val size: Int = 1

    override fun get(index: Int): Int {
        check(index == 0)
        selected()
        return 0
    }
}

private object SubtreeOperations {
    suspend fun rows(): List<SubtreeResult> {
        val operations =
            listOf<Pair<String, suspend () -> Unit>>(
                "T041" to { ownership() },
                "T042" to { isolation() },
                "T043" to { preCanceled(SubtreeMode.INCLUSIVE) },
                "T044" to { preCanceled(SubtreeMode.EXCLUSIVE) },
                "T045" to { worker(SubtreeMode.INCLUSIVE) },
                "T046" to { worker(SubtreeMode.EXCLUSIVE) },
                "T047" to { midCanceled() },
                "T048" to { exactBoundary() },
            )
        return operations.map { (id, operation) -> subtreeResult(id, operation) }
    }

    private suspend fun ownership() {
        val canonicalizer = XmlCanonicalizer()
        val input = SubtreeInput(xml = SIMPLE_SOURCE)
        for (mode in SubtreeMode.entries) {
            val first = canonicalizer.readSubtree(mode, input)
            first[0] = 0
            check(canonicalizer.readSubtree(mode, input).decodeToString() == LEAF_OUTPUT) {
                "Subtree result storage leaked between operations."
            }
        }
    }

    private suspend fun isolation(): Unit = coroutineScope {
        val canonicalizer = XmlCanonicalizer()
        val xml = "<a xmlns:p='urn:p' xmlns:u='urn:u' xml:lang='en'><p:x/><p:y/></a>"
        val inclusive = async {
            canonicalizer.readSubtree(SubtreeMode.INCLUSIVE, SubtreeInput(xml))
        }
        val exclusive = async {
            canonicalizer.readSubtree(
                SubtreeMode.EXCLUSIVE,
                SubtreeInput(xml = xml, path = listOf(1)),
            )
        }
        check(
            inclusive.await().decodeToString() ==
                """<p:x xmlns:p="urn:p" xmlns:u="urn:u" xml:lang="en"></p:x>""",
        )
        check(exclusive.await().decodeToString() == """<p:y xmlns:p="urn:p"></p:y>""") {
            "Subtree selection or namespace state leaked between operations."
        }
    }

    private suspend fun preCanceled(mode: SubtreeMode): Unit = coroutineScope {
        val canceled = Job().apply { cancel() }
        val operation = async {
            withContext(canceled) {
                XmlCanonicalizer().readSubtree(mode, SubtreeInput(SIMPLE_SOURCE))
            }
        }
        operation.join()
        check(operation.isCancelled) { "Subtree cancellation was not propagated." }
    }

    private suspend fun worker(mode: SubtreeMode) {
        val dispatcher = SubtreeDispatcher()
        val output =
            XmlCanonicalizer(workerDispatcher = dispatcher)
                .readSubtree(mode, SubtreeInput(SIMPLE_SOURCE))
        check(output.decodeToString() == LEAF_OUTPUT)
        check(dispatcher.calls.get() > 0) { "Subtree operation did not use the supplied worker." }
    }

    private suspend fun midCanceled(): Unit = coroutineScope {
        for (mode in SubtreeMode.entries) {
            val hasSelection = AtomicBoolean()
            val hasOutput = AtomicBoolean()
            val operation = async {
                val operationJob = currentCoroutineContext().job
                val path = CallbackPath {
                    hasSelection.set(true)
                    operationJob.cancel()
                }
                XmlCanonicalizer().readSubtree(mode, SubtreeInput(xml = SIMPLE_SOURCE, path = path))
                hasOutput.set(true)
            }
            operation.join()
            check(hasSelection.get()) { "Subtree cancellation did not reach actual selection." }
            check(operation.isCancelled && !hasOutput.get()) {
                "In-flight subtree cancellation returned output or failed to propagate."
            }
        }
    }

    private suspend fun exactBoundary() {
        val input =
            SubtreeInput(
                xml = NAMESPACE_SOURCE,
                limits = XmlLimits(maxOutputBytes = NAMESPACE_OUTPUT.length),
            )
        for (mode in SubtreeMode.entries) {
            check(
                XmlCanonicalizer(limits = input.limits).readSubtree(mode, input).decodeToString() ==
                    NAMESPACE_OUTPUT,
            )
        }
    }
}

/**
 * Original paired inclusive/exclusive subtree vectors and strict full-document rejection controls.
 */
public suspend fun runCanonicalSubtreeProbe(): String {
    val results = mutableListOf<SubtreeResult>()
    for (vector in SubtreeVectors.documents()) {
        results.add(subtreeResult(vector.id) { evaluateSubtree(vector) })
    }
    for (vector in SubtreeFailures.documents()) {
        results.add(subtreeResult(vector.id) { rejectSubtree(vector) })
    }
    results.addAll(SubtreeOperations.rows())
    results.sortBy { it.id }
    check(results.size == SUBTREE_CASE_COUNT)
    val required =
        (1..SUBTREE_CASE_COUNT).map { "T" + it.toString().padStart(length = 3, padChar = '0') }
    check(results.map { it.id } == required) { "Incomplete or duplicated subtree corpus." }
    val rows = results.joinToString(",") { """{"id":"${it.id}","status":"${it.status}"}""" }
    val isAllPassed = results.all { it.status == "PASS" }
    return """{"completed":true,"allPassed":$isAllPassed,"matrix":"canonical-subtree-v1","scope":"paired whole-element inclusive/exclusive C14N1.0","cases":[$rows]}"""
}
