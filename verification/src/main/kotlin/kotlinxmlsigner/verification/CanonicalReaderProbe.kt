package kotlinxmlsigner.verification

import java.util.concurrent.CancellationException
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlCanonicalizer
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInputPreflight
import kotlinxmlsigner.internal.xml.XmlText
import kotlinxmlsigner.verification.octets.CanonicalApiCalls
import kotlinxmlsigner.verification.octets.CanonicalOctetProbe

private data class ReaderFailure(val xml: String, val reason: XmlRejection)

private const val OCTET_MATRIX_OBSERVATIONS = 2_560
private const val TYPED_CANONICAL_CALLS = 12

private data class ReaderBoundary(
    val xml: String,
    val exact: XmlLimits,
    val below: XmlLimits,
    val reason: XmlRejection,
)

/** Additional independent reader boundaries and cancellation controls as nonempty JSON rows. */
public fun runCanonicalReaderProbe(): String {
    val results = ReaderResults()
    val expected =
        runReaderFailures(results) +
            runReaderBoundaries(results) +
            runLimitConstructors(results) +
            runReaderCancellation(results) +
            runReaderCharacters(results)
    val additions = ReaderCoverageVectors.cases()
    for (addition in additions) {
        results.verify(addition)
    }
    check(results.rows.size == expected + additions.size && expected > 0)
    results.verify {
        runBlocking { check(CanonicalOctetProbe.run().size == OCTET_MATRIX_OBSERVATIONS) }
    }
    results.verify {
        runBlocking { check(CanonicalApiCalls.run() == TYPED_CANONICAL_CALLS) }
    }
    unsupportedOctetSignatures.forEach { signature ->
        results.verify {
            runBlocking {
                try {
                    XmlCanonicalizer().canonicalizeDocument(signature.hexToByteArray())
                    error("Expected unsupported XML wire signature rejection.")
                } catch (failure: XmlProcessingException) {
                    check(failure.reason == XmlRejection.MALFORMED_XML)
                }
            }
        }
    }
    return results.report()
}

private val unsupportedOctetSignatures =
    listOf(
        "0000fffe",
        "feff0000",
        "0000003c",
        "3c000000",
        "00003c00",
    )

private class ReaderResults {
    val rows: MutableList<Pair<String, String>> = mutableListOf()

    fun verify(operation: () -> Unit) {
        val id = "R" + (rows.size + 1).toString().padStart(length = 3, padChar = '0')
        val status =
            try {
                operation()
                "PASS"
            } catch (_: IllegalStateException) {
                "FAIL"
            } catch (_: XmlProcessingException) {
                "FAIL"
            }
        rows.add(id to status)
    }

    fun report(): String {
        val cases =
            rows.joinToString(",") { row ->
                """{"id":"${row.first}","status":"${row.second}"}"""
            }
        val isAllPassed = rows.isNotEmpty() && rows.all { row -> row.second == "PASS" }
        return """{"completed":true,"allPassed":$isAllPassed,"matrix":"canonical-reader-boundaries-v3","total":${rows.size},"cases":[$cases]}"""
    }
}

/** Independent host-only launcher; product operations remain suspending. */
internal object CanonicalReaderMain {
    @JvmStatic
    fun main(args: Array<String>) {
        check(args.isEmpty())
        val report = runCanonicalReaderProbe()
        System.out.println(report)
        check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
            "Additional reader controls failed."
        }
    }
}

internal fun expectReaderFailure(
    xml: String,
    reason: XmlRejection,
    limits: XmlLimits = XmlLimits(),
) {
    try {
        SecureXmlReader.read(xml, limits) {}
        error("Expected XML rejection.")
    } catch (failure: XmlProcessingException) {
        check(failure.reason == reason) { "Unexpected XML rejection category." }
        check(failure.cause == null && failure.suppressed.isEmpty())
        check(failure.message == "XML document rejected: ${reason.name}.")
    }
}

private fun declarationFailures(): List<ReaderFailure> =
    listOf(
        ReaderFailure("<?xml?><r/>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<?xml version='1.0' version='1.0'?><r/>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<?xml version='1.0' unknown='x'?><r/>", XmlRejection.MALFORMED_XML),
        ReaderFailure(
            "<?xml version='1.0' standalone='yes' encoding='UTF-8'?><r/>",
            XmlRejection.MALFORMED_XML,
        ),
        ReaderFailure("<?xml version='1.0' encoding='8bad'?><r/>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<?xml version='1.0' standalone='maybe'?><r/>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<?xml version='bad'?><r/>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<?xml version='1.0'encoding='UTF-8'?><r/>", XmlRejection.MALFORMED_XML),
        ReaderFailure(" <?xml version='1.0'?><r/>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<?p unfinished", XmlRejection.MALFORMED_XML),
    )

private fun structureFailures(): List<ReaderFailure> =
    listOf(
        ReaderFailure("<r a='SECRET_UNTERMINATED", XmlRejection.MALFORMED_XML),
        ReaderFailure("<SECRET_PARSER_MARKER></r>", XmlRejection.MALFORMED_XML),
        ReaderFailure("", XmlRejection.MALFORMED_XML),
        ReaderFailure("</r>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<r a=x/>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<r a='<x'/>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<r><!--unfinished", XmlRejection.MALFORMED_XML),
        ReaderFailure("<r><![CDATA[unfinished", XmlRejection.MALFORMED_XML),
        ReaderFailure("<r>&amp</r>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<r>&#;</r>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<r>&#xG;</r>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<r>&#999999999999999999999;</r>", XmlRejection.INVALID_CHARACTER),
        ReaderFailure("<r>\uDC00</r>", XmlRejection.INVALID_CHARACTER),
        ReaderFailure("<r>\uD800x</r>", XmlRejection.INVALID_CHARACTER),
        ReaderFailure("<r>\uFFFF</r>", XmlRejection.INVALID_CHARACTER),
        ReaderFailure("<r>]]></r>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<?p:q data?><r/>", XmlRejection.MALFORMED_XML),
    )

private fun namespaceFailures(): List<ReaderFailure> =
    listOf(
        ReaderFailure("<r xmlns:xmlns='urn:x'/>", XmlRejection.INVALID_NAMESPACE),
        ReaderFailure("<xmlns:r/>", XmlRejection.INVALID_NAMESPACE),
        ReaderFailure(
            "<r xmlns='http://www.w3.org/XML/1998/namespace'/>",
            XmlRejection.INVALID_NAMESPACE,
        ),
        ReaderFailure("<r xmlns='http://www.w3.org/2000/xmlns/'/>", XmlRejection.INVALID_NAMESPACE),
        ReaderFailure(
            "<r xmlns:p='http://www.w3.org/2000/xmlns/'/>",
            XmlRejection.INVALID_NAMESPACE,
        ),
        ReaderFailure("<r xmlns:p='urn:bad space'/>", XmlRejection.INVALID_NAMESPACE),
        ReaderFailure("<r p:a='x'/>", XmlRejection.INVALID_NAMESPACE),
        ReaderFailure("<r xmlns:p=''/>", XmlRejection.INVALID_NAMESPACE),
        ReaderFailure("<:r/>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<r:/>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<a:b:c/>", XmlRejection.MALFORMED_XML),
        ReaderFailure("<r xmlns='' xmlns=''/>", XmlRejection.DUPLICATE_ATTRIBUTE),
    )

private fun runReaderFailures(results: ReaderResults): Int {
    val failures = declarationFailures() + structureFailures() + namespaceFailures()
    check(failures.isNotEmpty())
    for (case in failures) {
        results.verify { expectReaderFailure(case.xml, case.reason) }
    }
    return failures.size
}

private val readerBoundaries: List<ReaderBoundary> =
    listOf(
        ReaderBoundary(
            xml = "<r/>",
            exact = XmlLimits(maxInputBytes = 4),
            below = XmlLimits(maxInputBytes = 3),
            reason = XmlRejection.INPUT_LIMIT,
        ),
        ReaderBoundary(
            xml = "<r>é</r>",
            exact = XmlLimits(maxInputBytes = 9),
            below = XmlLimits(maxInputBytes = 8),
            reason = XmlRejection.INPUT_LIMIT,
        ),
        ReaderBoundary(
            xml = "<r>根</r>",
            exact = XmlLimits(maxInputBytes = 10),
            below = XmlLimits(maxInputBytes = 9),
            reason = XmlRejection.INPUT_LIMIT,
        ),
        ReaderBoundary(
            xml = "<r>😀</r>",
            exact = XmlLimits(maxInputBytes = 11),
            below = XmlLimits(maxInputBytes = 10),
            reason = XmlRejection.INPUT_LIMIT,
        ),
        ReaderBoundary(
            xml = "<r><s/></r>",
            exact = XmlLimits(maxDepth = 2),
            below = XmlLimits(maxDepth = 1),
            reason = XmlRejection.DEPTH_LIMIT,
        ),
        ReaderBoundary(
            xml = "<r>x</r>",
            exact = XmlLimits(maxNodes = 2),
            below = XmlLimits(maxNodes = 1),
            reason = XmlRejection.NODE_LIMIT,
        ),
        ReaderBoundary(
            xml = "<r a='x'/>",
            exact = XmlLimits(maxAttributesPerElement = 1),
            below = XmlLimits(maxAttributesPerElement = 0),
            reason = XmlRejection.ATTRIBUTE_LIMIT,
        ),
        ReaderBoundary(
            xml = "<r xmlns='urn:x'/>",
            exact = XmlLimits(maxNamespacesPerElement = 1),
            below = XmlLimits(maxNamespacesPerElement = 0),
            reason = XmlRejection.NAMESPACE_LIMIT,
        ),
        ReaderBoundary(
            xml = "<r>😀</r>",
            exact = XmlLimits(maxTextCharacters = 2),
            below = XmlLimits(maxTextCharacters = 1),
            reason = XmlRejection.TEXT_LIMIT,
        ),
        ReaderBoundary(
            xml = " <!--x--><?p y?><r xmlns='urn:x' a='z'>t</r>",
            exact = XmlLimits(maxTextCharacters = 11),
            below = XmlLimits(maxTextCharacters = 10),
            reason = XmlRejection.TEXT_LIMIT,
        ),
    )

private fun runReaderBoundaries(results: ReaderResults): Int {
    val boundaries = readerBoundaries
    for (case in boundaries) {
        results.verify {
            check(SecureXmlReader.read(case.xml, case.exact) {}.children.isNotEmpty())
        }
        results.verify { expectReaderFailure(case.xml, case.reason, case.below) }
    }
    return boundaries.size * 2
}

private fun runLimitConstructors(results: ReaderResults): Int {
    val constructors =
        listOf(
            { XmlLimits(maxInputBytes = -1) },
            { XmlLimits(maxOutputBytes = -1) },
            { XmlLimits(maxDepth = -1) },
            { XmlLimits(maxNodes = -1) },
            { XmlLimits(maxAttributesPerElement = -1) },
            { XmlLimits(maxNamespacesPerElement = -1) },
            { XmlLimits(maxTextCharacters = -1) },
        )
    for (constructor in constructors) {
        results.verify {
            var isRejected = false
            try {
                constructor()
            } catch (_: IllegalArgumentException) {
                isRejected = true
            }
            check(isRejected) { "Negative resource limit was accepted." }
        }
    }
    results.verify {
        check(
            XmlLimits(
                    maxInputBytes = 0,
                    maxOutputBytes = 0,
                    maxDepth = 0,
                    maxNodes = 0,
                    maxAttributesPerElement = 0,
                    maxNamespacesPerElement = 0,
                    maxTextCharacters = 0,
                )
                .maxDepth == 0,
        )
    }
    return constructors.size + 1
}

private fun runReaderCancellation(results: ReaderResults): Int {
    val xml = "<r a='value'>" + "x".repeat(4096) + "</r>"
    var checkpoints = 0
    SecureXmlReader.read(xml, XmlLimits()) { checkpoints++ }
    check(checkpoints > 2)
    val stops = listOf(1, checkpoints / 2, checkpoints)
    for (stop in stops) {
        results.verify {
            val expected = CancellationException("Synthetic reader cancellation.")
            var observed = 0
            try {
                SecureXmlReader.read(xml, XmlLimits()) {
                    observed++
                    if (observed == stop) throw expected
                }
                error("Cancellation did not propagate.")
            } catch (actual: CancellationException) {
                check(actual === expected)
            }
        }
    }
    val repetitions = 8
    repeat(repetitions) {
        results.verify { expectReaderFailure("<r></s>", XmlRejection.MALFORMED_XML) }
        results.verify { check(SecureXmlReader.read("<r/>", XmlLimits()) {}.children.size == 1) }
    }
    results.verify { ReaderCheckpointControls.supplementary() }
    results.verify { ReaderCheckpointControls.linePairs() }
    return stops.size + repetitions * 2 + 2
}

private fun runReaderCharacters(results: ReaderResults): Int {
    val names =
        listOf("_", "é", "\u037F", "\u200C", "\u2070", "\u2C00", "\u3001", "\uF900", "\uFDF0")
    for (name in names) {
        results.verify {
            val doc = SecureXmlReader.read("<$name/>", XmlLimits()) {}
            check((doc.children.single() as XmlElement).name.localName == name)
        }
    }
    results.verify {
        val doc = SecureXmlReader.read("\uFEFF<r>\r\na\rb😀&#xD;</r>", XmlLimits()) {}
        val element = doc.children.single() as XmlElement
        check(
            element.children.filterIsInstance<XmlText>().joinToString("") { text -> text.value } ==
                "\na\nb😀\r",
        )
    }
    return names.size + 1
}

private object ReaderCheckpointControls {
    fun supplementary() {
        val expected = CancellationException("Unicode scan checkpoint.")
        val xml = "<r>" + "😀".repeat(2048) + "</r>"
        var callbacks = 0
        val cancellationCheckpoint = 3
        try {
            XmlInputPreflight.prepare(xml, XmlLimits(maxInputBytes = 4096)) {
                callbacks++
                if (callbacks == cancellationCheckpoint) throw expected
            }
            error("Unicode scan missed cancellation.")
        } catch (actual: CancellationException) {
            check(actual === expected)
        }
    }

    fun linePairs() {
        val xml = "<r>" + "\r\n".repeat(2048) + "</r>"
        var rawCallbacks = 0
        try {
            XmlInputPreflight.prepare(xml, XmlLimits(maxInputBytes = xml.length - 1)) {
                rawCallbacks++
            }
            error("Expected raw input boundary.")
        } catch (actual: XmlProcessingException) {
            check(actual.reason == XmlRejection.INPUT_LIMIT)
        }
        val expected = CancellationException("Line normalization checkpoint.")
        val stop = rawCallbacks + 5
        var callbacks = 0
        try {
            XmlInputPreflight.prepare(xml, XmlLimits(maxDepth = 0)) {
                callbacks++
                if (callbacks == stop) throw expected
            }
            error("Line normalization missed cancellation.")
        } catch (actual: CancellationException) {
            check(actual === expected)
        }
    }
}
