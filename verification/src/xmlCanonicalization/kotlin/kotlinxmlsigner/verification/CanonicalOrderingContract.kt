package kotlinxmlsigner.verification

import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinxmlsigner.XmlCanonicalizer
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

private const val BMP = "\uF900"
private const val SUPPLEMENTARY = "\uD800\uDC00"

private fun orderingVectors(): List<Pair<String, String>> {
    val s = SUPPLEMENTARY
    val b = BMP
    return listOf(
        "<r xmlns:$s='urn:supp' xmlns:$b='urn:bmp'/>" to
            """<r xmlns:$b="urn:bmp" xmlns:$s="urn:supp"></r>""",
        "<r xmlns:a='urn:$s' xmlns:b='urn:$b' a:z='a' b:z='b'/>" to
            """<r xmlns:a="urn:$s" xmlns:b="urn:$b" b:z="b" a:z="a"></r>""",
        "<r $s='s' $b='b'/>" to """<r $b="b" $s="s"></r>""",
        "<r xmlns:aa='urn:aa' xmlns:a='urn:a'/>" to """<r xmlns:a="urn:a" xmlns:aa="urn:aa"></r>""",
        "<r xmlns:aa='urn:aa' xmlns:a='urn:a' aa:x='long' a:x='short'/>" to
            """<r xmlns:a="urn:a" xmlns:aa="urn:aa" a:x="short" aa:x="long"></r>""",
        "<r $s$s='2' $s$b='1' $s='0'/>" to """<r $s="0" $s$b="1" $s$s="2"></r>""",
        "<r xmlns:$s$s='urn:z' xmlns:$s$b='urn:a'/>" to
            """<r xmlns:$s$b="urn:a" xmlns:$s$s="urn:z"></r>""",
        "<r xmlns:a='urn:$s$s' xmlns:b='urn:$s$b' a:a='2' b:z='1'/>" to
            """<r xmlns:a="urn:$s$s" xmlns:b="urn:$s$b" b:z="1" a:a="2"></r>""",
    )
}

private suspend fun verifyOutput(
    expected: ByteArray,
    render: suspend (XmlCanonicalizer) -> ByteArray,
) {
    val exact = XmlCanonicalizer(XmlLimits(maxOutputBytes = expected.size))
    check(render(exact).contentEquals(expected))
    val short = XmlCanonicalizer(XmlLimits(maxOutputBytes = expected.size - 1))
    try {
        render(short)
        error("Expected the output byte limit to reject the document.")
    } catch (failure: XmlProcessingException) {
        check(failure.reason == XmlRejection.OUTPUT_LIMIT)
    }
}

private suspend fun verifyCancellation(render: suspend () -> ByteArray) = coroutineScope {
    var propagated = false
    launch {
        cancel()
        try {
            render()
            error("A cancelled operation returned a document.")
        } catch (_: CancellationException) {
            propagated = true
        }
    }
        .join()
    check(propagated)
}

internal suspend fun checkCanonicalOrdering() {
    val vectors = orderingVectors()
    check(vectors.size == 8)
    for ((input, output) in vectors) {
        val expected = output.encodeToByteArray()
        val encoded = input.encodeToByteArray()
        verifyOutput(expected) { it.canonicalizeDocument(input) }
        verifyOutput(expected) { it.canonicalizeDocument(encoded) }
    }
    val canonicalizer = XmlCanonicalizer()
    val xml = vectors.last().first
    verifyCancellation { canonicalizer.canonicalizeDocument(xml) }
    verifyCancellation { canonicalizer.canonicalizeDocument(xml.encodeToByteArray()) }
}

public suspend fun main() {
    checkCanonicalOrdering()
    println("Canonical XML ordering checks passed.")
}
