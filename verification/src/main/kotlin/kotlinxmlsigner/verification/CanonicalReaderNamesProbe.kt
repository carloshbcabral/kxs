package kotlinxmlsigner.verification

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlCanonicalizer
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

private const val SUPPLEMENTARY_ELEMENT_XML: String = "<\uD800\uDC00/>"

private data class NameContract(
    val id: String,
    val xml: String,
    val expected: String?,
    val rejection: XmlRejection?,
    val limits: XmlLimits,
)

private data class NameContractResult(val id: String, val status: String, val outcome: String)

// Original synthetic name fixtures; declaration/DTD policies use the public operation's contract.
private val nameContracts: List<NameContract> =
    listOf(
        NameContract(
            id = "A01",
            xml = "<root/>",
            expected = "<root></root>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "A02",
            xml = "<r a='v'/>",
            expected = "<r a=\"v\"></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "A03",
            xml = "<p:r xmlns:p='urn:x' p:a='v'/>",
            expected = """<p:r xmlns:p="urn:x" p:a="v"></p:r>""",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "A04",
            xml = "<?target data?><r/>",
            expected = "<?target data?>\n<r></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "B01",
            xml = "<\u00e9/>",
            expected = "<\u00E9></\u00E9>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "B02",
            xml = "<r \u6f22='v'/>",
            expected = "<r \u6F22=\"v\"></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "B03",
            xml = "<\u00e9:r xmlns:\u00e9='urn:x' \u00e9:a='v'/>",
            expected = """<é:r xmlns:é="urn:x" é:a="v"></é:r>""",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "B04",
            xml = "<?\u6f22 data?><r/>",
            expected = "<?\u6F22 data?>\n<r></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "B05",
            xml = "<a\u0301/>",
            expected = "<a\u0301></a\u0301>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "B06",
            xml = "<?xml version='1.0'?><\u00e9/>",
            expected = "<\u00E9></\u00E9>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "V01",
            xml = "<?xml version='1.1'?><\u00e9/>",
            expected = null,
            rejection = XmlRejection.UNSUPPORTED_XML_VERSION,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S01",
            xml = SUPPLEMENTARY_ELEMENT_XML,
            expected = "<\uD800\uDC00></\uD800\uDC00>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S02",
            xml = "<r \ud800\udc00='v'/>",
            expected = "<r \uD800\uDC00=\"v\"></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S03",
            xml = "<\ud800\udc00:r xmlns:\ud800\udc00='urn:x' \ud800\udc00:a='v'/>",
            expected = """<𐀀:r xmlns:𐀀="urn:x" 𐀀:a="v"></𐀀:r>""",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S04",
            xml = "<?\ud800\udc00 data?><r/>",
            expected = "<?\uD800\uDC00 data?>\n<r></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S05",
            xml = "<r\ud800\udc00/>",
            expected = "<r\uD800\uDC00></r\uD800\uDC00>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S06",
            xml = "<r a\ud800\udc00='v'/>",
            expected = "<r a\uD800\uDC00=\"v\"></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S07",
            xml = "<p\ud800\udc00:r xmlns:p\ud800\udc00='urn:x'/>",
            expected = "<p\uD800\uDC00:r xmlns:p\uD800\uDC00=\"urn:x\"></p\uD800\uDC00:r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S08",
            xml = "<?p\ud800\udc00 data?><r/>",
            expected = "<?p\uD800\uDC00 data?>\n<r></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S09",
            xml = "<p:\ud800\udc00 xmlns:p='urn:x'/>",
            expected = "<p:\uD800\uDC00 xmlns:p=\"urn:x\"></p:\uD800\uDC00>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S10",
            xml = "<r xmlns:p='urn:x' p:\ud800\udc00='v'/>",
            expected = """<r xmlns:p="urn:x" p:𐀀="v"></r>""",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S11",
            xml = "<\udb7f\udfff/>",
            expected = "<\uDB7F\uDFFF></\uDB7F\uDFFF>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S12",
            xml = "<r \udb7f\udfff='v'/>",
            expected = "<r \uDB7F\uDFFF=\"v\"></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S13",
            xml = "<?\udb7f\udfff data?><r/>",
            expected = "<?\uDB7F\uDFFF data?>\n<r></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S14",
            xml = "<?xml version='1.1'?><\ud800\udc00/>",
            expected = null,
            rejection = XmlRejection.UNSUPPORTED_XML_VERSION,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N01",
            xml = "<\udb80\udc00/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N02",
            xml = "<r\udb80\udc00/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N03",
            xml = "<r \udb80\udc00='v'/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N04",
            xml = "<r a\udb80\udc00='v'/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N05",
            xml = "<\udb80\udc00:r xmlns:\udb80\udc00='urn:x'/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N06",
            xml = "<?\udb80\udc00 data?><r/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N07",
            xml = "<?p\udb80\udc00 data?><r/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N08",
            xml = "<\udbff\udfff/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N09",
            xml = "<\ud800/>",
            expected = null,
            rejection = XmlRejection.INVALID_CHARACTER,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N10",
            xml = "<\udc00/>",
            expected = null,
            rejection = XmlRejection.INVALID_CHARACTER,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N11",
            xml = "<\ud800a/>",
            expected = null,
            rejection = XmlRejection.INVALID_CHARACTER,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N12",
            xml = "<r \ud800='v'/>",
            expected = null,
            rejection = XmlRejection.INVALID_CHARACTER,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N13",
            xml = "<r \udc00='v'/>",
            expected = null,
            rejection = XmlRejection.INVALID_CHARACTER,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N14",
            xml = "<?p\ud800a data?><r/>",
            expected = null,
            rejection = XmlRejection.INVALID_CHARACTER,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N15",
            xml = "<?\udc00 data?><r/>",
            expected = null,
            rejection = XmlRejection.INVALID_CHARACTER,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N16",
            xml = "<\ud800:r xmlns:p='urn:x'/>",
            expected = null,
            rejection = XmlRejection.INVALID_CHARACTER,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N17",
            xml = "<1bad/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N18",
            xml = "<r 1bad='v'/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N19",
            xml = "<\u037e/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "N20",
            xml = "<r></s>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "G01",
            xml = "<r a='x'b='y'/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "G02",
            xml = "<r xmlns:p='urn:a' xmlns:p='urn:b'/>",
            expected = null,
            rejection = XmlRejection.DUPLICATE_ATTRIBUTE,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "T01",
            xml = "<r>\ud800\udc00\ud83d\ude00\udb80\udc00\udbff\udfff</r>",
            expected = "<r>\uD800\uDC00\uD83D\uDE00\uDB80\uDC00\uDBFF\uDFFF</r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "T02",
            xml = "<r>&amp;&#x1F600;&#65;</r>",
            expected = "<r>&amp;\uD83D\uDE00A</r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "T03",
            xml = "<r a='&amp;&#x1F600;'/>",
            expected = "<r a=\"&amp;\uD83D\uDE00\"></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "D01",
            xml = "<!DOCTYPE r><r/>",
            expected = null,
            rejection = XmlRejection.DTD_FORBIDDEN,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "D02",
            xml = "<!DOCTYPE \ud800\udc00><\ud800\udc00/>",
            expected = null,
            rejection = XmlRejection.DTD_FORBIDDEN,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "D03",
            xml = "<!DOCTYPE r\ud800\udc00><r\ud800\udc00/>",
            expected = null,
            rejection = XmlRejection.DTD_FORBIDDEN,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "D04",
            xml = "<!DOCTYPE \udb80\udc00><r/>",
            expected = null,
            rejection = XmlRejection.DTD_FORBIDDEN,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "A05",
            xml = "<?xmlx data?><r/>",
            expected = "<?xmlx data?>\n<r></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "B07",
            xml = "<?xml\u00e9 data?><r/>",
            expected = "<?xml\u00E9 data?>\n<r></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "S15",
            xml = "<?xml\ud800\udc00 data?><r/>",
            expected = "<?xml\uD800\uDC00 data?>\n<r></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "X01",
            xml = "<r\uDB7F\uDFFF/>",
            expected = "<r\uDB7F\uDFFF></r\uDB7F\uDFFF>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "X02",
            xml = "<r a\uDB7F\uDFFF='v'/>",
            expected = "<r a\uDB7F\uDFFF=\"v\"></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "X03",
            xml = "<\uDB7F\uDFFF:r xmlns:\uDB7F\uDFFF='urn:x'/>",
            expected = "<\uDB7F\uDFFF:r xmlns:\uDB7F\uDFFF=\"urn:x\"></\uDB7F\uDFFF:r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "X04",
            xml = "<p\uDB7F\uDFFF:r xmlns:p\uDB7F\uDFFF='urn:x'/>",
            expected = "<p\uDB7F\uDFFF:r xmlns:p\uDB7F\uDFFF=\"urn:x\"></p\uDB7F\uDFFF:r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "X05",
            xml = "<?p\uDB7F\uDFFF data?><r/>",
            expected = "<?p\uDB7F\uDFFF data?>\n<r></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "X06",
            xml = "<p:\uDB7F\uDFFF xmlns:p='urn:x'/>",
            expected = "<p:\uDB7F\uDFFF xmlns:p=\"urn:x\"></p:\uDB7F\uDFFF>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "X07",
            xml = "<r xmlns:p='urn:x' p:\uDB7F\uDFFF='v'/>",
            expected = """<r xmlns:p="urn:x" p:󯿿="v"></r>""",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "X08",
            xml = "<?xml\uDB7F\uDFFF data?><r/>",
            expected = "<?xml\uDB7F\uDFFF data?>\n<r></r>",
            rejection = null,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "X09",
            xml = "<p:\uDB80\uDC00 xmlns:p='urn:x'/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "X10",
            xml = "<r xmlns:p='urn:x' p:a\uDB80\uDC00='v'/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "X11",
            xml = SUPPLEMENTARY_ELEMENT_XML,
            expected = "<\uD800\uDC00></\uD800\uDC00>",
            rejection = null,
            limits =
                XmlLimits(
                    maxInputBytes = 7,
                    maxOutputBytes = 13,
                    maxDepth = 1,
                    maxNodes = 1,
                    maxTextCharacters = 0,
                    maxAttributesPerElement = 0,
                    maxNamespacesPerElement = 0,
                ),
        ),
        NameContract(
            id = "X12",
            xml = SUPPLEMENTARY_ELEMENT_XML,
            expected = null,
            rejection = XmlRejection.INPUT_LIMIT,
            limits =
                XmlLimits(
                    maxInputBytes = 6,
                    maxOutputBytes = 13,
                    maxDepth = 1,
                    maxNodes = 1,
                    maxTextCharacters = 0,
                    maxAttributesPerElement = 0,
                    maxNamespacesPerElement = 0,
                ),
        ),
        NameContract(
            id = "X13",
            xml = SUPPLEMENTARY_ELEMENT_XML,
            expected = null,
            rejection = XmlRejection.OUTPUT_LIMIT,
            limits =
                XmlLimits(
                    maxInputBytes = 7,
                    maxOutputBytes = 12,
                    maxDepth = 1,
                    maxNodes = 1,
                    maxTextCharacters = 0,
                    maxAttributesPerElement = 0,
                    maxNamespacesPerElement = 0,
                ),
        ),
        NameContract(
            id = "Q02",
            xml = "<\uD800\uDC00::a xmlns:\uD800\uDC00='urn:x'/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
        NameContract(
            id = "Q03",
            xml = "<r xmlns:\uD800\uDC00='urn:x' \uD800\uDC00::a='v'/>",
            expected = null,
            rejection = XmlRejection.MALFORMED_XML,
            limits = XmlLimits(),
        ),
    )

/** Executes the fixed XML-name inputs through the suspending public canonicalization API. */
public suspend fun runCanonicalReaderNamesProbe(): String {
    check(nameContracts.isNotEmpty())
    check(nameContracts.map { vector -> vector.id }.distinct().size == nameContracts.size)
    val rows = nameContracts.map { vector -> evaluateNameContract(vector) }
    val isAllPassed = rows.all { row -> row.status == "PASS" }
    val json =
        rows.joinToString(",") { row ->
            """{"id":"${row.id}","status":"${row.status}","outcome":"${row.outcome}"}"""
        }
    return """{"completed":true,"allPassed":$isAllPassed,"matrix":"canonical-reader-names-v1","total":${rows.size},"cases":[$json]}"""
}

private suspend fun evaluateNameContract(vector: NameContract): NameContractResult =
    try {
        val actual = XmlCanonicalizer(limits = vector.limits).canonicalizeDocument(vector.xml)
        val expected = vector.expected
        val isExact =
            expected != null &&
                vector.rejection == null &&
                actual.contentEquals(expected.encodeToByteArray())
        NameContractResult(
            id = vector.id,
            status = if (isExact) "PASS" else "FAIL",
            outcome = "ACCEPTED",
        )
    } catch (failure: XmlProcessingException) {
        val isSafe =
            failure.cause == null &&
                failure.suppressed.isEmpty() &&
                failure.message == "XML document rejected: ${failure.reason.name}."
        val isExpected = vector.expected == null && failure.reason == vector.rejection && isSafe
        NameContractResult(
            id = vector.id,
            status = if (isExpected) "PASS" else "FAIL",
            outcome = failure.reason.name,
        )
    } catch (failure: CancellationException) {
        throw failure
    } catch (_: Exception) {
        NameContractResult(id = vector.id, status = "FAIL", outcome = "UNEXPECTED_EXCEPTION")
    }

/** Host-only launcher for the same public-API corpus; Android consumers use the library API. */
internal object CanonicalReaderNamesMain {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        check(args.isEmpty())
        val report = runCanonicalReaderNamesProbe()
        System.out.println(report)
        check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
            "Secure XML-name contracts failed."
        }
    }
}
