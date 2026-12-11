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
import kotlinxmlsigner.CanonicalXmlVersion
import kotlinxmlsigner.XmlCanonicalizer
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

private const val CANONICAL11_CASE_COUNT: Int = 98
private const val C11_PASS: String = "PASS"
private const val C11_FAIL: String = "FAIL"
private const val C11_VECTOR_ARGUMENT: String = "--vectors"
private const val C11_SIMPLE_SOURCE: String = "<a><l/></a>"
private const val C11_LEAF_OUTPUT: String = "<l></l>"
private const val C11_FIXED_SOURCE: String = "<a xml:base='dir/'><l xml:base='file'/></a>"
private const val C11_FIXED_OUTPUT: String = """<l xml:base="dir/file"></l>"""
private const val C11_ISOLATION_SOURCE: String =
    "<a xml:base='dir/' xml:custom='v' xml:id='owner'><l xml:base='file'/></a>"
private const val C11_OLD_OUTPUT: String =
    """<l xml:base="file" xml:custom="v" xml:id="owner"></l>"""
private const val C11_WHOLE_OUTPUT: String =
    """<a xml:base="dir/" xml:custom="v" xml:id="owner"><l xml:base="file"></l></a>"""

private data class Canonical11Input(
    val xml: String,
    val path: List<Int>? = listOf(0),
    val isIncludingComments: Boolean = false,
    val limits: XmlLimits = XmlLimits(),
)

private data class Canonical11Vector(
    val id: String,
    val input: Canonical11Input,
    val expected: String,
)

private data class Canonical11Failure(
    val id: String,
    val input: Canonical11Input,
    val reason: XmlRejection,
)

private data class Canonical11Result(val id: String, val status: String)

/** Fixed original C14N1.1 corpus, including explicit raw-base and same-scheme policies. */
internal object Canonical11Probe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        if (arguments.isEmpty()) {
            val report = runCanonical11Probe()
            System.out.println(report)
            check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
                "Canonical XML1.1 corpus failed."
            }
        } else {
            require(arguments.contentEquals(arrayOf(C11_VECTOR_ARGUMENT))) {
                "The Canonical XML1.1 probe accepts only the vector export option."
            }
            System.out.println(exportVectors())
        }
    }

    private fun exportVectors(): String {
        val encoder = Base64.getEncoder()
        return (Canonical11Normative.documents() + Canonical11Extra.documents()).joinToString(
            "\n",
        ) { vector ->
            listOf(
                    vector.id,
                    encoder.encodeToString(vector.input.xml.encodeToByteArray()),
                    encoder.encodeToString(vector.expected.encodeToByteArray()),
                    vector.input.isIncludingComments.toString(),
                    "",
                    vector.input.path?.joinToString(",") ?: "#document",
                    "canonical11",
                )
                .joinToString("\t")
        }
    }
}

private const val C11_SHARED_1: String = "<l></l>"

private object Canonical11Normative {
    fun documents(): List<Canonical11Vector> =
        group1() +
            group2() +
            group3() +
            group4() +
            group5() +
            group6() +
            group7() +
            group8() +
            group9()

    private fun group1(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C001",
                input =
                    Canonical11Input(
                        xml = """<r xml:id="r1" xml:custom="v" xml:base="a/../b"/>""",
                        path = null,
                        isIncludingComments = false,
                    ),
                expected = """<r xml:base="a/../b" xml:custom="v" xml:id="r1"></r>""",
            ),
            Canonical11Vector(
                id = "C002",
                input =
                    Canonical11Input(
                        xml = "<r xml:base=\"\"/>",
                        path = null,
                        isIncludingComments = false,
                    ),
                expected = "<r xml:base=\"\"></r>",
            ),
            Canonical11Vector(
                id = "C003",
                input =
                    Canonical11Input(
                        xml = "<?p before?><r xml:base=\"dir/./file\"><!--c--></r><?p after?>",
                        path = null,
                        isIncludingComments = true,
                    ),
                expected =
                    """
                    <?p before?>
                    <r xml:base="dir/./file"><!--c--></r>
                    <?p after?>
                    """
                        .trimIndent(),
            ),
            Canonical11Vector(
                id = "C004",
                input =
                    Canonical11Input(
                        xml = "<a xml:id=\"owner\"><l/></a>",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = C11_SHARED_1,
            ),
        )

    private fun group2(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C005",
                input =
                    Canonical11Input(
                        xml = """<a xml:id="owner"><l xml:id="chosen"/></a>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:id=\"chosen\"></l>",
            ),
            Canonical11Vector(
                id = "C006",
                input =
                    Canonical11Input(
                        xml = "<a xml:custom=\"v\"><l/></a>",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = C11_SHARED_1,
            ),
            Canonical11Vector(
                id = "C007",
                input =
                    Canonical11Input(
                        xml =
                            """<a xml:lang="en" xml:space="preserve"><b xml:lang="pt"><l/></b></a>""",
                        path = listOf(0, 0),
                        isIncludingComments = false,
                    ),
                expected = """<l xml:lang="pt" xml:space="preserve"></l>""",
            ),
            Canonical11Vector(
                id = "C008",
                input =
                    Canonical11Input(
                        xml =
                            """<a xml:lang="en" xml:space="preserve"><b xml:lang="pt"><l xml:lang="es"/></b></a>""",
                        path = listOf(0, 0),
                        isIncludingComments = false,
                    ),
                expected = """<l xml:lang="es" xml:space="preserve"></l>""",
            ),
        )

    private fun group3(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C009",
                input =
                    Canonical11Input(
                        xml = "<a0 xml:base=\"rel/\"><l/></a0>",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"rel/\"></l>",
            ),
            Canonical11Vector(
                id = "C010",
                input =
                    Canonical11Input(
                        xml = "<a0 xml:base=\"\"><l/></a0>",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = C11_SHARED_1,
            ),
            Canonical11Vector(
                id = "C011",
                input =
                    Canonical11Input(
                        xml = "<a><l xml:base=\"\"/></a>",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"\"></l>",
            ),
            Canonical11Vector(
                id = "C012",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="rel/"><l xml:base=""/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"rel/\"></l>",
            ),
        )

    private fun group4(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C013",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="team/"><a1 xml:base="docs/"><l xml:base="file"/></a1></a0>""",
                        path = listOf(0, 0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"team/docs/file\"></l>",
            ),
            Canonical11Vector(
                id = "C014",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="team/"><l xml:base="../file"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"file\"></l>",
            ),
            Canonical11Vector(
                id = "C015",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="team/"><l xml:base="../"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = C11_SHARED_1,
            ),
            Canonical11Vector(
                id = "C016",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="../"><l xml:base="../"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"../../\"></l>",
            ),
        )

    private fun group5(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C017",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base=".."><l xml:base=".."/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"../../\"></l>",
            ),
            Canonical11Vector(
                id = "C018",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="a/b/.."><l xml:base="x"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"a/x\"></l>",
            ),
            Canonical11Vector(
                id = "C019",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="a/b/"><l xml:base=".."/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"a/\"></l>",
            ),
            Canonical11Vector(
                id = "C020",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="../../"><l xml:base="x"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"../../x\"></l>",
            ),
        )

    private fun group6(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C021",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="a//b/"><l xml:base="c///d"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"a/b/c/d\"></l>",
            ),
            Canonical11Vector(
                id = "C022",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="https://example.invalid/a/b"><l xml:base="?v=2"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"https://example.invalid/a/b?v=2\"></l>",
            ),
            Canonical11Vector(
                id = "C023",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="https://example.invalid/a/b?v=1"><l xml:base=""/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"https://example.invalid/a/b?v=1\"></l>",
            ),
            Canonical11Vector(
                id = "C024",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="https://example.invalid/a/b?v=1"><l xml:base="#frag"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"https://example.invalid/a/b?v=1\"></l>",
            ),
        )

    private fun group7(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C025",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="https://example.invalid/a/b?v=1"><l xml:base="?"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"https://example.invalid/a/b?\"></l>",
            ),
            Canonical11Vector(
                id = "C026",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="https://example.invalid/a/b"><l xml:base="/x/../y"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"https://example.invalid/y\"></l>",
            ),
            Canonical11Vector(
                id = "C027",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="https://example.invalid/a/b"><l xml:base="//other.invalid/x/../y"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"https://other.invalid/y\"></l>",
            ),
            Canonical11Vector(
                id = "C028",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="https://example.invalid/a/b"><l xml:base="https://next.invalid/q/../z#f"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"https://next.invalid/z\"></l>",
            ),
        )

    private fun group8(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C029",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="base/dir/"><l xml:base="%2e%2e/x"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"base/dir/%2e%2e/x\"></l>",
            ),
            Canonical11Vector(
                id = "C030",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="base/dir/"><l xml:base="file?x=/../y#f"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"base/dir/file?x=/../y\"></l>",
            ),
            Canonical11Vector(
                id = "C031",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base=""><l xml:base="../item"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"../item\"></l>",
            ),
            Canonical11Vector(
                id = "C032",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="http://example.invalid/a/b"><l xml:base="http:relative"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"http://example.invalid/a/relative\"></l>",
            ),
        )

    private fun group9(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C033",
                input =
                    Canonical11Input(
                        xml = "<a0 xml:base=\"a/../b#frag\"><l/></a0>",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"a/../b#frag\"></l>",
            ),
            Canonical11Vector(
                id = "C034",
                input =
                    Canonical11Input(
                        xml = """<a xml:base="dir/"><l><c xml:base="../x"/></l></a>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = """<l xml:base="dir/"><c xml:base="../x"></c></l>""",
            ),
            Canonical11Vector(
                id = "C035",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="urn:outer"><l xml:base="leaf"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"urn:leaf\"></l>",
            ),
        )
}

private object Canonical11Extra {
    fun documents(): List<Canonical11Vector> =
        group1() +
            group2() +
            group3() +
            group4() +
            group5() +
            group6() +
            group7() +
            group8() +
            group9()

    private fun group1(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C036",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="https://example.invalid/dir/"><l xml:base="rosé"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"https://example.invalid/dir/rosé\"></l>",
            ),
            Canonical11Vector(
                id = "C037",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="dir/"><l xml:base="two words"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"dir/two words\"></l>",
            ),
            Canonical11Vector(
                id = "C038",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="dir/"><l xml:base="bad%Q1"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"dir/bad%Q1\"></l>",
            ),
            Canonical11Vector(
                id = "C039",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="dir/"><l xml:base="bad%"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"dir/bad%\"></l>",
            ),
        )

    private fun group2(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C040",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="dir/"><l xml:base="%2F/%2e"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"dir/%2F/%2e\"></l>",
            ),
            Canonical11Vector(
                id = "C041",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="file:///a/b"><l xml:base="../x"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"file:///x\"></l>",
            ),
            Canonical11Vector(
                id = "C042",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="https://example.invalid/a"><l xml:base="///x"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"https:///x\"></l>",
            ),
            Canonical11Vector(
                id = "C043",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="https://example.invalid"><l xml:base="x"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"https://example.invalid/x\"></l>",
            ),
        )

    private fun group3(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C044",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="http://example.invalid/a"><l xml:base="custom:leaf"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"custom:leaf\"></l>",
            ),
            Canonical11Vector(
                id = "C045",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="http://example.invalid/a/b"><l xml:base="HTTP:../leaf"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"http://example.invalid/leaf\"></l>",
            ),
            Canonical11Vector(
                id = "C046",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="HTTP://example.invalid/a/b"><l xml:base="http:leaf"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"HTTP://example.invalid/a/leaf\"></l>",
            ),
            Canonical11Vector(
                id = "C047",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="https://example.invalid/a/"><l xml:base="../../../leaf"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"https://example.invalid/leaf\"></l>",
            ),
        )

    private fun group4(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C048",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="dir/"><l xml:base="././x/."/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"dir/x/\"></l>",
            ),
            Canonical11Vector(
                id = "C049",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base=""><l xml:base="a/.."/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = C11_SHARED_1,
            ),
            Canonical11Vector(
                id = "C050",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="https://example.invalid/a"><l xml:base="/."/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"https://example.invalid/\"></l>",
            ),
            Canonical11Vector(
                id = "C051",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="https://example.invalid/a"><l xml:base="/.."/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"https://example.invalid/\"></l>",
            ),
        )

    private fun group5(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C052",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="dir/name.."><l xml:base="x"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"dir/x\"></l>",
            ),
            Canonical11Vector(
                id = "C053",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="dir/..?q=1"><l xml:base="x"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"x\"></l>",
            ),
            Canonical11Vector(
                id = "C054",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base=""><l xml:base=".."/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"../\"></l>",
            ),
            Canonical11Vector(
                id = "C055",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base=""><l xml:base="."/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = C11_SHARED_1,
            ),
        )

    private fun group6(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C056",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base=""><l xml:base="./"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = C11_SHARED_1,
            ),
            Canonical11Vector(
                id = "C057",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base=""><l xml:base="/x//"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"/x/\"></l>",
            ),
            Canonical11Vector(
                id = "C058",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="dir/.."><l xml:base=""/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"dir/../\"></l>",
            ),
            Canonical11Vector(
                id = "C059",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="dir/?q=1"><l xml:base="#?frag"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"dir/?q=1\"></l>",
            ),
        )

    private fun group7(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C060",
                input =
                    Canonical11Input(
                        xml = "<?p outside?><r xml:base=\"a/../b\"><!--c--></r>",
                        path = emptyList(),
                        isIncludingComments = true,
                    ),
                expected = "<r xml:base=\"a/../b\"><!--c--></r>",
            ),
            Canonical11Vector(
                id = "C061",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="root/"><a1 xml:base=""><l xml:base="leaf"/></a1></a0>""",
                        path = listOf(0, 0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"root/leaf\"></l>",
            ),
            Canonical11Vector(
                id = "C062",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base=".."><a1 xml:base=".."><l xml:base="x"/></a1></a0>""",
                        path = listOf(0, 0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"../../x\"></l>",
            ),
            Canonical11Vector(
                id = "C063",
                input =
                    Canonical11Input(
                        xml = """<a xml:lang="en"><l xml:lang=""/></a>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:lang=\"\"></l>",
            ),
        )

    private fun group8(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C064",
                input =
                    Canonical11Input(
                        xml = """<a xml:space="preserve"><l xml:space="default"/></a>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:space=\"default\"></l>",
            ),
            Canonical11Vector(
                id = "C065",
                input =
                    Canonical11Input(
                        xml =
                            """<a xmlns:p="urn:p" xmlns:u="urn:u" xml:base="dir/"><p:l xml:base="file"/></a>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = """<p:l xmlns:p="urn:p" xmlns:u="urn:u" xml:base="dir/file"></p:l>""",
            ),
            Canonical11Vector(
                id = "C066",
                input =
                    Canonical11Input(
                        xml =
                            """<a xml:base="dir/"><l xml:lang="pt" xml:id="chosen" xml:base="file"/></a>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = """<l xml:base="dir/file" xml:id="chosen" xml:lang="pt"></l>""",
            ),
            Canonical11Vector(
                id = "C067",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="dir/file?q=1#old"><l xml:base="?q=2#new"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"dir/file?q=2\"></l>",
            ),
        )

    private fun group9(): List<Canonical11Vector> =
        listOf(
            Canonical11Vector(
                id = "C068",
                input =
                    Canonical11Input(
                        xml =
                            """<a0 xml:base="café/"><a1 xml:base="été/"><l xml:base="rosé"/></a1></a0>""",
                        path = listOf(0, 0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"café/été/rosé\"></l>",
            ),
            Canonical11Vector(
                id = "C069",
                input =
                    Canonical11Input(
                        xml =
                            """<a xml:base="dir/">text<!--c--><?p x?><x/><l xml:base="file"/></a>""",
                        path = listOf(1),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"dir/file\"></l>",
            ),
            Canonical11Vector(
                id = "C070",
                input =
                    Canonical11Input(
                        xml = """<a0 xml:base="leaf"><l xml:base="x"/></a0>""",
                        path = listOf(0),
                        isIncludingComments = false,
                    ),
                expected = "<l xml:base=\"x\"></l>",
            ),
        )
}

private object Canonical11Failures {
    fun documents(): List<Canonical11Failure> =
        paths() + syntax() + documentBudgets() + outputBudgets()

    private fun paths(): List<Canonical11Failure> =
        listOf(
            Canonical11Failure(
                id = "C071",
                input =
                    Canonical11Input(
                        xml = C11_SIMPLE_SOURCE,
                        path = listOf(-1),
                    ),
                reason = XmlRejection.INVALID_ELEMENT_PATH,
            ),
            Canonical11Failure(
                id = "C072",
                input =
                    Canonical11Input(
                        xml = "<a><b><l/></b></a>",
                        path = listOf(0, -1),
                    ),
                reason = XmlRejection.INVALID_ELEMENT_PATH,
            ),
            Canonical11Failure(
                id = "C073",
                input =
                    Canonical11Input(
                        xml = C11_SIMPLE_SOURCE,
                        path = listOf(2),
                    ),
                reason = XmlRejection.ELEMENT_NOT_FOUND,
            ),
            Canonical11Failure(
                id = "C074",
                input =
                    Canonical11Input(
                        xml = C11_SIMPLE_SOURCE,
                        path = listOf(0, 0),
                    ),
                reason = XmlRejection.ELEMENT_NOT_FOUND,
            ),
            Canonical11Failure(
                id = "C075",
                input =
                    Canonical11Input(
                        xml = C11_SIMPLE_SOURCE,
                        path = listOf(Int.MAX_VALUE),
                    ),
                reason = XmlRejection.ELEMENT_NOT_FOUND,
            ),
        )

    private fun syntax(): List<Canonical11Failure> =
        listOf(
            Canonical11Failure(
                id = "C076",
                input =
                    Canonical11Input(
                        xml =
                            "<!DOCTYPE a SYSTEM \"https://invalid.example/no-network\"><a><l/></a>",
                        path = listOf(-1),
                    ),
                reason = XmlRejection.DTD_FORBIDDEN,
            ),
            Canonical11Failure(
                id = "C077",
                input =
                    Canonical11Input(
                        xml = "<a><l/><bad></a>",
                    ),
                reason = XmlRejection.MALFORMED_XML,
            ),
            Canonical11Failure(
                id = "C078",
                input =
                    Canonical11Input(
                        xml = "<a><l/><bad xmlns:q=\"relative\"/></a>",
                    ),
                reason = XmlRejection.INVALID_NAMESPACE,
            ),
            Canonical11Failure(
                id = "C079",
                input =
                    Canonical11Input(
                        xml = "<a><l/><bad xmlns:xml=\"urn:wrong\"/></a>",
                    ),
                reason = XmlRejection.INVALID_NAMESPACE,
            ),
            Canonical11Failure(
                id = "C080",
                input =
                    Canonical11Input(
                        xml = """<a><l/><bad x="1" x="2"/></a>""",
                    ),
                reason = XmlRejection.DUPLICATE_ATTRIBUTE,
            ),
            Canonical11Failure(
                id = "C081",
                input =
                    Canonical11Input(
                        xml = "<?xml version=\"1.1\"?><a><l/></a>",
                    ),
                reason = XmlRejection.UNSUPPORTED_XML_VERSION,
            ),
        )

    private fun documentBudgets(): List<Canonical11Failure> =
        listOf(
            Canonical11Failure(
                id = "C082",
                input =
                    Canonical11Input(
                        xml = "<a><l/><bad>outside</bad></a>",
                        limits = XmlLimits(maxInputBytes = 15),
                    ),
                reason = XmlRejection.INPUT_LIMIT,
            ),
            Canonical11Failure(
                id = "C083",
                input =
                    Canonical11Input(
                        xml = "<a><l/><bad><nested/></bad></a>",
                        limits = XmlLimits(maxDepth = 2),
                    ),
                reason = XmlRejection.DEPTH_LIMIT,
            ),
            Canonical11Failure(
                id = "C084",
                input =
                    Canonical11Input(
                        xml = "<a><l/><bad/></a>",
                        limits = XmlLimits(maxNodes = 2),
                    ),
                reason = XmlRejection.NODE_LIMIT,
            ),
            Canonical11Failure(
                id = "C085",
                input =
                    Canonical11Input(
                        xml = "<a><l/><bad>outside</bad></a>",
                        limits = XmlLimits(maxTextCharacters = 6),
                    ),
                reason = XmlRejection.TEXT_LIMIT,
            ),
        )

    private fun outputBudgets(): List<Canonical11Failure> =
        listOf(
            Canonical11Failure(
                id = "C086",
                input =
                    Canonical11Input(
                        xml = """<a><l/><bad x="1" y="2"/></a>""",
                        limits = XmlLimits(maxAttributesPerElement = 1),
                    ),
                reason = XmlRejection.ATTRIBUTE_LIMIT,
            ),
            Canonical11Failure(
                id = "C087",
                input =
                    Canonical11Input(
                        xml = """<a><l/><bad xmlns:p="urn:p" xmlns:q="urn:q"/></a>""",
                        limits = XmlLimits(maxNamespacesPerElement = 1),
                    ),
                reason = XmlRejection.NAMESPACE_LIMIT,
            ),
            Canonical11Failure(
                id = "C088",
                input =
                    Canonical11Input(
                        xml = """<a xml:base="dir/"><l xml:base="file"/></a>""",
                        limits = XmlLimits(maxOutputBytes = C11_FIXED_OUTPUT.length - 1),
                    ),
                reason = XmlRejection.OUTPUT_LIMIT,
            ),
        )
}

private suspend fun XmlCanonicalizer.readCanonical11(input: Canonical11Input): ByteArray {
    val path = input.path
    return if (path == null) {
        canonicalizeDocument(
            xml = input.xml,
            version = CanonicalXmlVersion.XML_1_1,
            includeComments = input.isIncludingComments,
        )
    } else {
        canonicalizeElement(
            xml = input.xml,
            elementPath = path,
            version = CanonicalXmlVersion.XML_1_1,
            includeComments = input.isIncludingComments,
        )
    }
}

private suspend fun checkCanonical11(vector: Canonical11Vector) {
    val actual = XmlCanonicalizer(limits = vector.input.limits).readCanonical11(vector.input)
    check(actual.contentEquals(vector.expected.encodeToByteArray())) {
        "Canonical XML1.1 bytes differ."
    }
}

private suspend fun rejectCanonical11(vector: Canonical11Failure) {
    try {
        XmlCanonicalizer(limits = vector.input.limits).readCanonical11(vector.input)
    } catch (failure: XmlProcessingException) {
        check(failure.reason == vector.reason) { "Unexpected Canonical XML1.1 rejection category." }
        check(failure.message == "XML document rejected: ${vector.reason.name}.")
        check(failure.cause == null && failure.suppressed.isEmpty()) {
            "Canonical XML1.1 rejection exposed nested diagnostics."
        }
        return
    }
    error("Expected Canonical XML1.1 rejection.")
}

private suspend fun canonical11Result(
    id: String,
    operation: suspend () -> Unit,
): Canonical11Result {
    val status =
        try {
            operation()
            C11_PASS
        } catch (failure: CancellationException) {
            throw failure
        } catch (_: Exception) {
            C11_FAIL
        }
    return Canonical11Result(id, status)
}

private class Canonical11Dispatcher(
    private val delegate: CoroutineDispatcher = Dispatchers.Default,
) : CoroutineDispatcher() {
    val calls: AtomicInteger = AtomicInteger()

    override fun dispatch(context: CoroutineContext, block: Runnable): Unit {
        calls.incrementAndGet()
        delegate.dispatch(context, block)
    }
}

private class Canonical11Path(private val selected: () -> Unit) : AbstractList<Int>() {
    override val size: Int = 1

    override fun get(index: Int): Int {
        check(index == 0)
        selected()
        return 0
    }
}

private class Canonical11UnreadablePath : AbstractList<Int>() {
    override val size: Int
        get() = error("Path inspected before full-document validation.")

    override fun get(index: Int): Int =
        error("Invalid document reached caller path component $index.")
}

private object Canonical11Operations {
    suspend fun rows(): List<Canonical11Result> {
        val operations =
            listOf<Pair<String, suspend () -> Unit>>(
                "C089" to { ownership() },
                "C090" to { isolation() },
                "C091" to { preCanceled(isDocument = true) },
                "C092" to { preCanceled(isDocument = false) },
                "C093" to { worker(isDocument = true) },
                "C094" to { worker(isDocument = false) },
                "C095" to { midCanceled() },
                "C096" to { exactBoundary() },
                "C097" to { legacyBehavior() },
                "C098" to { parseBeforePath() },
            )
        return operations.map { (id, operation) -> canonical11Result(id, operation) }
    }

    private suspend fun ownership() {
        val canonicalizer = XmlCanonicalizer()
        val inputs =
            listOf(
                Canonical11Input(xml = C11_SIMPLE_SOURCE, path = null) to "<a><l></l></a>",
                Canonical11Input(xml = C11_FIXED_SOURCE) to C11_FIXED_OUTPUT,
            )
        for ((input, expected) in inputs) {
            val first = canonicalizer.readCanonical11(input)
            first[0] = 0
            check(canonicalizer.readCanonical11(input).decodeToString() == expected) {
                "Canonical XML1.1 storage leaked between operations."
            }
        }
    }

    private suspend fun isolation(): Unit = coroutineScope {
        val canonicalizer = XmlCanonicalizer()
        val current = async {
            canonicalizer.readCanonical11(Canonical11Input(xml = C11_ISOLATION_SOURCE))
        }
        val previous = async {
            canonicalizer.canonicalizeElement(
                xml = C11_ISOLATION_SOURCE,
                elementPath = listOf(0),
                version = CanonicalXmlVersion.XML_1_0,
            )
        }
        check(current.await().decodeToString() == C11_FIXED_OUTPUT)
        check(previous.await().decodeToString() == C11_OLD_OUTPUT) {
            "Concurrent Canonical XML versions leaked state."
        }
    }

    private suspend fun preCanceled(isDocument: Boolean): Unit = coroutineScope {
        val canceled = Job().apply { cancel() }
        val operation = async {
            withContext(canceled) {
                XmlCanonicalizer()
                    .readCanonical11(
                        Canonical11Input(
                            xml = C11_SIMPLE_SOURCE,
                            path = if (isDocument) null else listOf(0),
                        ),
                    )
            }
        }
        operation.join()
        check(operation.isCancelled) { "Canonical XML1.1 cancellation was not propagated." }
    }

    private suspend fun worker(isDocument: Boolean) {
        val dispatcher = Canonical11Dispatcher()
        val actual =
            XmlCanonicalizer(workerDispatcher = dispatcher)
                .readCanonical11(
                    Canonical11Input(
                        xml = C11_SIMPLE_SOURCE,
                        path = if (isDocument) null else listOf(0),
                    ),
                )
        val expected = if (isDocument) "<a><l></l></a>" else C11_LEAF_OUTPUT
        check(actual.decodeToString() == expected)
        check(dispatcher.calls.get() > 0) { "Canonical XML1.1 did not use the supplied worker." }
    }

    private suspend fun midCanceled(): Unit = coroutineScope {
        val hasSelection = AtomicBoolean()
        val hasOutput = AtomicBoolean()
        val operation = async {
            val operationJob = currentCoroutineContext().job
            val path = Canonical11Path {
                hasSelection.set(true)
                operationJob.cancel()
            }
            XmlCanonicalizer()
                .readCanonical11(Canonical11Input(xml = C11_FIXED_SOURCE, path = path))
            hasOutput.set(true)
        }
        operation.join()
        check(hasSelection.get()) { "Cancellation did not reach Canonical XML1.1 selection." }
        check(operation.isCancelled && !hasOutput.get()) {
            "In-flight Canonical XML1.1 cancellation returned output or failed to propagate."
        }
    }

    private suspend fun exactBoundary() {
        val vector = Canonical11Extra.documents().first()
        val expectedBytes = vector.expected.encodeToByteArray()
        val exact =
            Canonical11Input(
                xml = vector.input.xml,
                path = vector.input.path,
                limits = XmlLimits(maxOutputBytes = expectedBytes.size),
            )
        check(
            XmlCanonicalizer(limits = exact.limits)
                .readCanonical11(exact)
                .contentEquals(expectedBytes),
        )
        rejectCanonical11(
            Canonical11Failure(
                id = "boundary",
                input =
                    Canonical11Input(
                        xml = vector.input.xml,
                        path = vector.input.path,
                        limits = XmlLimits(maxOutputBytes = expectedBytes.size - 1),
                    ),
                reason = XmlRejection.OUTPUT_LIMIT,
            ),
        )
    }

    private suspend fun legacyBehavior() {
        val canonicalizer = XmlCanonicalizer()
        check(
            canonicalizer.canonicalizeDocument(C11_ISOLATION_SOURCE).decodeToString() ==
                C11_WHOLE_OUTPUT,
        )
        for (version in CanonicalXmlVersion.entries) {
            check(
                canonicalizer
                    .canonicalizeDocument(C11_ISOLATION_SOURCE, version)
                    .decodeToString() == C11_WHOLE_OUTPUT,
            )
        }
        check(
            canonicalizer.canonicalizeElement(C11_ISOLATION_SOURCE, listOf(0)).decodeToString() ==
                C11_OLD_OUTPUT,
        )
        check(
            canonicalizer.canonicalizeExclusiveDocument(C11_ISOLATION_SOURCE).decodeToString() ==
                C11_WHOLE_OUTPUT,
        )
        check(
            canonicalizer
                .canonicalizeExclusiveElement(C11_ISOLATION_SOURCE, listOf(0))
                .decodeToString() == """<l xml:base="file"></l>""",
        )
    }

    private suspend fun parseBeforePath() {
        rejectCanonical11(
            Canonical11Failure(
                id = "parse-order",
                input =
                    Canonical11Input(
                        xml = "<a><l/><bad></a>",
                        path = Canonical11UnreadablePath(),
                    ),
                reason = XmlRejection.MALFORMED_XML,
            ),
        )
    }
}

/**
 * Original byte vectors, full-input rejection controls and coroutine/ownership checks for C14N1.1.
 */
public suspend fun runCanonical11Probe(): String {
    val results = mutableListOf<Canonical11Result>()
    for (vector in Canonical11Normative.documents() + Canonical11Extra.documents()) {
        results.add(canonical11Result(vector.id) { checkCanonical11(vector) })
    }
    for (vector in Canonical11Failures.documents()) {
        results.add(canonical11Result(vector.id) { rejectCanonical11(vector) })
    }
    results.addAll(Canonical11Operations.rows())
    results.sortBy { it.id }
    check(results.size == CANONICAL11_CASE_COUNT)
    val required =
        (1..CANONICAL11_CASE_COUNT).map { "C" + it.toString().padStart(length = 3, padChar = '0') }
    check(results.map { it.id } == required) { "Incomplete or duplicated Canonical XML1.1 corpus." }
    val rows = results.joinToString(",") { """{"id":"${it.id}","status":"${it.status}"}""" }
    val isAllPassed = results.all { it.status == C11_PASS }
    return """{"completed":true,"allPassed":$isAllPassed,"matrix":"canonical11-v1","scope":"C14N1.1 full documents and complete element subtrees","cases":[$rows]}"""
}
