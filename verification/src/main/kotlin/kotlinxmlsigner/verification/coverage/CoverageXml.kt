package kotlinxmlsigner.verification.coverage

import java.io.File
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

internal class CoverageCounter(val covered: Long, val missed: Long) {
    val total: Long
        get() = Math.addExact(covered, missed)

    fun passes(percent: Long): Boolean =
        total > 0 &&
            covered.toBigInteger() * PERCENT_SCALE.toBigInteger() >=
                total.toBigInteger() * percent.toBigInteger()

    private companion object {
        const val PERCENT_SCALE: Long = 100
    }
}

internal data class CoverageLine(
    val number: Int,
    val instructions: CoverageCounter,
    val branches: CoverageCounter,
)

internal fun Element.coverageChildren(name: String): List<Element> =
    (0 until childNodes.length).mapNotNull { index ->
        val child = childNodes.item(index)
        if (child is Element && child.tagName == name) child else null
    }

internal fun Element.coverageNumber(attribute: String): Long {
    val value = getAttribute(attribute).toLongOrNull()
    check(value != null && value >= 0) { "Invalid native coverage counter." }
    return value
}

internal class CoverageXml(file: File) {
    val root: Element

    init {
        check(file.isFile && file.length() in 1..MAX_REPORT_BYTES) { "Missing/empty coverage XML." }
        val factory = DocumentBuilderFactory.newInstance()
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
        factory.isXIncludeAware = false
        factory.isExpandEntityReferences = false
        root = factory.newDocumentBuilder().parse(file).documentElement
        check(root.tagName == "report") { "Unexpected native coverage XML." }
    }

    fun counter(name: String): CoverageCounter {
        val values = root.coverageChildren("counter").filter { it.getAttribute("type") == name }
        check(values.size == 1) { "Missing or duplicated native counter." }
        return CoverageCounter(
            covered = values.single().coverageNumber("covered"),
            missed = values.single().coverageNumber("missed"),
        )
    }

    fun patchLines(added: Set<Int>): List<CoverageLine> {
        val sources =
            root.coverageChildren("package").flatMap { item ->
                item.coverageChildren("sourcefile").filter { source ->
                    item.getAttribute("name") == "nl/adaptivity/xmlutil/core" &&
                        source.getAttribute("name") == "KtXmlReader.kt"
                }
            }
        check(sources.size == 1) { "Missing or duplicated corrected parser source." }
        val rows =
            sources.single().coverageChildren("line").map { element ->
                val number = element.getAttribute("nr").toIntOrNull()
                check(number != null && number > 0) { "Invalid native source line." }
                CoverageLine(
                    number = number,
                    instructions =
                        CoverageCounter(
                            covered = element.coverageNumber("ci"),
                            missed = element.coverageNumber("mi"),
                        ),
                    branches =
                        CoverageCounter(
                            covered = element.coverageNumber("cb"),
                            missed = element.coverageNumber("mb"),
                        ),
                )
            }
        check(rows.map { it.number }.distinct().size == rows.size) {
            "Duplicate native source line."
        }
        val selected = rows.filter { it.number in added && it.instructions.total > 0 }
        check(selected.map { it.number }.toSet() == patchExecutableLines) {
            "Executable patch ownership changed or a required native source line is absent."
        }
        return selected
    }

    private companion object {
        const val MAX_REPORT_BYTES: Long = 64_000_000
    }
}
