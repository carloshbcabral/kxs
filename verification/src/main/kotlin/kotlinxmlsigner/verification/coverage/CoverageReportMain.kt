package kotlinxmlsigner.verification.coverage

import com.intellij.rt.coverage.report.api.Filters
import com.intellij.rt.coverage.report.api.ReportApi
import com.intellij.rt.coverage.util.ProjectDataLoader
import java.io.File

/**
 * Isolated XML-only reporting entry point; engine APIs are development compile-only dependencies.
 */
internal object CoverageReportMain {
    private const val RECEIPT_OFFSET: Int = 3
    private const val LINE_PERCENT: Long = 95
    private const val BRANCH_PERCENT: Long = 90

    @JvmStatic
    fun main(arguments: Array<String>) {
        require(arguments.size > RECEIPT_OFFSET) {
            "Expected identity, native XML, summary and execution receipts."
        }
        report(
            manifest = File(arguments[0]),
            xml = File(arguments[1]),
            summary = File(arguments[2]),
            receipts = arguments.drop(RECEIPT_OFFSET).map(::File),
        )
    }

    fun report(manifest: File, xml: File, summary: File, receipts: List<File>) {
        val failure =
            measure(
                identity = CoverageIdentity(manifest),
                xml = xml,
                summary = summary,
                receipts = receipts,
            ) {
                CoverageIdentity(manifest)
            }
        if (failure != null) error(failure)
    }

    fun measure(
        identity: CoverageIdentity,
        xml: File,
        summary: File,
        receipts: List<File>,
        revalidate: () -> Unit,
    ): String? {
        val data = identity.verifyReceipts(receipts)
        for (binary in data) {
            val loaded = checkedCoverageEngine { ProjectDataLoader.load(binary) }
            check(loaded.classes.isNotEmpty()) { "Native coverage data contains no classes." }
        }
        xml.parentFile.mkdirs()
        check(!xml.exists() || xml.delete()) { "Cannot remove stale native report." }
        checkedCoverageEngine {
            ReportApi.xmlReport(
                xml,
                "KotlinXmlSigner development coverage",
                data,
                listOf(identity.classRoot),
                listOf(identity.sourceRoot),
                Filters.EMPTY,
            )
        }
        val native = CoverageXml(xml)
        val counters = counters(identity, native)
        val isLinePass = counters.first.passes(LINE_PERCENT)
        val isBranchPass = counters.second.passes(BRANCH_PERCENT)
        val values =
            sortedMapOf(
                "schema" to "coverage-summary-v1",
                "kind" to identity.kind,
                "identitySha256" to coverageHash(identity.file),
                "xmlSha256" to coverageHash(xml),
                "lineCovered" to counters.first.covered.toString(),
                "lineTotal" to counters.first.total.toString(),
                "branchCovered" to counters.second.covered.toString(),
                "branchTotal" to counters.second.total.toString(),
                "requiredLinePercent" to LINE_PERCENT.toString(),
                "requiredBranchPercent" to BRANCH_PERCENT.toString(),
                "linePass" to isLinePass.toString(),
                "branchPass" to isBranchPass.toString(),
            )
        revalidate()
        summary.parentFile.mkdirs()
        summary.writeText(
            values.entries.joinToString("\n", postfix = "\n") { "${it.key}=${it.value}" },
        )
        return if (isLinePass && isBranchPass) {
            null
        } else {
            "Coverage failed: lines ${counters.first.covered}/${counters.first.total}, branches ${counters.second.covered}/${counters.second.total}; require95%/90%."
        }
    }

    private fun counters(
        identity: CoverageIdentity,
        native: CoverageXml,
    ): Pair<CoverageCounter, CoverageCounter> {
        if (identity.kind != "vendor") return native.counter("LINE") to native.counter("BRANCH")
        val fields = identity.fields.getValue("addedLines").split(',')
        val added = fields.map { it.toInt() }
        check(added.size == added.distinct().size && added.all { it > 0 }) {
            "Invalid or duplicated patch ownership lines."
        }
        val selected = native.patchLines(added.toSet())
        return CoverageCounter(
            covered = selected.count { it.instructions.covered > 0 }.toLong(),
            missed = selected.count { it.instructions.covered == 0L }.toLong(),
        ) to
            CoverageCounter(
                covered = selected.sumOf { it.branches.covered },
                missed = selected.sumOf { it.branches.missed },
            )
    }
}
