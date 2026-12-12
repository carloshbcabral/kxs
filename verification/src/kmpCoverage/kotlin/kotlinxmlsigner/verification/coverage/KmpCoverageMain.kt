package kotlinxmlsigner.verification.coverage

import java.io.File

private const val PREPARE_ARGUMENTS = 4
private const val REPORT_ARGUMENTS = 11

/** Development-only entry point. The Gradle graph supplies the independent compiler inventory. */
internal object KmpCoverageMain {
    @JvmStatic
    fun main(arguments: Array<String>) {
        val isPreparation = arguments.firstOrNull() == "prepare"
        require(
            (isPreparation && arguments.size == PREPARE_ARGUMENTS) ||
                (arguments.size == REPORT_ARGUMENTS && arguments.first() == "report"),
        ) {
            "Expected a Gradle inventory, its hash, a scope and the selected measurement inputs."
        }
        val scope = File(arguments[3])
        val product = KmpProduct(File(arguments[1]), arguments[2], scope)
        val identity = File(scope, "identity.txt")
        if (isPreparation) {
            prepare(product, identity)
        } else {
            report(product, identity, arguments.drop(PREPARE_ARGUMENTS))
        }
    }

    private fun prepare(product: KmpProduct, identity: File) {
        if (!identity.exists()) {
            check(
                identity.parentFile.mkdirs() || identity.parentFile.listFiles()?.isEmpty() == true,
            ) {
                "Expected a fresh KMP coverage directory."
            }
            val fields = product.inventory(prepare = true)
            check(identity.createNewFile())
            identity.writeText(
                fields.toSortedMap().entries.joinToString("\n", postfix = "\n") {
                    "${it.key}=${it.value}"
                },
            )
        }
        CoverageIdentity(identity, product.inventory(prepare = false))
    }

    private fun report(product: KmpProduct, identity: File, selection: List<String>) {
        val output = File(selection.last())
        val digest = selection.first()
        fun checkedIdentity(): CoverageIdentity {
            check(coverageHash(identity) == digest) { "Unexpected measured KMP identity." }
            return CoverageIdentity(identity, product.inventory(prepare = false))
        }
        val current = checkedIdentity()
        val run =
            KmpExecutions(
                workload = KmpWorkload.valueOf(selection[5]),
                plan = File(selection[1]),
                planHash = selection[2],
                executions = File(selection[3]),
                executionHash = selection[4],
            )
        check(output.mkdirs()) { "Expected a new coverage output directory." }
        val failure =
            CoverageReportMain.measure(
                identity = current,
                xml = File(output, "native.xml"),
                summary = File(output, "summary.properties"),
                receipts = run.receipts(),
            ) {
                check(current.fields == checkedIdentity().fields) { "KMP product changed." }
                run.verify()
            }
        if (failure != null) error(failure)
    }
}
