package kotlinxmlsigner.verification.coverage

import java.io.File

private const val AGGREGATE_EXECUTIONS = 53

// A new regression corpus changes the aggregate contract and requires requalification.
internal enum class KmpWorkload(val executions: Int) {
    UNIT(1),
    AGGREGATE(AGGREGATE_EXECUTIONS),
}

private val receiptKeys =
    setOf("schema", "identity", "corpus", "data", "dataSha256", "log", "logSha256")

/** Freeze the exact ordered workload and every observed output before reading native coverage. */
internal class KmpExecutions(
    workload: KmpWorkload,
    private val plan: File,
    private val planHash: String,
    private val executions: File,
    private val executionHash: String,
) {
    private val labels = lines(plan, planHash)
    private val pins = lines(executions, executionHash)
    private val receiptFiles = pins.map { absoluteFile(it.substringAfter('\t', "")) }

    init {
        check(labels.size == workload.executions && labels.first() == "kmp-jvm-tests") {
            "Incomplete or unexpected KMP workload."
        }
    }

    private val initial = snapshot()

    fun receipts(): List<File> = receiptFiles

    fun verify() {
        check(
            lines(plan, planHash) == labels && lines(executions, executionHash) == pins,
        ) {
            "Coverage workload changed during reporting."
        }
        check(initial == snapshot()) { "Coverage execution changed during reporting." }
    }

    private fun snapshot(): Map<File, String> {
        check(receiptFiles.size == labels.size) { "Missing or extra KMP coverage executions." }
        val hashes = mutableMapOf<File, String>()
        val binaries = mutableSetOf<String>()
        for ((index, path) in receiptFiles.withIndex()) {
            val digest = coverageHash(path)
            check(digest == pins[index].substringBefore('\t')) {
                "Unexpected coverage receipt hash."
            }
            check(hashes.put(path, digest) == null) { "Repeated coverage receipt." }
            val record = coverageRecord(path, "coverage-receipt-v1")
            check(record.keys == receiptKeys && record["corpus"] == labels[index]) {
                "Coverage receipt differs from the selected workload."
            }
            for (key in listOf("log", "data")) {
                val file = absoluteFile(record.getValue(key))
                val hash = coverageHash(file)
                check(hash == record.getValue(key + "Sha256") && hashes.put(file, hash) == null) {
                    "Altered or repeated coverage output."
                }
            }
            check(binaries.add(record.getValue("dataSha256"))) { "Repeated coverage data." }
        }
        return hashes
    }
}

private fun absoluteFile(path: String): File {
    val file = File(path)
    check(file.isAbsolute && file.isFile && file.canonicalFile == file) {
        "Expected an absolute path to a regular coverage file."
    }
    return file
}

private fun lines(file: File, digest: String): List<String> {
    check(file.isFile && coverageHash(file) == digest) { "Unexpected workload digest." }
    val lines = file.readLines()
    check(
        lines.isNotEmpty() && lines.none(String::isBlank) && lines.distinct().size == lines.size,
    ) {
        "Invalid or repeated workload entries."
    }
    return lines
}
