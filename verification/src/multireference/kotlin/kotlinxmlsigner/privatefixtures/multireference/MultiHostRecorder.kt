package kotlinxmlsigner.privatefixtures.multireference

import java.io.BufferedWriter

internal class MultiHostRecorder(private val writer: BufferedWriter) {
    private val expected = MultiPlan.ids + "K01"
    private var position = 0
    private var creation = 0
    private var verification = 0
    private var constructors = 0

    fun accept(row: MultiRow): Unit {
        check(position < expected.size && row.id == expected[position])
        val isOpaque = row.id == "K01"
        check(row.status == if (isOpaque) "NOT_EXECUTED_PLATFORM_CAPABILITY" else "PASS")
        val counts =
            MultiCounts(
                creation = row.creationCalls,
                verification = row.verificationCalls,
                constructors = row.constructorChecks,
            )
        check(counts == if (isOpaque) MultiCounts(0, 0, 0) else MultiPlan.expected(row.id))
        check(row.details.none { it.any { character -> character in "|\t\r\n" } })
        writer.append(
            listOf(
                    row.id,
                    row.status,
                    row.creationCalls.toString(),
                    row.verificationCalls.toString(),
                    row.constructorChecks.toString(),
                    (row.creationCalls + row.verificationCalls).toString(),
                    row.details.joinToString("|"),
                )
                .joinToString("\t"),
        )
        writer.newLine()
        writer.flush()
        position++
        creation += row.creationCalls
        verification += row.verificationCalls
        constructors += row.constructorChecks
    }

    fun complete(): Unit {
        check(
            position == MultiTotals.ROWS_WITH_OPAQUE &&
                creation == MultiTotals.HOST_CREATIONS &&
                verification == MultiTotals.HOST_VERIFICATIONS &&
                constructors == MultiTotals.CONSTRUCTORS,
        )
    }
}
