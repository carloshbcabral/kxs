package kotlinxmlsigner.privatefixtures.multisignature

import java.io.BufferedWriter

internal class AppendHostRecorder(private val writer: BufferedWriter) {
    private val expected = AppendPlan.ids + "K01"
    private var position = 0
    private var creations = 0
    private var verifications = 0

    fun accept(row: AppendRow): Unit {
        check(position < expected.size && row.id == expected[position])
        val isOpaque = row.id == "K01"
        check(row.status == if (isOpaque) "NOT_EXECUTED_PLATFORM_CAPABILITY" else "PASS")
        val counts =
            AppendCounts(creation = row.creationCalls, verification = row.verificationCalls)
        check(
            counts ==
                if (isOpaque) {
                    AppendCounts(creation = 0, verification = 0)
                } else {
                    AppendPlan.expected(row.id)
                },
        )
        check(row.details.none { it.any { character -> character in "|\t\r\n" } })
        val fields =
            listOf(
                row.id,
                row.status,
                row.creationCalls.toString(),
                row.verificationCalls.toString(),
                "0",
                (row.creationCalls + row.verificationCalls).toString(),
                row.details.joinToString("|"),
            )
        writer.append(fields.joinToString("\t"))
        writer.newLine()
        writer.flush()
        position++
        creations += row.creationCalls
        verifications += row.verificationCalls
    }

    fun complete(): Unit =
        check(
            position == AppendTotals.ROWS &&
                creations == AppendTotals.CREATIONS &&
                verifications == AppendTotals.VERIFICATIONS,
        )
}
