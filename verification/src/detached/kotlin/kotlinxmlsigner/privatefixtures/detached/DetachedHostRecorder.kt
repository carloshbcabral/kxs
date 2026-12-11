package kotlinxmlsigner.privatefixtures.detached

import java.io.BufferedWriter

/** Canonical ID order is written even when independent shared case groups finish out of order. */
internal class DetachedHostRecorder(private val writer: BufferedWriter) {
    private val rows: MutableMap<Int, DetachedRecord> = HashMap()
    private var next: Int = 1

    fun accept(row: DetachedRecord): Unit {
        val number = row.id.removePrefix("DD").toInt()
        check(row.id == detachedId(number) && number in 1..DETACHED_CASES)
        check(rows.put(number, row) == null)
        while (true) {
            val current = rows[next] ?: break
            writer.write(render(current))
            writer.newLine()
            writer.flush()
            next++
        }
    }

    fun complete(): Unit {
        check(rows.keys == (1..DETACHED_CASES).toSet() && next == DETACHED_CASES + 1)
        check(rows[DETACHED_CASES]?.observation == "NEX_ANDROID_KEYSTORE")
        check(rows.values.count { it.observation.startsWith("NEX_") } == 1)
    }

    private fun render(row: DetachedRecord): String {
        check(row.observation.matches(Regex("[A-Z0-9_.]+")))
        check(
            row.details.none { value ->
                value.any { it == '\t' || it == '\r' || it == '\n' || it == '|' }
            },
        )
        val status = if (row.observation.startsWith("NEX_")) "NOT_EXECUTED" else "PASS"
        return listOf(
                row.id,
                status,
                row.observation,
                row.operations.toString(),
                row.resolverCalls.toString(),
                row.deliveries.toString(),
                row.details.joinToString("|"),
            )
            .joinToString("\t")
    }
}
