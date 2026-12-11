package kotlinxmlsigner.privatefixtures.multisignature

/** Frozen public attempts; old fixture generation is not hidden in these totals. */
internal object AppendPlan {
    private val expected: Map<String, AppendCounts> =
        linkedMapOf<String, AppendCounts>().apply {
            for (number in 1..AppendTotals.POSITIVE_CASES) {
                put(
                    "P" + number.toString().padStart(2, '0'),
                    AppendCounts(creation = 1, verification = 2),
                )
            }
            put("S01", AppendCounts(creation = 0, verification = 3))
            for (number in 2..AppendTotals.SELECTION_CASES) {
                put(
                    "S" + number.toString().padStart(2, '0'),
                    AppendCounts(creation = 0, verification = 2),
                )
            }
            for (number in 1..AppendTotals.TAMPER_CASES) {
                put(
                    "T" + number.toString().padStart(2, '0'),
                    AppendCounts(creation = 0, verification = 2),
                )
            }
            for (number in 1..AppendTotals.GUARD_CASES) {
                put(
                    "N" + number.toString().padStart(2, '0'),
                    AppendCounts(creation = 1, verification = 0),
                )
            }
            for (number in 1..AppendTotals.QUOTA_CASES) {
                val verifications =
                    if (number == 1 || number >= AppendTotals.QUOTA_CASES - 1) 2 else 0
                put(
                    "Q" + number.toString().padStart(2, '0'),
                    AppendCounts(creation = 1, verification = verifications),
                )
            }
        }
    val ids: List<String> = expected.keys.toList()
    val captures: List<String> = ids.filter {
        it.startsWith("P") || it in setOf("Q01", "Q07", "Q08")
    }

    init {
        check(ids.size == AppendTotals.SHARED)
        check(expected.values.sumOf { it.creation } == AppendTotals.CREATIONS)
        check(expected.values.sumOf { it.verification } == AppendTotals.VERIFICATIONS)
        check(captures.size == AppendTotals.CAPTURES)
    }

    fun expected(id: String): AppendCounts =
        if (id == "K01") {
            AppendCounts(creation = 1, verification = 2)
        } else {
            checkNotNull(expected[id])
        }
}
