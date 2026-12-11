package kotlinxmlsigner.privatefixtures.multireference

/** Predeclared call counts; constructors are intentionally separate from signature operations. */
internal object MultiPlan {
    val ids: List<String> =
        positive().keys.toList() +
            mutations().keys +
            guards().keys +
            constructors().keys +
            budgets().keys +
            lifecycle().keys
    private val expected: Map<String, MultiCounts> =
        positive() + mutations() + guards() + constructors() + budgets() + lifecycle()

    fun expected(id: String): MultiCounts =
        if (id == "K01") {
            MultiCounts(creation = 1, verification = 2, constructors = 0)
        } else {
            checkNotNull(expected[id])
        }

    private fun positive(): Map<String, MultiCounts> =
        linkedMapOf(
            "A01" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A02" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A03" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A04" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A05" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A06" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A07" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A08" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A09" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A10" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A11" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A12" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A13" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A14" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A15" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A16" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A17" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A18" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A19" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A20" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A21" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "A22" to MultiCounts(creation = 1, verification = 1, constructors = 0),
        )

    private fun mutations(): Map<String, MultiCounts> =
        linkedMapOf(
            "B01" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "B02" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "B03" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "B04" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "B05" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "B06" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "B07" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "B08" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "B09" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "B10" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "B11" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "B12" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "B13" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "B14" to MultiCounts(creation = 0, verification = 1, constructors = 0),
        )

    private fun guards(): Map<String, MultiCounts> =
        linkedMapOf(
            "C01" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C02" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C03" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C04" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C05" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C06" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C07" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C08" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C09" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C10" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C11" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C12" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C13" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C14" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C15" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C16" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C17" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C18" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C19" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C20" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C21" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C22" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C23" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "C24" to MultiCounts(creation = 1, verification = 0, constructors = 0),
        )

    private fun constructors(): Map<String, MultiCounts> =
        linkedMapOf(
            "D01" to MultiCounts(creation = 0, verification = 0, constructors = 1),
            "D02" to MultiCounts(creation = 0, verification = 0, constructors = 1),
        )

    private fun budgets(): Map<String, MultiCounts> =
        linkedMapOf(
            "E01" to MultiCounts(creation = 1, verification = 1, constructors = 0),
            "E02" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "E03" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "E04" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "E05" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "E06" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "E07" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "E08" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "E09" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "E10" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "E11" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "E12" to MultiCounts(creation = 0, verification = 1, constructors = 0),
        )

    private fun lifecycle(): Map<String, MultiCounts> =
        linkedMapOf(
            "F01" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "F02" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "F03" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "F04" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "F05" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "F06" to MultiCounts(creation = 0, verification = 1, constructors = 0),
            "F07" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "F08" to MultiCounts(creation = 2, verification = 4, constructors = 0),
            "F09" to MultiCounts(creation = 2, verification = 2, constructors = 0),
            "F10" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "F11" to MultiCounts(creation = 1, verification = 1, constructors = 0),
            "F12" to MultiCounts(creation = 1, verification = 2, constructors = 0),
            "F13" to MultiCounts(creation = 1, verification = 0, constructors = 0),
            "F14" to MultiCounts(creation = 1, verification = 0, constructors = 0),
        )
}
