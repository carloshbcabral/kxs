package kotlinxmlsigner.privatefixtures.multireference

internal object MultiCapturePlan {
    val ids: List<String> =
        (1..22).map { "A" + it.toString().padStart(2, '0') } +
            listOf("E01", "F08-1", "F08-2", "F09", "F10", "F11", "F12")

    fun targets(id: String): List<String> =
        when (id) {
            "A21" -> {
                (0..MultiTotals.MAXIMUM_TARGET_INDEX).map { "T" + it.toString().padStart(2, '0') }
            }
            "A22" -> {
                listOf("A")
            }
            "K01" -> {
                listOf("A", "B")
            }
            else -> {
                check(id in ids)
                if (id.startsWith("A") && id.drop(1).toInt() % 2 == 0) {
                    listOf("B", "A")
                } else {
                    listOf("A", "B")
                }
            }
        }

    fun recipe(id: String): MultiRecipe {
        check(id in ids || id == "K01")
        return if (id.startsWith("A") && id !in listOf("A21", "A22")) {
            multiRecipes()[(id.drop(1).toInt() - 1) / 2]
        } else {
            multiRecipes().first()
        }
    }
}
