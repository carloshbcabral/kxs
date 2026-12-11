package kotlinxmlsigner.internal.signatureinput

/** Validates a bounded caller list before allocating and privately owning its copied storage. */
internal fun <T> signatureInputCopy(
    values: List<T>,
    maximumEntries: Int,
    inputName: String,
    validate: (T) -> Unit,
): List<T> {
    require(maximumEntries >= 0) { "$inputName copy limit must be non-negative." }
    val expectedSize = values.size
    val copyLimitMessage = "$inputName exceeds its construction copy limit."
    require(expectedSize <= maximumEntries) { copyLimitMessage }
    var validated = 0
    for (value in values) {
        require(validated < maximumEntries) { copyLimitMessage }
        validate(value)
        validated++
    }
    require(validated == expectedSize) { "$inputName changed during construction." }
    return buildList(expectedSize) {
        for (value in values) {
            require(size < maximumEntries) { copyLimitMessage }
            validate(value)
            add(value)
        }
        require(size == expectedSize) { "$inputName changed during construction." }
    }
}
