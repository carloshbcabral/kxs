package kotlinxmlsigner.internal.signatureinput

import java.util.Collections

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
    val result = ArrayList<T>(expectedSize)
    for (value in values) {
        require(result.size < maximumEntries) { copyLimitMessage }
        validate(value)
        result.add(value)
    }
    require(result.size == expectedSize) { "$inputName changed during construction." }
    return Collections.unmodifiableList(result)
}
