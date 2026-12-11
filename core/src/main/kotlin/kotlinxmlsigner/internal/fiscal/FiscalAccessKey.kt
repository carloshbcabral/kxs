package kotlinxmlsigner.internal.fiscal

private const val ACCESS_KEY_LENGTH = 44
private const val CNPJ_BODY_START = 6
private const val CNPJ_BODY_END = 18
private const val CNPJ_LENGTH = 14
private const val CNPJ_BODY_LENGTH = 12
private const val CNPJ_FIRST_DIGIT_END = 13
private const val MODEL_START = 20
private const val MODEL_END = 22
private const val MINIMUM_WEIGHT = 2
private const val WEIGHT_CYCLE_LENGTH = 8
private const val MODULUS = 11
private const val DECIMAL_RADIX = 10

internal fun isFiscalAccessKey(value: String, model: String): Boolean {
    if (
        value.length != ACCESS_KEY_LENGTH ||
            value.substring(startIndex = MODEL_START, endIndex = MODEL_END) != model
    ) {
        return false
    }
    val hasValidCharacters =
        value.withIndex().all { (index, char) ->
            val isLetterAllowed = index in CNPJ_BODY_START until CNPJ_BODY_END && char in 'A'..'Z'
            char in '0'..'9' || isLetterAllowed
        }
    return hasValidCharacters &&
        fiscalModulo11(value, length = value.lastIndex) == value.last() - '0'
}

internal fun isFiscalCorporateIdentity(value: String): Boolean =
    value.length == CNPJ_LENGTH &&
        value != "00000000000000" &&
        value.take(CNPJ_BODY_LENGTH).all { it in '0'..'9' || it in 'A'..'Z' } &&
        value[CNPJ_BODY_LENGTH] - '0' == fiscalModulo11(value, length = CNPJ_BODY_LENGTH) &&
        value[CNPJ_FIRST_DIGIT_END] - '0' == fiscalModulo11(value, length = CNPJ_FIRST_DIGIT_END)

/** Computes the fiscal digit over a previously checked ASCII prefix. */
internal fun fiscalModulo11(value: String, length: Int): Int {
    val sum =
        (length - 1 downTo 0).withIndex().sumOf { (position, index) ->
            (value[index] - '0') * (MINIMUM_WEIGHT + position % WEIGHT_CYCLE_LENGTH)
        }
    return (MODULUS - sum % MODULUS).takeIf { it < DECIMAL_RADIX } ?: 0
}
