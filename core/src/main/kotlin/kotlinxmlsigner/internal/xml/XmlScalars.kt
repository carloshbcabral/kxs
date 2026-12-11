package kotlinxmlsigner.internal.xml

private const val SUPPLEMENTARY_START: Int = 0x10000
private const val SURROGATE_BITS: Int = 10

/** Leave lone units intact so each caller applies its own XML rejection reason. */
internal fun String.xmlCodePointAt(index: Int): Int {
    val first = this[index]
    if (!first.isHighSurrogate() || index + 1 == length || !this[index + 1].isLowSurrogate()) {
        return first.code
    }
    val second = this[index + 1]
    val high = first - Char.MIN_HIGH_SURROGATE
    val low = second - Char.MIN_LOW_SURROGATE
    return SUPPLEMENTARY_START + (high shl SURROGATE_BITS) + low
}

internal fun xmlCodePointWidth(value: Int): Int = if (value < SUPPLEMENTARY_START) 1 else 2
