package kotlinxmlsigner.internal.signature

/** Named-curve subgroup orders and XMLDSig component widths; no curve arithmetic is implemented. */
internal enum class EcdsaSignatureCurve(val componentBytes: Int, orderHex: String) {
    P256(
        componentBytes = 32,
        orderHex = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
    ),
    P384(
        componentBytes = 48,
        orderHex =
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
    ),
    P521(
        componentBytes = 66,
        orderHex =
            "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409",
    );

    private val order = orderHex.hexToByteArray()

    val rawBytes: Int
        get() = componentBytes * COMPONENT_COUNT

    fun isInRange(magnitude: ByteArray): Boolean {
        // The DER decoder and the fixed-width wire format may supply different zero padding.
        val start = magnitude.indexOfFirst { it != 0.toByte() }
        val size = magnitude.size - start
        return when {
            start < 0 -> false
            size == order.size -> belowOrder(magnitude, start)
            else -> size < order.size
        }
    }

    private fun belowOrder(magnitude: ByteArray, start: Int): Boolean {
        for (index in order.indices) {
            val octet = magnitude[start + index].toUByte()
            val limit = order[index].toUByte()
            if (octet != limit) return octet < limit
        }
        return false
    }
}

private const val COMPONENT_COUNT: Int = 2
