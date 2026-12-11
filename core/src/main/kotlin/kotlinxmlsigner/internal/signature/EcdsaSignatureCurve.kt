package kotlinxmlsigner.internal.signature

import java.math.BigInteger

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

    private val order = BigInteger(orderHex, HEX_RADIX)

    val rawBytes: Int
        get() = componentBytes * COMPONENT_COUNT

    fun isInRange(magnitude: ByteArray): Boolean {
        val value = BigInteger(1, magnitude)
        return value.signum() > 0 && value < order
    }
}

private const val HEX_RADIX: Int = 16
private const val COMPONENT_COUNT: Int = 2
