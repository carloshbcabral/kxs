package kotlinxmlsigner.internal.crypto

/** Returns a fresh array filled by the platform CSPRNG or throws on failure. */
internal expect fun secureRandomBytes(size: Int): ByteArray

internal inline fun secureRandomBuffer(size: Int, fill: (ByteArray) -> Unit): ByteArray {
    require(size >= 0) { "The random byte count must be non-negative." }
    val bytes = ByteArray(size)
    // Native providers require a valid address, which an empty array cannot supply.
    if (bytes.isNotEmpty()) {
        fill(bytes)
    }
    return bytes
}
