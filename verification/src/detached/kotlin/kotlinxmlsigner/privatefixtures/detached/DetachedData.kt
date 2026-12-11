package kotlinxmlsigner.privatefixtures.detached

import java.security.MessageDigest
import java.security.PublicKey

internal data class DetachedCapture(
    val id: String,
    val xml: String,
    val publicKey: PublicKey,
    val referenceUri: String,
    val content: ByteArray,
)

/** The same binary assets and independent planning-time hashes are used on host and Android. */
internal enum class DetachedBody(val asset: String, val size: Int, val sha256: String) {
    EMPTY(
        asset = "detached/empty.bin",
        size = 0,
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    ALL256(
        asset = "detached/all256.bin",
        size = 256,
        sha256 = "40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880",
    ),
    BOM_CRLF(
        asset = "detached/bom-crlf.bin",
        size = 28,
        sha256 = "08b9aca6f6f46239a564847730c66e28cbda8568250ec0a7892b0fa863ea9f37",
    ),
    OPAQUE_XML(
        asset = "detached/opaque-xml.bin",
        size = 209,
        sha256 = "67688d8ac82a32a7010e55148e411cc6ba459d447c5b11651106b1b3c70b0d67",
    ),
}

internal fun detachedDigest(content: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").digest(content)

internal fun detachedHex(content: ByteArray): String = content.toHexString()

internal fun detachedMutation(content: ByteArray): ByteArray =
    if (content.isEmpty()) {
        byteArrayOf(1)
    } else {
        content.copyOf().also { changed -> changed[0] = (changed[0].toInt() xor 1).toByte() }
    }
