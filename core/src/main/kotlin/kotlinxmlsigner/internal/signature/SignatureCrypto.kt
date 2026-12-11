package kotlinxmlsigner.internal.signature

import java.security.PublicKey

/** Operation-local seam for controlled failure tests; never exposes provider selection publicly. */
internal interface SignatureCrypto {
    fun verify(
        key: PublicKey,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean

    fun digest(canonicalBytes: ByteArray): ByteArray
}
