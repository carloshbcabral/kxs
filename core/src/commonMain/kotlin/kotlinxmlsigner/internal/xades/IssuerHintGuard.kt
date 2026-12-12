package kotlinxmlsigner.internal.xades

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.encoding.parse
import kotlinxmlsigner.internal.crypto.checkDerBounds
import kotlinxmlsigner.internal.signature.rethrowProviderAbort

private const val MAX_HINT_BYTES = 4_096
private const val MAX_HINT_NODES = 1_024
private const val MAX_HINT_DEPTH = 32
private const val MAX_SERIAL_BYTES = 20

/** Validate wire bounds before the shared issuer and serial comparison can traverse the name. */
internal fun checkIssuerHint(encoded: ByteArray, checkpoint: () -> Unit) {
    if (encoded.size !in 1..MAX_HINT_BYTES) invalidHint()
    checkpoint()
    val root = hintDer { Asn1Element.parse(encoded, limit = encoded.size.toLong()) }
    root.checkDerBounds(
        maxNodes = MAX_HINT_NODES,
        maxDepth = MAX_HINT_DEPTH,
        checkpoint = checkpoint,
        reject = ::invalidHint,
    )
    hintDer {
        if (!root.derEncoded.contentEquals(encoded)) invalidHint()
        val serial = root.asSequence().children.lastOrNull()?.asPrimitive() ?: invalidHint()
        if (serial.tag != Asn1Element.Tag.INT) invalidHint()
        val value = serial.content
        if (value.size !in 1..MAX_SERIAL_BYTES || value.first() < 0) invalidHint()
        if (value.first().toInt() == 0 && (value.size == 1 || value[1] >= 0)) invalidHint()
    }
}

private inline fun <T> hintDer(read: () -> T): T =
    try {
        read()
    } catch (failure: Asn1Exception) {
        rethrowProviderAbort(failure)
        invalidHint()
    } catch (failure: IllegalArgumentException) {
        rethrowProviderAbort(failure)
        invalidHint()
    }

private fun invalidHint(): Nothing = semanticReject("ISSUER_SERIAL_V2_INVALID")
