package kotlinxmlsigner.internal.crypto

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1EncapsulatingOctetString
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Structure

private data class Frame(val node: Asn1Element, val depth: Int)

// Awesn1 may recognize DER inside a primitive OCTET STRING, even in an opaque EC scalar.
// Charge the children before scheduling them, including any automatically decoded layer.
internal fun Asn1Element.checkDerBounds(
    maxNodes: Int,
    maxDepth: Int,
    checkpoint: () -> Unit,
    reject: () -> Nothing,
) {
    val pending = ArrayDeque<Frame>()
    pending.addLast(Frame(this, depth = 1))
    var remaining = maxNodes - 1
    while (pending.isNotEmpty()) {
        checkpoint()
        val (node, depth) = pending.removeLast()
        val children =
            when (node) {
                is Asn1Structure -> node.children
                is Asn1EncapsulatingOctetString -> node.children
                is Asn1Primitive -> emptyList()
            }
        if (children.size > remaining || (children.isNotEmpty() && depth >= maxDepth)) reject()
        remaining -= children.size
        for (child in children) pending.addLast(Frame(child, depth + 1))
    }
}
