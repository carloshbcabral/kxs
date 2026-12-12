package kotlinxmlsigner.internal.crypto

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1EncapsulatingOctetString
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Structure
import at.asitplus.awesn1.encoding.asAsn1BitString
import at.asitplus.awesn1.encoding.decodeToAsn1Integer
import at.asitplus.awesn1.encoding.parse
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signature.rethrowProviderAbort

internal fun requireKey(valid: Boolean) {
    if (!valid) rejectSignature(SignatureRejection.KEY_UNUSABLE)
}

/** All key inputs are small, owned snapshots. Never re-encode a tree before bounding it. */
internal class KeyDer(private val checkpoint: () -> Unit) {
    private data class Frame(val node: Asn1Element, val depth: Int)

    fun sequence(input: ByteArray, fieldCount: IntRange): List<Asn1Element> {
        checkpoint()
        val root = decode { Asn1Element.parse(input, limit = input.size.toLong()) }
        boundTree(root)
        return decode {
            val fields = root.asSequence().children
            requireKey(fields.size in fieldCount)
            requireKey(root.derEncoded.contentEquals(input))
            fields
        }
    }

    // Awesn1 may recognize DER inside a primitive OCTET STRING, even in an opaque EC scalar.
    // Charge the children before scheduling them, including any automatically decoded layer.
    private fun boundTree(root: Asn1Element) {
        val pending = ArrayDeque<Frame>()
        pending.addLast(Frame(root, depth = 1))
        var remaining = MAX_NODES - 1
        while (pending.isNotEmpty()) {
            checkpoint()
            val (node, depth) = pending.removeLast()
            val children =
                when (node) {
                    is Asn1Structure -> node.children
                    is Asn1EncapsulatingOctetString -> node.children
                    is Asn1Primitive -> emptyList()
                }
            requireKey(children.size <= remaining)
            requireKey(children.isEmpty() || depth < MAX_DEPTH)
            remaining -= children.size
            for (child in children) pending.addLast(Frame(child, depth + 1))
        }
    }

    companion object {
        private const val MAX_NODES = 64
        private const val MAX_DEPTH = 40

        fun bits(element: Asn1Element): ByteArray = decode {
            val value = element.asPrimitive().asAsn1BitString()
            requireKey(value.numPaddingBits == 0.toByte())
            value.bitCarryingBytes
        }

        fun positive(element: Asn1Element): ByteArray = decode {
            val integer = element.asPrimitive().decodeToAsn1Integer()
            requireKey(integer.sign == Asn1Integer.Sign.POSITIVE && !integer.isZero())
            integer.magnitude
        }

        inline fun <T> decode(operation: () -> T): T =
            try {
                operation()
            } catch (failure: SignatureOperationException) {
                throw failure
            } catch (failure: Asn1Exception) {
                malformed(failure)
            } catch (failure: IllegalArgumentException) {
                malformed(failure)
            }

        fun malformed(failure: Throwable): Nothing {
            rethrowProviderAbort(failure)
            rejectSignature(SignatureRejection.KEY_UNUSABLE)
        }
    }
}
