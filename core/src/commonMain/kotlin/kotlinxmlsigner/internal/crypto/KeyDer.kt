package kotlinxmlsigner.internal.crypto

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Integer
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
    fun sequence(
        input: ByteArray,
        fieldCount: IntRange,
        inspect: (Asn1Element) -> Unit = {},
    ): List<Asn1Element> {
        checkpoint()
        val root = decode { Asn1Element.parse(input, limit = input.size.toLong()) }
        root.checkDerBounds(maxNodes = MAX_NODES, maxDepth = MAX_DEPTH, checkpoint = checkpoint) {
            rejectSignature(SignatureRejection.KEY_UNUSABLE)
        }
        inspect(root)
        return decode {
            val fields = root.asSequence().children
            requireKey(fields.size in fieldCount)
            requireKey(root.derEncoded.contentEquals(input))
            fields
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
