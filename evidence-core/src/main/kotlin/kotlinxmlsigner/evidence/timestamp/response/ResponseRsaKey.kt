package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.encoding.asAsn1BitString
import java.security.interfaces.RSAPublicKey

internal object ResponseRsaKey {
    fun check(element: Asn1Element, key: RSAPublicKey, operation: ResponseOperation) {
        val bits =
            responseNative(TimestampResponseRejection.DISALLOWED_KEY) {
                element.asPrimitive().asAsn1BitString()
            }
        if (bits.numPaddingBits != 0.toByte()) {
            rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
        }
        // This BIT STRING has the known RSAPublicKey schema. Parse its original bytes with the
        // native codec rather than relying on the certificate factory's integer interpretation.
        val fields =
            ResponseDer.sequence(
                ResponseDer.parse(
                    bytes = bits.bitCarryingBytes,
                    limits = operation.limits,
                    checkpoint = operation.checkpoint,
                    budget = operation.budget,
                ),
            )
        if (fields.size != 2) {
            rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
        }
        val modulus = positive(fields.first())
        val exponent = positive(fields.last())
        val expectedModulus =
            responseNative(TimestampResponseRejection.DISALLOWED_KEY) {
                Asn1Integer.fromTwosComplement(key.modulus.toByteArray())
            }
        val expectedExponent =
            responseNative(TimestampResponseRejection.DISALLOWED_KEY) {
                Asn1Integer.fromTwosComplement(key.publicExponent.toByteArray())
            }
        if (modulus != expectedModulus || exponent != expectedExponent) {
            rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
        }
        operation.checkpoint()
    }

    private fun positive(element: Asn1Element): Asn1Integer {
        val value = ResponseDer.integer(element)
        if (value.sign != Asn1Integer.Sign.POSITIVE || value.isZero()) {
            rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
        }
        return value
    }
}
