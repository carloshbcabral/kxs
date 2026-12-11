package kotlinxmlsigner.internal.signature

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.decodeToAsn1Integer
import at.asitplus.awesn1.encoding.parse
import at.asitplus.awesn1.ensureSize

/** Bounded format-only helpers; the suspending operation owns worker dispatch and checkpoints. */
internal object EcdsaSignatureFormat {
    fun toXml(
        der: ByteArray,
        curve: EcdsaSignatureCurve,
        limits: EcdsaFormatLimits = EcdsaFormatLimits(),
        checkpoint: () -> Unit = {},
    ): ByteArray {
        val snapshot = snapshot(der, limits)
        checkpoint()
        checkOutput(curve.rawBytes.toLong(), limits)
        val fields =
            ecdsaFormatNative(EcdsaFormatRejection.INVALID_DER) {
                Asn1Element.parse(snapshot, limit = snapshot.size.toLong()).asSequence().children
            }
        checkpoint()
        if (fields.size != ECDSA_COMPONENT_COUNT) {
            rejectEcdsaFormat(EcdsaFormatRejection.INVALID_DER)
        }
        val output = ByteArray(curve.rawBytes)
        for ((index, field) in fields.withIndex()) {
            val magnitude = decodedMagnitude(field, curve)
            checkpoint()
            // Native padding also truncates: decodedMagnitude must reject excess width first.
            magnitude
                .ensureSize(curve.componentBytes)
                .copyInto(
                    destination = output,
                    destinationOffset = index * curve.componentBytes,
                )
        }
        checkpoint()
        return output
    }

    fun toDer(
        xml: ByteArray,
        curve: EcdsaSignatureCurve,
        limits: EcdsaFormatLimits = EcdsaFormatLimits(),
        checkpoint: () -> Unit = {},
    ): ByteArray {
        val snapshot = snapshot(xml, limits)
        if (snapshot.size != curve.rawBytes) {
            rejectEcdsaFormat(EcdsaFormatRejection.INVALID_XML_LENGTH)
        }
        checkpoint()
        val fields = mutableListOf<Asn1Element>()
        repeat(ECDSA_COMPONENT_COUNT) { index ->
            val magnitude =
                snapshot.copyOfRange(
                    fromIndex = index * curve.componentBytes,
                    toIndex = (index + 1) * curve.componentBytes,
                )
            checkMagnitude(magnitude, curve)
            fields.add(
                ecdsaFormatNative(EcdsaFormatRejection.NATIVE_FAILURE) {
                    Asn1.Int(Asn1Integer.fromUnsignedByteArray(magnitude))
                },
            )
            checkpoint()
        }
        val tree = ecdsaFormatNative(EcdsaFormatRejection.NATIVE_FAILURE) { Asn1Sequence(fields) }
        checkOutput(tree.overallLengthLong, limits)
        checkpoint()
        val output = ecdsaFormatNative(EcdsaFormatRejection.NATIVE_FAILURE) { tree.derEncoded }
        checkpoint()
        return output
    }

    private fun snapshot(input: ByteArray, limits: EcdsaFormatLimits): ByteArray {
        if (input.size > limits.maxInputBytes) {
            rejectEcdsaFormat(EcdsaFormatRejection.INPUT_LIMIT)
        }
        return input.copyOf()
    }

    private fun decodedMagnitude(field: Asn1Element, curve: EcdsaSignatureCurve): ByteArray {
        val value =
            ecdsaFormatNative(EcdsaFormatRejection.INVALID_DER) {
                field.asPrimitive().decodeToAsn1Integer()
            }
        if (value.sign != Asn1Integer.Sign.POSITIVE || value.isZero()) {
            rejectEcdsaFormat(EcdsaFormatRejection.INVALID_COMPONENT)
        }
        val magnitude = value.magnitude
        checkMagnitude(magnitude, curve)
        return magnitude
    }

    private fun checkMagnitude(magnitude: ByteArray, curve: EcdsaSignatureCurve) {
        if (magnitude.size > curve.componentBytes || !curve.isInRange(magnitude)) {
            rejectEcdsaFormat(EcdsaFormatRejection.INVALID_COMPONENT)
        }
    }

    private fun checkOutput(size: Long, limits: EcdsaFormatLimits) {
        if (size > limits.maxOutputBytes.toLong()) {
            rejectEcdsaFormat(EcdsaFormatRejection.OUTPUT_LIMIT)
        }
    }
}

private const val ECDSA_COMPONENT_COUNT: Int = 2
