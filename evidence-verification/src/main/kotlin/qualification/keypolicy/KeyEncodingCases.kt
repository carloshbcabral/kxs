package qualification.keypolicy

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.parse
import java.math.BigInteger
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import kotlinxmlsigner.evidence.certificate.NativeEcPathKey
import kotlinxmlsigner.evidence.certificate.NativePathValues
import kotlinxmlsigner.evidence.certificate.NativeRsaPathKey
import qualification.evidence.EvidenceObservations

private const val RSA = "1.2.840.113549.1.1.1"
private const val EC = "1.2.840.10045.2.1"
private const val RSA_MIN_BITS = 2_048
private const val RSA_MAX_BITS = 8_192
private const val MAX_EXPONENT_BITS = 32
private const val LONG_WIRE_OID_SEGMENTS = 130
private const val LONG_TEXT_OID_SEGMENTS = 64

internal fun EvidenceObservations.verifyNativeValues() {
    val sample = oid(RSA)
    val number = integer(BigInteger.ONE)
    observed("K01-sequence-shape") { rejects { NativePathValues.sequence(sample, status) } }
    observed("K02-oid-tag") { rejects { NativePathValues.oid(number, status) } }
    observed("K03-integer-tag") { rejects { NativePathValues.integer(sample, status) } }
    observed("K04-oid-wire-budget") {
        val large = oid("1.2" + ".1".repeat(LONG_WIRE_OID_SEGMENTS))
        rejects { NativePathValues.oid(large, status) }
    }
    observed("K05-oid-text-budget") {
        val large = oid("1.2" + ".12".repeat(LONG_TEXT_OID_SEGMENTS))
        rejects { NativePathValues.oid(large, status) }
    }
}

internal fun EvidenceObservations.verifyEnvelope(rsa: RSAPublicKey, ec: ECPublicKey) {
    val rsaPayload = rsaPayload(modulus = rsa.modulus, exponent = rsa.publicExponent)
    val bits = Asn1BitString(rsaPayload).encodeToTlv()
    val nil = Asn1Element.parse("0500".hexToByteArray())
    val rsaAlgorithm = Asn1Sequence(listOf(oid(RSA)))
    observed("K06-rsa-without-parameters") {
        check(
            read(envelope(rsaAlgorithm, bits)) ==
                NativeRsaPathKey(modulus = rsa.modulus, exponent = rsa.publicExponent),
        )
    }
    observed("K07-rsa-with-null") {
        check(
            read(envelope(Asn1Sequence(listOf(oid(RSA), nil)), bits)) ==
                NativeRsaPathKey(modulus = rsa.modulus, exponent = rsa.publicExponent),
        )
    }
    observed("K08-spki-field-count") { rejects { read(Asn1Sequence(listOf(rsaAlgorithm))) } }
    observed("K09-empty-algorithm") { rejects { read(envelope(Asn1Sequence(emptyList()), bits)) } }
    observed("K10-extra-algorithm-field") {
        rejects { read(envelope(Asn1Sequence(listOf(oid(RSA), nil, nil)), bits)) }
    }
    observed("K11-bit-padding") {
        rejects { read(envelope(rsaAlgorithm, Asn1BitString(true).encodeToTlv())) }
    }
    observed("K12-missing-curve") {
        rejects { read(envelope(Asn1Sequence(listOf(oid(EC))), bits)) }
    }
    observed("K13-unknown-curve") {
        rejects { read(envelope(Asn1Sequence(listOf(oid(EC), oid("1.2.3.4"))), bits)) }
    }
    observed("K14-actual-ec-spki") { check(read(Asn1Element.parse(ec.encoded)) is NativeEcPathKey) }
    observed("K15-empty-rsa-payload") {
        rejects { read(envelope(rsaAlgorithm, Asn1BitString(ByteArray(0)).encodeToTlv())) }
    }
    observed("K16-missing-rsa-integer") {
        val payload = Asn1Sequence(listOf(integer(rsa.modulus))).derEncoded
        rejects { read(envelope(rsaAlgorithm, Asn1BitString(payload).encodeToTlv())) }
    }
}

internal fun EvidenceObservations.verifyRsaBounds(rsa: RSAPublicKey) {
    val low = oddWithBitLength(RSA_MIN_BITS)
    val high = oddWithBitLength(RSA_MAX_BITS)
    val odd = rsa.publicExponent
    observed("K17-rsa-minimum-width") {
        check(read(rsaSpki(modulus = low, exponent = odd)) is NativeRsaPathKey)
    }
    observed("K18-rsa-maximum-width") {
        check(read(rsaSpki(modulus = high, exponent = odd)) is NativeRsaPathKey)
    }
    observed("K19-rsa-below-minimum") {
        rejects { read(rsaSpki(modulus = oddWithBitLength(RSA_MIN_BITS - 1), exponent = odd)) }
    }
    observed("K20-rsa-above-maximum") {
        rejects { read(rsaSpki(modulus = oddWithBitLength(RSA_MAX_BITS + 1), exponent = odd)) }
    }
    observed("K21-rsa-even-modulus") {
        rejects { read(rsaSpki(modulus = low.clearBit(0), exponent = odd)) }
    }
    observed("K22-rsa-zero-integer") {
        rejects { read(rsaSpki(modulus = low, exponent = BigInteger.ZERO)) }
    }
    observed("K23-rsa-negative-integer") {
        rejects { read(rsaSpki(modulus = low, exponent = odd.negate())) }
    }
    observed("K24-rsa-single-bit-exponent") {
        rejects { read(rsaSpki(modulus = low, exponent = BigInteger.ONE)) }
    }
    observed("K25-rsa-wide-exponent") {
        rejects { read(rsaSpki(modulus = low, exponent = oddWithBitLength(MAX_EXPONENT_BITS + 1))) }
    }
    observed("K26-rsa-even-exponent") {
        rejects { read(rsaSpki(modulus = low, exponent = odd.clearBit(0))) }
    }
}

private fun oddWithBitLength(bits: Int): BigInteger = BigInteger.ONE.setBit(bits - 1)

private fun rsaSpki(modulus: BigInteger, exponent: BigInteger): Asn1Sequence =
    envelope(
        Asn1Sequence(listOf(oid(RSA))),
        Asn1BitString(rsaPayload(modulus = modulus, exponent = exponent)).encodeToTlv(),
    )

private fun rsaPayload(modulus: BigInteger, exponent: BigInteger): ByteArray =
    Asn1Sequence(listOf(integer(modulus), integer(exponent))).derEncoded

private fun envelope(algorithm: Asn1Sequence, bits: Asn1Element): Asn1Sequence =
    Asn1Sequence(listOf(algorithm, bits))

private fun oid(value: String): Asn1Element = ObjectIdentifier(value).encodeToTlv()

private fun integer(value: BigInteger): Asn1Element =
    Asn1Integer.fromDecimalString(value.toString()).encodeToTlv()
