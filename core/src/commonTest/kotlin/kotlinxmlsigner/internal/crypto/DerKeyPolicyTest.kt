package kotlinxmlsigner.internal.crypto

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.Asn1
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlinxmlsigner.internal.signature.EcdsaSignatureCurve
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection

/** Structural fixtures only. No real cryptographic operation uses these values. */
internal class DerKeyPolicyTest {
    private val rsa = RsaFields()
    private val ec = EcFields()
    private val rsaProbe = PolicyProbe(SignatureMethod.RSA_SHA256, ByteArray(rsa.width) { 1 })
    private val ecProbe = PolicyProbe(SignatureMethod.ECDSA_SHA256, ec.rawSignature)
    private val badKey = SignatureRejection.KEY_UNUSABLE
    private val badSize = SignatureRejection.KEY_SIZE
    private val invalidCrt = mapOf(3 to 2, 4 to 5, 5 to 1, 6 to 11, 7 to 5, 8 to 11)
    private val mismatch = SignatureRejection.SIGNING_CERTIFICATE_MISMATCH

    @Test
    fun checksRsaWidth() {
        val maximumWidth = 1024
        val large = PolicyProbe(SignatureMethod.RSA_SHA256, ByteArray(maximumWidth) { 1 })
        rsaProbe.acceptPublic(rsa.spki())
        large.acceptPublic(rsa.spki(modulus = rsa.modulus(maximumWidth)))
        rsaProbe.rejectPublic(rsa.spki(modulus = rsa.modulus(first = 0x40)), badSize)
        large.rejectPublic(rsa.spki(modulus = rsa.modulus(maximumWidth + 1, first = 1)), badSize)
        rsaProbe.rejectPublic(rsa.spki(modulus = rsa.modulus(last = 2)), badKey)
        rsaProbe.rejectPublic(rsa.spki(modulus = Asn1.Int(-1)), badKey)
    }

    @Test
    fun checksRsaExponent() {
        val largest = Asn1Integer.fromDecimalString("4294967295").encodeToTlv()
        val excessive = Asn1Integer.fromDecimalString("4294967297").encodeToTlv()
        val positive = 3
        val padded = Asn1Primitive(Asn1Element.Tag.INT, byteArrayOf(0, positive.toByte()))
        rsaProbe.acceptPublic(rsa.spki(exponent = largest))
        for (exponent in
            listOf(Asn1.Int(-1), Asn1.Int(0), Asn1.Int(1), Asn1.Int(2), excessive, padded)) {
            rsaProbe.rejectPublic(rsa.spki(exponent = exponent), badKey)
        }
    }

    @Test
    fun requiresRsaParameters() {
        val rsaOid = rsa.oid
        val missing = Asn1Sequence(listOf(rsaOid))
        val invalid = Asn1Sequence(listOf(rsaOid, Asn1.Int(0)))
        val extra = Asn1Sequence(listOf(rsaOid, rsa.nil, rsa.nil))
        for (algorithm in listOf(missing, invalid, extra)) {
            rsaProbe.rejectPublic(rsa.spki(algorithm = algorithm), badKey)
            rsaProbe.rejectPrivate(
                pkcs8 = rsa.pkcs8(algorithm = algorithm),
                spki = rsa.spki(),
                reason = badKey,
            )
        }
        val swapped = Asn1Sequence(listOf(rsa.exponent, rsa.modulus()))
        rsaProbe.rejectPublic(rsa.envelope(swapped), badSize)
        rsaProbe.rejectPublic(rsa.envelope(Asn1Sequence(listOf(rsa.modulus()))), badKey)
        val excess = Asn1Sequence(listOf(rsa.modulus(), rsa.exponent, rsa.nil))
        rsaProbe.rejectPublic(rsa.envelope(excess), badKey)
    }

    @Test
    fun bindsRsaPrivateKey() {
        val spki = rsa.spki()
        val alternative = 5
        rsaProbe.acceptPrivate(pkcs8 = rsa.pkcs8(), spki = spki)
        rsaProbe.rejectPrivate(
            pkcs8 = rsa.pkcs8(),
            spki = rsa.spki(modulus = rsa.modulus(last = 3)),
            reason = mismatch,
        )
        rsaProbe.rejectPrivate(
            pkcs8 = rsa.pkcs8(),
            spki = rsa.spki(exponent = Asn1.Int(alternative)),
            reason = mismatch,
        )
        rsaProbe.rejectPrivate(
            pkcs8 = rsa.pkcs8(fields = rsa.fields.dropLast(1)),
            spki = spki,
            reason = badKey,
        )
        rsaProbe.rejectPrivate(
            pkcs8 = rsa.pkcs8(fields = rsa.fields + rsa.nil),
            spki = spki,
            reason = badKey,
        )
        rsaProbe.rejectPrivate(
            pkcs8 = rsa.pkcs8(fields = rsa.replaced(index = 0, value = 1)),
            spki = spki,
            reason = badKey,
        )
    }

    @Test
    fun rejectsInvalidCrtValues() {
        val start = 3
        val spki = rsa.spki()
        for (index in start..rsa.fields.lastIndex) {
            val empty = rsa.replaced(index = index, value = 0)
            rsaProbe.rejectPrivate(pkcs8 = rsa.pkcs8(fields = empty), spki = spki, reason = badKey)
        }
        val reducedExponents = listOf(6, 7)
        for (index in reducedExponents) {
            val fields = rsa.replaced(index = index, value = 2)
            rsaProbe.rejectPrivate(pkcs8 = rsa.pkcs8(fields = fields), spki = spki, reason = badKey)
        }
        for ((index, value) in invalidCrt) {
            val fields = rsa.replaced(index = index, value = value)
            rsaProbe.rejectPrivate(pkcs8 = rsa.pkcs8(fields = fields), spki = spki, reason = badKey)
        }
    }

    @Test
    fun checksPointShape() {
        val point = ec.point
        ecProbe.acceptPublic(ec.spki())
        ecProbe.rejectPublic(ec.spki(point.copyOf(point.size - 1)), badKey)
        ecProbe.rejectPublic(ec.spki(point + 0.toByte()), badKey)
        ecProbe.rejectPublic(ec.spki(point.copyOf().also { it[0] = 2 }), badKey)
        ecProbe.rejectPublic(ec.spki(ec.prefix + ByteArray(ec.rawSignature.size)), badKey)
        ecProbe.rejectPublic(ec.spki(ec.prefix + ec.prime + ec.one), badKey)
        ecProbe.rejectPublic(ec.spki(ec.prefix + ec.one + ec.prime), badKey)
        // The last bit of y is zero, so this is legal BIT STRING padding but illegal in SPKI.
        val padded = Asn1Primitive(Asn1Element.Tag.BIT_STRING, byteArrayOf(1) + point)
        ecProbe.rejectPublic(Asn1Sequence(listOf(ec.algorithm, padded)).derEncoded, badKey)
    }

    @Test
    fun checksPrivateScalar() {
        val spki = ec.spki()
        val one = ec.one
        ecProbe.acceptPrivate(pkcs8 = ec.pkcs8(), spki = spki)
        ecProbe.rejectPrivate(pkcs8 = ec.pkcs8(ByteArray(one.size)), spki = spki, reason = badKey)
        ecProbe.rejectPrivate(
            pkcs8 = ec.pkcs8(one.copyOfRange(fromIndex = 1, toIndex = one.size)),
            spki = spki,
            reason = badKey,
        )
        ecProbe.rejectPrivate(pkcs8 = ec.pkcs8(byteArrayOf(0) + one), spki = spki, reason = badKey)
        ecProbe.rejectPrivate(pkcs8 = ec.pkcs8(ec.order), spki = spki, reason = badKey)
        ecProbe.rejectPrivate(pkcs8 = ec.pkcs8(ec.prime), spki = spki, reason = badKey)
    }

    @Test
    fun checksOptionalEcFields() {
        val spki = ec.spki()
        val parameters = ec.parameters
        val point = ec.publicPoint
        val unknown = Asn1.ExplicitlyTagged(0uL) { +ObjectIdentifier("1.3.132.0.10") }
        val duplicate =
            Asn1.ExplicitlyTagged(0uL) {
                +ec.curve
                +ec.curve
            }
        for (invalid in listOf(unknown, duplicate)) {
            ecProbe.rejectPrivate(
                pkcs8 = ec.pkcs8(optional = listOf(invalid)),
                spki = spki,
                reason = badKey,
            )
        }
        ecProbe.acceptPrivate(pkcs8 = ec.pkcs8(optional = listOf(parameters, point)), spki = spki)
        ecProbe.acceptPrivate(pkcs8 = ec.pkcs8(optional = listOf(point)), spki = spki)
        ecProbe.acceptPrivate(pkcs8 = ec.pkcs8(optional = listOf(parameters)), spki = spki)
        for (extra in
            listOf(
                listOf(point, parameters),
                listOf(point, point),
                listOf(parameters, parameters),
            )) {
            ecProbe.rejectPrivate(pkcs8 = ec.pkcs8(optional = extra), spki = spki, reason = badKey)
        }
        ecProbe.rejectPrivate(
            pkcs8 = ec.pkcs8(optional = listOf(ec.otherCurve)),
            spki = spki,
            reason = mismatch,
        )
        ecProbe.rejectPrivate(
            pkcs8 = ec.pkcs8(optional = listOf(ec.otherPoint)),
            spki = spki,
            reason = mismatch,
        )
    }

    @Test
    fun checksWireSignature() {
        val signature = ec.rawSignature
        val spki = ec.spki()
        val reason = SignatureRejection.SIGNATURE_ENCODING
        ecProbe.rejectPublic(spki, reason, signature.copyOf(signature.size - 1))
        ecProbe.rejectPublic(spki, reason, ByteArray(signature.size))
        ecProbe.rejectPublic(spki, reason, ec.order + ec.one)
        rsaProbe.rejectPublic(
            rsa.spki(),
            SignatureRejection.SIGNATURE_WIDTH,
            ByteArray(rsa.width - 1),
        )
    }
}

internal class RsaFields {
    val width = 256
    val oid = ObjectIdentifier("1.2.840.113549.1.1.1").encodeToTlv()
    val nil = Asn1Primitive(Asn1Element.Tag.NULL, byteArrayOf())
    val exponent = Asn1.Int(3)
    private val rsaAlgorithm = Asn1Sequence(listOf(oid, nil))
    val fields =
        listOf(
            Asn1.Int(0),
            modulus(),
            exponent,
            Asn1.Int(7),
            Asn1.Int(11),
            Asn1.Int(5),
            Asn1.Int(7),
            Asn1.Int(3),
            Asn1.Int(9),
        )

    fun modulus(size: Int = width, first: Byte = Byte.MIN_VALUE, last: Byte = 1): Asn1Element {
        val bytes = ByteArray(size)
        bytes[0] = first
        bytes[bytes.lastIndex] = last
        return Asn1.Int(Asn1Integer.fromUnsignedByteArray(bytes))
    }

    fun spki(
        modulus: Asn1Element = modulus(),
        exponent: Asn1Element = this.exponent,
        algorithm: Asn1Element = rsaAlgorithm,
    ): ByteArray = envelope(Asn1Sequence(listOf(modulus, exponent)), algorithm)

    fun envelope(key: Asn1Sequence, algorithm: Asn1Element = rsaAlgorithm): ByteArray =
        Asn1Sequence(listOf(algorithm, Asn1BitString(key.derEncoded).encodeToTlv())).derEncoded

    fun replaced(index: Int, value: Int): List<Asn1Element> =
        fields.toMutableList().apply { this[index] = Asn1.Int(value) }

    fun pkcs8(
        fields: List<Asn1Element> = this.fields,
        algorithm: Asn1Element = rsaAlgorithm,
    ): ByteArray = privateEnvelope(algorithm, Asn1Sequence(fields))
}

internal class EcFields {
    val curve = ObjectIdentifier("1.2.840.10045.3.1.7").encodeToTlv()
    private val oid = ObjectIdentifier("1.2.840.10045.2.1").encodeToTlv()
    val algorithm = Asn1Sequence(listOf(oid, curve))
    val prime = "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF".hexToByteArray()
    val order = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551".hexToByteArray()
    val one = ByteArray(prime.size).apply { this[lastIndex] = 1 }
    private val two = ByteArray(prime.size).apply { this[lastIndex] = 2 }
    val rawSignature = one + two
    val prefix = byteArrayOf(4)
    val point = prefix + one + two
    val parameters = Asn1.ExplicitlyTagged(0uL) { +curve }
    val otherCurve = Asn1.ExplicitlyTagged(0uL) { +ObjectIdentifier("1.3.132.0.34") }
    val publicPoint = Asn1.ExplicitlyTagged(1uL) { +Asn1BitString(point).encodeToTlv() }
    val otherPoint = Asn1.ExplicitlyTagged(1uL) { +Asn1BitString(prefix + two + one).encodeToTlv() }

    fun spki(bytes: ByteArray = point): ByteArray =
        Asn1Sequence(listOf(algorithm, Asn1BitString(bytes).encodeToTlv())).derEncoded

    fun pkcs8(scalar: ByteArray = one, optional: List<Asn1Element> = emptyList()): ByteArray {
        val fields = listOf(Asn1.Int(1), Asn1.OctetString(scalar)) + optional
        return privateEnvelope(algorithm, Asn1Sequence(fields))
    }
}

private fun privateEnvelope(algorithm: Asn1Element, key: Asn1Sequence): ByteArray =
    Asn1Sequence(listOf(Asn1.Int(0), algorithm, Asn1.OctetString(key.derEncoded))).derEncoded

private class PolicyProbe(private val method: SignatureMethod, private val wire: ByteArray) :
    SignaturePrimitives {
    private val crypto = DerSignatureCrypto(primitives = this) {}
    private val message = byteArrayOf(1)
    private val providerValue =
        if (method.isEcdsa) Asn1Sequence(listOf(Asn1.Int(1), Asn1.Int(2))).derEncoded else wire
    private var signs = 0
    private var verifications = 0

    override fun sign(
        scheme: SignatureScheme,
        pkcs8: ByteArray,
        input: ByteArray,
        checkpoint: () -> Unit,
    ): ByteArray {
        signs++
        assertEquals(expected = Sha2.SHA_256, actual = scheme.digest)
        assertEquals(expected = method.isEcdsa, actual = scheme.curve != null)
        return providerValue.copyOf()
    }

    override fun verify(
        scheme: SignatureScheme,
        spki: ByteArray,
        input: ByteArray,
        signature: ByteArray,
        checkpoint: () -> Unit,
    ): Boolean {
        verifications++
        val expected = if (method.isEcdsa) EcdsaSignatureCurve.P256 else null
        assertEquals(expected = Sha2.SHA_256, actual = scheme.digest)
        assertEquals(expected = method.isEcdsa, actual = scheme.curve != null)
        assertEquals(expected = expected, actual = scheme.curve)
        assertContentEquals(expected = providerValue, actual = signature)
        return true
    }

    fun acceptPublic(spki: ByteArray) {
        val signsBefore = signs
        val verificationsBefore = verifications
        assertTrue(
            crypto.verify(key = spki, signedInfo = message, signatureValue = wire, method = method),
        )
        assertEquals(expected = signsBefore, actual = signs)
        assertEquals(expected = verificationsBefore + 1, actual = verifications)
    }

    fun acceptPrivate(pkcs8: ByteArray, spki: ByteArray) {
        val signsBefore = signs
        val verificationsBefore = verifications
        val signed = crypto.sign(pkcs8 = pkcs8, spki = spki, signedInfo = message, method = method)
        assertContentEquals(expected = wire, actual = signed)
        assertEquals(expected = signsBefore + 1, actual = signs)
        assertEquals(expected = verificationsBefore + 1, actual = verifications)
    }

    fun rejectPublic(spki: ByteArray, reason: SignatureRejection, signature: ByteArray = wire) {
        val signsBefore = signs
        val verificationsBefore = verifications
        val failure =
            assertFailsWith<SignatureOperationException> {
                crypto.verify(
                    key = spki,
                    signedInfo = message,
                    signatureValue = signature,
                    method = method,
                )
            }
        assertEquals(expected = reason, actual = failure.reason)
        assertEquals(expected = signsBefore, actual = signs)
        assertEquals(expected = verificationsBefore, actual = verifications)
    }

    fun rejectPrivate(pkcs8: ByteArray, spki: ByteArray, reason: SignatureRejection) {
        val signsBefore = signs
        val verificationsBefore = verifications
        val failure =
            assertFailsWith<SignatureOperationException> {
                crypto.sign(pkcs8 = pkcs8, spki = spki, signedInfo = message, method = method)
            }
        assertEquals(expected = reason, actual = failure.reason)
        assertEquals(expected = signsBefore, actual = signs)
        assertEquals(expected = verificationsBefore, actual = verifications)
    }
}
