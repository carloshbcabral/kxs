package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.parse
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinxmlsigner.evidence.certificate.BasicOcspResponse
import kotlinxmlsigner.evidence.certificate.OcspCertIdBinding
import kotlinxmlsigner.evidence.certificate.OcspSha256Request
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

/** CertID matching precedes signature and responder authorization. A match alone grants neither. */
internal class OcspIdentifierBoundaryTest {
    private val requestLayers = 4
    private val hashSize = 32
    private val serialIndex = 3
    private val serialLimit = 20
    private val ca = DirectCrlFixture("OCSP binding authority")
    private val target = SignedCertificate.read(ca.target, {})
    private val issuer = SignedCertificate.read(ca.issuer, {})
    private val responder = Asn1.ExplicitlyTagged(1uL) { +ca.name }
    private val produced = pathTime("20260501120000Z", Asn1Element.Tag.TIME_GENERALIZED)
    private val good = Asn1Primitive(contextTag(0uL, constructed = false), byteArrayOf())
    private val fields = requestFields()
    private val single = listOf(Asn1Sequence(fields), good, produced)
    private val invalid = TimestampResponseRejection.INVALID_RESPONSE

    private fun requestFields(): List<Asn1Element> {
        val encoded =
            OcspSha256Request.encode(
                targetCertificate = ca.target,
                issuerCertificate = ca.issuer,
            ) {}
        var current = Asn1Element.parse(encoded)
        repeat(requestLayers) { current = current.asSequence().children.single() }
        return current.asSequence().children
    }

    private fun response(row: List<Asn1Element>) =
        listOf(responder, produced, Asn1Sequence(listOf(Asn1Sequence(row))))

    private fun matches(elements: List<Asn1Element>): Boolean {
        val data = Asn1Sequence(elements)
        val basic = BasicOcspResponse(data, ca.sign(data), emptyList())
        return OcspCertIdBinding.matches(
            response = basic,
            targetCertificate = target,
            issuerCertificate = issuer,
        ) {}
    }

    private fun withFields(values: List<Asn1Element>) =
        response(listOf(Asn1Sequence(values), good, produced))

    private fun replacing(index: Int, field: Asn1Element) =
        withFields(fields.toMutableList().apply { set(index, field) })

    private fun rejected(
        elements: List<Asn1Element>,
        reason: TimestampResponseRejection = invalid,
    ) {
        val failure = assertFailsWith<TimestampResponseException> { matches(elements) }
        assertEquals(expected = reason, actual = failure.reason)
        assertNull(failure.cause)
    }

    @Test
    fun checksHeaderAndRowBounds() {
        val data = response(single)
        val version = Asn1.ExplicitlyTagged(0uL) { +Asn1.Int(0) }
        rejected(listOf(version) + data, TimestampResponseRejection.UNSUPPORTED_VERSION)
        rejected(emptyList())
        rejected(data.dropLast(1))
        rejected(data + listOf(good, produced))
        rejected(listOf(good) + data.drop(1))
        rejected(listOf(responder, good, data.last()))
        rejected(data + good)
        rejected(response(single.dropLast(1)))
        rejected(response(single + listOf(good, good, good)))
        rejected(withFields(fields.dropLast(1)))
    }

    @Test
    fun checksDigestIdentifier() {
        val unsupported = TimestampResponseRejection.UNSUPPORTED_ALGORITHM
        val oid = pathOid("2.16.840.1.101.3.4.2.1")
        val nil = Asn1Primitive(Asn1Element.Tag.NULL, byteArrayOf())
        assertTrue(matches(response(single)))
        assertTrue(matches(replacing(0, Asn1Sequence(listOf(oid, nil)))))
        rejected(replacing(0, Asn1Sequence(listOf(oid, Asn1.Int(0)))), unsupported)
        rejected(replacing(0, Asn1Sequence(listOf(pathOid("1.3.14.3.2.26")))), unsupported)
    }

    @Test
    fun distinguishesHashFailures() {
        for (index in 1..2) {
            assertFalse(matches(replacing(index, Asn1.OctetString(ByteArray(hashSize)))))
            for (size in listOf(0, hashSize - 1, hashSize + 1)) rejected(
                replacing(index, Asn1.OctetString(ByteArray(size))),
            )
        }
    }

    @Test
    fun requiresPositiveBoundedSerial() {
        fun serial(width: Int) = Asn1Primitive(Asn1Element.Tag.INT, ByteArray(width) { 1 })
        assertFalse(matches(replacing(serialIndex, serial(serialLimit))))
        for (number in
            listOf(Asn1.Bool(true), serial(serialLimit + 1), Asn1.Int(0), Asn1.Int(-1))) {
            rejected(replacing(serialIndex, number))
        }
    }
}
