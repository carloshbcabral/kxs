package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.DIRECT_CRL_BYTES
import kotlinxmlsigner.evidence.certificate.DirectCrlReader
import kotlinxmlsigner.evidence.certificate.permitsDirectCrlIssuerUsage

private const val WIRE_DEPTH = 32
private const val WIRE_NODES = 4_096
private const val TREE_NODES = 8_192
private const val V3 = 3
private const val USAGE_SIZE = 9
private const val ISSUER_USAGE = 5
private const val CRL_USAGE = 6

/** Schema fixtures only. An admitted envelope still needs both issuer signatures. */
internal class DirectCrlWireTest {
    private val algorithm =
        Asn1Sequence(
            listOf(
                pathOid("1.2.840.113549.1.1.11"),
                Asn1Primitive(Asn1Element.Tag.NULL, byteArrayOf()),
            ),
        )
    private val required = listOf(algorithm, pathName("Issuer"), pathTime("491231235959Z"))
    private val update = pathTime("20500101000000Z", Asn1Element.Tag.TIME_GENERALIZED)
    private val versioned = listOf(Asn1.Int(1)) + required
    private val invalid = CertificatePathStatus.INVALID_CERTIFICATE
    private val unsupported = CertificatePathStatus.UNSUPPORTED_CONFIGURATION
    private val signature = Asn1BitString(byteArrayOf(1)).encodeToTlv()

    private fun envelope(
        fields: List<Asn1Element>,
        outer: Asn1Element = algorithm,
        bits: Asn1Element = signature,
    ): ByteArray = Asn1Sequence(listOf(Asn1Sequence(fields), outer, bits)).derEncoded

    private fun checkStatus(bytes: ByteArray, status: CertificatePathStatus) {
        assertEquals(expected = status, actual = assessPath { DirectCrlReader.read(bytes) {} })
    }

    @Test
    fun preservesDatesAndSignedBytes() {
        val wire = DirectCrlReader.read(envelope(required)) {}
        assertNull(wire.expires)
        assertNull(wire.numberHex)
        assertContentEquals(expected = Asn1Sequence(required).derEncoded, actual = wire.signed)
        val updated = DirectCrlReader.read(envelope(versioned + listOf(update))) {}
        assertEquals(expected = Instant.parse("2049-12-31T23:59:59Z"), actual = updated.issued)
        assertEquals(expected = Instant.parse("2050-01-01T00:00:00Z"), actual = updated.expires)
        val wrong = pathTime("20491231235959Z", Asn1Element.Tag.TIME_GENERALIZED)
        checkStatus(envelope(required + listOf(wrong)), invalid)
    }

    @Test
    fun rejectsBadEnvelopes() {
        checkStatus(byteArrayOf(), invalid)
        checkStatus(Asn1Sequence(emptyList()).derEncoded, invalid)
        checkStatus(envelope(emptyList()), invalid)
        checkStatus(envelope(required.dropLast(1)), invalid)
        checkStatus(envelope(required) + byteArrayOf(0), invalid)
        checkStatus(envelope(required, outer = Asn1Sequence(listOf(pathOid("1.2.3")))), invalid)
        checkStatus(envelope(required, bits = Asn1.OctetString(byteArrayOf(1))), invalid)
        checkStatus(
            envelope(required, bits = Asn1BitString(byteArrayOf()).encodeToTlv()),
            CertificatePathStatus.INVALID_SIGNATURE,
        )
        checkStatus(envelope(required + listOf(update, update)), invalid)
    }

    @Test
    fun checksExtensionOwnership() {
        val number = extension("2.5.29.20", Asn1.Int(128), critical = false)
        val wrapper = Asn1.ExplicitlyTagged(0uL) { +Asn1Sequence(listOf(number)) }
        val wire = DirectCrlReader.read(envelope(versioned + listOf(wrapper))) {}
        assertEquals(expected = "80", actual = wire.numberHex)
        checkStatus(envelope(listOf(Asn1.Int(0)) + required), unsupported)
        checkStatus(envelope(required + listOf(wrapper)), unsupported)
        checkStatus(envelope(versioned + listOf(wrapper, wrapper)), invalid)
        val row = Asn1Sequence(listOf(Asn1.Int(1), update, Asn1Sequence(listOf(number))))
        checkStatus(envelope(required + listOf(Asn1Sequence(listOf(row)))), unsupported)
    }

    @Test
    fun checksAllSerialsAndCardinality() {
        val good = Asn1Sequence(listOf(Asn1.Int(128), update))
        fun checkRows(vararg rows: Asn1Element) {
            checkStatus(envelope(versioned + listOf(Asn1Sequence(rows.toList()))), invalid)
        }
        checkRows()
        checkRows(good, good)
        checkRows(good, Asn1Sequence(listOf(Asn1.Int(1))))
        val extra = Asn1Primitive(Asn1Element.Tag.INT, ByteArray(21) { 1 })
        val padded = Asn1Primitive(Asn1Element.Tag.INT, byteArrayOf(0, 1))
        for (bad in listOf(Asn1.Int(0), Asn1.Int(-1), extra, padded, Asn1.Bool(true))) {
            checkRows(good, Asn1Sequence(listOf(bad, update)))
        }
    }

    @Test
    fun boundsWorkAndAllowsAbort() {
        val limit = CertificatePathStatus.INPUT_LIMIT
        checkStatus(ByteArray(DIRECT_CRL_BYTES + 1), limit)
        var nested: Asn1Element = Asn1.Int(1)
        repeat(WIRE_DEPTH) { nested = Asn1Sequence(listOf(nested)) }
        checkStatus(envelope(required + listOf(nested)), limit)
        for (nodes in listOf(WIRE_NODES, TREE_NODES)) {
            val huge = Asn1Sequence(List(nodes) { Asn1.Int(1) })
            checkStatus(envelope(required + listOf(huge)), limit)
        }
        val cancelled = CancellationException("Test checkpoint")
        val thrown =
            assertFailsWith<CancellationException> {
                assessPath { DirectCrlReader.read(envelope(required)) { throw cancelled } }
            }
        assertSame(expected = cancelled, actual = thrown)
    }

    @Test
    fun requiresUsageOnV3() {
        for (version in 0..V3) {
            assertEquals(
                expected = version in 1..2,
                actual = permitsDirectCrlIssuerUsage(version, null),
            )
        }
        for (usage in
            listOf(
                BooleanArray(0),
                BooleanArray(CRL_USAGE) { true },
                BooleanArray(USAGE_SIZE) { it == 0 },
                BooleanArray(USAGE_SIZE) { it == ISSUER_USAGE },
            )) {
            assertEquals(expected = false, actual = permitsDirectCrlIssuerUsage(V3, usage))
        }
        assertEquals(
            expected = true,
            actual = permitsDirectCrlIssuerUsage(V3, BooleanArray(USAGE_SIZE) { it == CRL_USAGE }),
        )
        assertEquals(
            expected = true,
            actual =
                permitsDirectCrlIssuerUsage(
                    V3,
                    BooleanArray(USAGE_SIZE) { it == ISSUER_USAGE || it == CRL_USAGE },
                ),
        )
    }
}
