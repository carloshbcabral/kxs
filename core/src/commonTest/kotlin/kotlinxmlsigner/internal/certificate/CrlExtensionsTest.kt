package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.parse
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame

private const val NUMBER_OID = "2.5.29.20"
private const val REASON_OID = "2.5.29.21"
private const val OTHER_OID = "1.2.3"
private const val MAX_NUMBER_BYTES = 20
private const val MAX_DEPTH = 32
private const val MAX_NODES = 4_096

private fun wrapped(vararg extensions: Asn1Element) =
    Asn1.ExplicitlyTagged(0uL) { +Asn1Sequence(extensions.toList()) }

private fun reason(code: Int) =
    extension(
        oid = REASON_OID,
        value = Asn1Primitive(Asn1Element.Tag.ENUM, byteArrayOf(code.toByte())),
        critical = false,
    )

internal class CrlExtensionsTest {
    private val malformed = CertificatePathStatus.INVALID_CERTIFICATE
    private val unsupported = CertificatePathStatus.UNSUPPORTED_CONFIGURATION
    private val other = extension(OTHER_OID, Asn1.Int(1), critical = false)
    private val number = extension(NUMBER_OID, Asn1.Int(1), critical = false)

    @Test
    fun readsUnsignedNumbers() {
        val limit = "7f" + "ff".repeat(MAX_NUMBER_BYTES - 1)
        val cases =
            listOf(
                Asn1.Int(0) to "00",
                Asn1.Int(1) to "01",
                Asn1.Int(128) to "80",
                Asn1Primitive(Asn1Element.Tag.INT, limit.hexToByteArray()) to limit,
            )
        for ((value, expected) in cases) {
            val row = extension(NUMBER_OID, value, critical = false)
            val wrapper = Asn1Element.parse(wrapped(other, row).derEncoded)
            assertEquals(expected = expected, actual = CrlExtensions.list(wrapper) {})
        }
        assertNull(CrlExtensions.list(wrapped(other)) {})
    }

    @Test
    fun decodesEveryDirectReason() {
        val codes =
            mapOf(
                0 to CrlReason.UNSPECIFIED,
                1 to CrlReason.KEY_COMPROMISE,
                2 to CrlReason.CA_COMPROMISE,
                3 to CrlReason.AFFILIATION_CHANGED,
                4 to CrlReason.SUPERSEDED,
                5 to CrlReason.CESSATION_OF_OPERATION,
                6 to CrlReason.CERTIFICATE_HOLD,
                9 to CrlReason.PRIVILEGE_WITHDRAWN,
                10 to CrlReason.AA_COMPROMISE,
            )
        for ((code, expected) in codes) {
            val rows = Asn1Sequence(listOf(reason(code), other))
            val sequence = Asn1Element.parse(rows.derEncoded)
            assertEquals(expected = expected, actual = CrlExtensions.entry(sequence) {})
        }
        assertNull(CrlExtensions.entry(Asn1Sequence(listOf(other))) {})
    }

    @Test
    fun rejectsMalformedEnvelopes() {
        val valid = Asn1Sequence(listOf(number))
        val wrong = Asn1.ExplicitlyTagged(1uL) { +valid }
        val repeated =
            Asn1.ExplicitlyTagged(0uL) {
                +valid
                +valid
            }
        for (wrapper in listOf(valid, wrong, repeated, wrapped(), wrapped(Asn1.Int(1)))) {
            assertEquals(
                expected = malformed,
                actual = assessPath { CrlExtensions.list(wrapper) {} },
            )
        }
        val empty = Asn1Sequence(emptyList())
        val oid = pathOid(OTHER_OID)
        val octets = Asn1.OctetString(Asn1.Int(1).derEncoded)
        val rows =
            listOf(
                empty,
                Asn1Sequence(listOf(oid)),
                Asn1Sequence(listOf(Asn1.Int(1), octets)),
                Asn1Sequence(listOf(oid, Asn1.Int(1))),
                Asn1Sequence(listOf(oid, Asn1.Int(1), octets)),
                Asn1Sequence(listOf(oid, Asn1.Bool(false), octets)),
                Asn1Sequence(
                    listOf(oid, Asn1Primitive(Asn1Element.Tag.BOOL, byteArrayOf(1)), octets),
                ),
                Asn1Sequence(listOf(oid, Asn1.Bool(true), octets, octets)),
            )
        for (row in rows) {
            assertEquals(
                expected = malformed,
                actual = assessPath { CrlExtensions.list(wrapped(row)) {} },
            )
        }
        assertEquals(expected = malformed, actual = assessPath { CrlExtensions.entry(empty) {} })
    }

    @Test
    fun rejectsWrongContextAndRepeats() {
        val duplicates =
            listOf(wrapped(number, number), wrapped(number, other, other), wrapped(reason(1)))
        for (wrapper in duplicates) {
            assertEquals(
                expected = malformed,
                actual = assessPath { CrlExtensions.list(wrapper) {} },
            )
        }
        val entries =
            listOf(listOf(number), listOf(reason(0), reason(1)), listOf(reason(1), other, other))
        for (rows in entries) {
            val sequence = Asn1Sequence(rows)
            assertEquals(
                expected = malformed,
                actual = assessPath { CrlExtensions.entry(sequence) {} },
            )
        }
    }

    @Test
    fun rejectsUnsupportedScope() {
        val scoped = listOf("2.5.29.27", "2.5.29.28", "2.5.29.46")
        for (oid in scoped) {
            val value = extension(oid, Asn1.Int(1), critical = false)
            val wrapper = wrapped(number, value)
            assertEquals(
                expected = unsupported,
                actual = assessPath { CrlExtensions.list(wrapper) {} },
            )
        }
        val critical = extension("1.2.4", Asn1.Int(1))
        val issuer = extension("2.5.29.29", Asn1Sequence(emptyList()), critical = false)
        val duplicate = Asn1Sequence(listOf(other, extension(OTHER_OID, Asn1.Int(1))))
        assertEquals(
            expected = malformed,
            actual = assessPath { CrlExtensions.entry(duplicate) {} },
        )
        val removed = reason(8)
        for (row in listOf(issuer, critical, removed)) {
            val sequence = Asn1Sequence(listOf(other, row))
            assertEquals(
                expected = unsupported,
                actual = assessPath { CrlExtensions.entry(sequence) {} },
            )
        }
    }

    @Test
    fun rejectsInvalidNumbers() {
        val tooLong = ByteArray(MAX_NUMBER_BYTES + 1) { 1 }
        val cases =
            listOf(
                Asn1.Int(-1),
                Asn1.Bool(true),
                Asn1Primitive(Asn1Element.Tag.INT, byteArrayOf()),
                Asn1Primitive(Asn1Element.Tag.INT, byteArrayOf(0, 1)),
                Asn1Primitive(Asn1Element.Tag.INT, tooLong),
            )
        for (value in cases) {
            val row = extension(NUMBER_OID, value, critical = false)
            assertEquals(
                expected = malformed,
                actual = assessPath { CrlExtensions.list(wrapped(row)) {} },
            )
        }
    }

    @Test
    fun rejectsInvalidReasons() {
        val cases =
            listOf(
                reason(-1),
                reason(7),
                reason(11),
                extension(REASON_OID, Asn1.Int(1), critical = false),
                extension(
                    REASON_OID,
                    Asn1Primitive(Asn1Element.Tag.ENUM, byteArrayOf(0, 1)),
                    critical = false,
                ),
            )
        for (row in cases) {
            val sequence = Asn1Sequence(listOf(row))
            assertEquals(
                expected = malformed,
                actual = assessPath { CrlExtensions.entry(sequence) {} },
            )
        }
    }

    @Test
    fun boundsUnknownValues() {
        val truncated = Asn1.Int(1).derEncoded.dropLast(1).toByteArray()
        val trailing = Asn1.Int(1).derEncoded + Asn1.Int(2).derEncoded
        for (bytes in listOf(byteArrayOf(), truncated, trailing)) {
            val row = Asn1Sequence(listOf(pathOid(OTHER_OID), Asn1.OctetString(bytes)))
            val wrapper = wrapped(number, row)
            assertEquals(
                expected = malformed,
                actual = assessPath { CrlExtensions.list(wrapper) {} },
            )
        }
        var nested = Asn1Sequence(emptyList())
        repeat(MAX_DEPTH) { nested = Asn1Sequence(listOf(nested)) }
        val broad = Asn1Sequence(List(MAX_NODES) { Asn1.Int(1) })
        for (value in listOf(nested, broad)) {
            val row = extension(OTHER_OID, value, critical = false)
            val sequence = Asn1Sequence(listOf(reason(1), row))
            val status = assessPath { CrlExtensions.entry(sequence) {} }
            assertEquals(expected = CertificatePathStatus.INPUT_LIMIT, actual = status)
        }
    }

    @Test
    fun propagatesCancellation() {
        val cancelled = CancellationException()
        var calls = 0
        val actual =
            assertFailsWith<CancellationException> {
                CrlExtensions.list(wrapped(number)) {
                    if (++calls == 2) throw cancelled
                }
            }
        assertSame(expected = cancelled, actual = actual)
        val sequence = Asn1Sequence(listOf(reason(1)))
        assertFailsWith<CancellationException> { CrlExtensions.entry(sequence) { throw cancelled } }
    }
}
