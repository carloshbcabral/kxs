package kotlinxmlsigner.internal.xades

import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.certificate.PathFixture
import kotlinxmlsigner.internal.certificate.pathName

private const val SUBJECT = "Test issuer"
private const val INVALID_HINT = "ISSUER_SERIAL_V2_INVALID"
private const val MAX_TEXT = 128
private const val OVERSIZED = 4_097
private const val MAX_LEAVES = 1_021
private const val LAYERS = 32

internal class ProfileIssuerTest {
    @Test
    fun comparesFullSerialMagnitude() {
        val serial = Asn1Integer.fromTwosComplement("00e099870cc6ec4ccc".hexToByteArray())
        assertTrue(matchesSerial("  +00016184115224879320268 ", serial))
        assertFalse(matchesSerial("16184115224879320269", serial))
        assertFalse(matchesSerial("-16184115224879320268", serial))
        assertFalse(matchesSerial("0", serial))
        assertFalse(matchesSerial("9".repeat(MAX_TEXT), serial))
        for (invalid in listOf("", "+", "--1", "1 2", "9".repeat(MAX_TEXT + 1))) {
            val failure =
                assertFailsWith<ProfileSemanticFailure> {
                    assertFalse(matchesSerial(invalid, serial))
                }
            assertEquals(expected = "ISSUER_SERIAL_INVALID", actual = failure.code)
        }
    }

    @Test
    fun rejectsAmbiguousNames() {
        val issuer = PathFixture(SUBJECT)
        val identity = DerProfileCertificate(issuer.issue(issuer)) {}
        assertTrue(identity.matchesIssuer("cn=  TEST   ISSUER ") { "1" })
        assertFalse(identity.matchesIssuer("CN=Another") { "1" })
        val invalid =
            assertFailsWith<ProfileSemanticFailure> {
                assertFalse(identity.matchesIssuer("bad") { error("Unexpected serial access") })
            }
        assertEquals(expected = "ISSUER_NAME_INVALID", actual = invalid.code)
        val serial =
            assertFailsWith<ProfileSemanticFailure> {
                assertFalse(identity.matchesIssuer("CN=Another") { "bad" })
            }
        assertEquals(expected = "ISSUER_SERIAL_INVALID", actual = serial.code)
        for (text in listOf("CN=#12", "CN=one\\,two", "SN=Smith", "CN=Å")) {
            val failure =
                assertFailsWith<ProfileSemanticFailure> {
                    val _ = ClassicIssuer.parse(text)
                }
            assertEquals(expected = XmlXadesProfileStatus.UNSUPPORTED, actual = failure.status)
        }
    }

    @Test
    fun preservesRdnOrder() {
        val group = pathName(value = "kxs", type = "2.5.4.10")
        val issuer = Asn1Sequence(group.children + pathName(SUBJECT).children)
        assertTrue(ClassicIssuer.parse("CN=Test Issuer,O=KXS").matches(issuer))
        assertFalse(ClassicIssuer.parse("O=KXS,CN=Test Issuer").matches(issuer))
        assertFalse(ClassicIssuer.parse("CN=Test Issuer+O=KXS").matches(issuer))
    }

    @Test
    fun composesAdmittedNames() {
        assertEquals(
            expected = "ÀéÇãöÅÿ",
            actual = composeIssuerText("A\u0300e\u0301C\u0327a\u0303o\u0308A\u030ay\u0308"),
        )
        assertEquals(expected = "Áêù", actual = composeIssuerText("A\u0341e\u0302u\u0340"))
        val unsupported =
            assertFailsWith<ProfileSemanticFailure> {
                val _ = IssuerNameRules.directoryString("A\u0303\u0301", ::composeIssuerText)
            }
        assertEquals(expected = XmlXadesProfileStatus.UNSUPPORTED, actual = unsupported.status)
    }

    @Test
    fun limitsHintNodesBeforeMatching() {
        // Three nodes are reserved for the root, the names container and the serial.
        fun encoded(count: Int): ByteArray {
            val names = Asn1Sequence(List(count) { Asn1.Int(1) })
            return Asn1Sequence(listOf(names, Asn1.Int(1))).derEncoded
        }
        checkIssuerHint(encoded(MAX_LEAVES)) {}
        val failure =
            assertFailsWith<ProfileSemanticFailure> {
                checkIssuerHint(encoded(MAX_LEAVES + 1)) {}
            }
        assertEquals(expected = INVALID_HINT, actual = failure.code)
    }

    @Test
    fun rejectsNonMinimalHintFields() {
        // Keep the valid name and positive serial while changing only their DER representation.
        val name = Asn1.ExplicitlyTagged(4uL) { +pathName(SUBJECT) }
        val names = Asn1Sequence(listOf(name))
        val valid = Asn1Sequence(listOf(names, Asn1.Int(1))).derEncoded
        checkIssuerHint(valid) {}
        val extended =
            "3081".hexToByteArray() + valid.copyOfRange(fromIndex = 1, toIndex = valid.size)
        val padded =
            byteArrayOf(valid.first(), (valid[1] + 1).toByte()) +
                names.derEncoded +
                "02020001".hexToByteArray()
        for (bytes in listOf(extended, padded)) {
            val failure =
                assertFailsWith<ProfileSemanticFailure> {
                    checkIssuerHint(bytes) {}
                }
            assertEquals(expected = INVALID_HINT, actual = failure.code)
        }
    }

    @Test
    fun validatesBoundedHints() {
        val issuer = PathFixture(SUBJECT)
        val identity = DerProfileCertificate(issuer.issue(issuer)) {}
        val name = Asn1.ExplicitlyTagged(4uL) { +pathName(SUBJECT) }
        val names = Asn1Sequence(listOf(name))
        fun hint(serial: Int): ByteArray = Asn1Sequence(listOf(names, Asn1.Int(serial))).derEncoded
        identity.checkIssuerSerialV2(hint(1))
        val mismatch =
            assertFailsWith<ProfileSemanticFailure> {
                identity.checkIssuerSerialV2(hint(2))
            }
        assertEquals(expected = "ISSUER_SERIAL_V2_INCONSISTENT", actual = mismatch.code)
        var deep = names
        repeat(LAYERS) { deep = Asn1Sequence(listOf(deep)) }
        val malformed =
            listOf(
                byteArrayOf(),
                ByteArray(OVERSIZED),
                hint(0),
                hint(1) + 0.toByte(),
                Asn1Sequence(listOf(deep, Asn1.Int(1))).derEncoded,
            )
        for (bytes in malformed) {
            val failure =
                assertFailsWith<ProfileSemanticFailure> { identity.checkIssuerSerialV2(bytes) }
            assertEquals(expected = INVALID_HINT, actual = failure.code)
        }
    }
}
