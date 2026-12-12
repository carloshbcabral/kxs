package kotlinxmlsigner.internal.xades

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlinxmlsigner.XmlClassicEpesPolicy
import kotlinxmlsigner.internal.xades.policy.PolicyUriRules

private const val IDENTIFIER = "urn:test:classic"
private const val LOCATION = "https://policy.example/v1"
private const val LIMIT = 1_048_576

internal class ClassicPolicyUriTest {
    @Test
    fun acceptsLiteralServerNames() {
        for (value in
            listOf(
                "https://a",
                "https://123:",
                "https://a-b.Example./?x[]=1",
                "https://00001.002.3.4:2147483647/x%20y",
                "https://[::1]:443/",
                "https://[fe80::1%25eth_0.1]/",
                "https://[::ffff:192.0.2.1]?a=@",
                LOCATION.padEnd(PolicyUriRules.MAX_CHARACTERS, 'a'),
            )) {
            val policy =
                XmlClassicEpesPolicy(
                    identifier = value,
                    permittedSpuri = value,
                    document = byteArrayOf(0),
                )
            assertEquals(expected = value, actual = policy.identifier)
            assertEquals(expected = value, actual = policy.permittedSpuri)
        }
    }

    @Test
    fun rejectsAmbiguousAuthorities() {
        for (authority in
            listOf(
                "",
                ":443",
                "@host",
                "user@host",
                "a_b",
                "a..b",
                "host-.test",
                "-host",
                "a.1",
                "a.1c",
                "127.0.0.1.",
                "1.2.3.256",
                "001.2.3",
                "a:+1",
                "a:2147483648",
                "a:%30",
                "%61",
                "[::1]x",
                "[::1%]",
                "[::1]:x",
                "::1",
            )) {
            rejects("https://$authority/path")
        }
    }

    @Test
    fun restrictsSchemesAndComponents() {
        for (uri in
            listOf(
                "",
                "urn:",
                "urn:/a",
                "urn://a",
                "URN:a",
                "http://a",
                "https:a",
                "https:/a",
                "https://a/b#",
                "urn:a#test",
                "urn:a b",
                "urn:é",
                "urn:a%",
                "https://a/p[x]",
                LOCATION.padEnd(PolicyUriRules.MAX_CHARACTERS + 1, 'x'),
            )) {
            rejects(uri)
        }
        for (uri in listOf("urn:?x", "urn:kxs:[x]", "urn:%2Ftest")) {
            val policy =
                XmlClassicEpesPolicy(
                    identifier = uri,
                    permittedSpuri = LOCATION,
                    document = byteArrayOf(0),
                )
            assertEquals(expected = uri, actual = policy.identifier)
            rejectsLocation(uri)
        }
    }

    @Test
    fun copiesBoundedBytes() {
        val bytes = ByteArray(LIMIT)
        val policy =
            XmlClassicEpesPolicy(
                identifier = IDENTIFIER,
                permittedSpuri = LOCATION,
                document = bytes,
            )
        bytes.fill(1)
        assertTrue(
            policy.matchesDigest(byteArrayOf(1)) { owned, claimed ->
                assertContentEquals(expected = byteArrayOf(1), actual = claimed)
                owned.size == LIMIT && owned.all { it.toInt() == 0 }
            },
        )
        for (input in listOf(byteArrayOf(), ByteArray(LIMIT + 1))) {
            val fault =
                assertFailsWith<IllegalArgumentException> {
                    val _ =
                        XmlClassicEpesPolicy(
                            identifier = IDENTIFIER,
                            permittedSpuri = LOCATION,
                            document = input,
                        )
                }
            assertEquals(
                expected = "The local policy document is empty or exceeds the EPES byte limit.",
                actual = fault.message,
            )
        }
    }

    private fun rejects(value: String) {
        val fault =
            assertFailsWith<IllegalArgumentException>(value) {
                val _ =
                    XmlClassicEpesPolicy(
                        identifier = value,
                        permittedSpuri = "",
                        document = byteArrayOf(),
                    )
            }
        assertEquals(expected = "Unsupported expected policy identifier.", actual = fault.message)
        rejectsLocation(value)
    }

    private fun rejectsLocation(value: String) {
        val fault =
            assertFailsWith<IllegalArgumentException>(value) {
                val _ =
                    XmlClassicEpesPolicy(
                        identifier = IDENTIFIER,
                        permittedSpuri = value,
                        document = byteArrayOf(),
                    )
            }
        assertEquals(expected = "Unsupported permitted policy location.", actual = fault.message)
    }
}
