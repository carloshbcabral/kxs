package kotlinxmlsigner.internal.xades.policy

import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame

private const val LITERAL = "https://example.invalid/policy_one?id=a_b"

internal class PolicyUriRulesTest {
    private val server =
        PolicyUriFacts(
            scheme = "https",
            isAbsolute = true,
            isOpaque = false,
            host = "example.invalid",
            hasUserInfo = false,
            hasFragment = false,
        )

    @Test
    fun boundsInputBeforeParsing() {
        val unused = PolicyUriParser { error("Parser called on invalid syntax") }
        for (value in
            listOf(
                "",
                LITERAL.padEnd(PolicyUriRules.MAX_CHARACTERS + 1, 'x'),
                "x ",
                "\u001f",
                "x\u007f",
                "é",
                "\uD800",
            )) {
            assertFalse(PolicyUriRules.isIdentifier(value, unused))
            assertFalse(PolicyUriRules.isLocation(value, unused))
        }
        for (value in
            listOf(
                "!",
                "~",
                "https://Example.invalid/%2f".padEnd(PolicyUriRules.MAX_CHARACTERS, '~'),
            )) {
            val inputs = mutableListOf<String>()
            val parser = PolicyUriParser { input ->
                inputs.add(input)
                null
            }
            assertFalse(PolicyUriRules.isIdentifier(value, parser))
            assertFalse(PolicyUriRules.isLocation(value, parser))
            assertEquals(expected = listOf(value, value), actual = inputs)
        }
    }

    @Test
    fun requiresServerComponents() {
        expect(server, identifier = true, location = true)
        expect(server.copy(host = "[::1]"), identifier = true, location = true)
        expect(server.copy(host = "[fe80::1%25net_1]"), identifier = true, location = true)
        for (facts in
            listOf(
                server.copy(scheme = null),
                server.copy(scheme = "HTTPS"),
                server.copy(scheme = "http"),
                server.copy(isAbsolute = false),
                server.copy(host = null),
                server.copy(host = ""),
                server.copy(host = "bad_host.invalid"),
                server.copy(host = "example.bad_host"),
                server.copy(hasUserInfo = true),
                server.copy(hasFragment = true),
            )) {
            expect(facts, identifier = false, location = false)
        }
    }

    @Test
    fun keepsOpaqueNamesSeparate() {
        val urn = server.copy(scheme = "urn", isOpaque = true, host = null)
        expect(urn, identifier = true, location = false)
        expect(urn.copy(scheme = "URN"), identifier = false, location = false)
        expect(urn.copy(isOpaque = false), identifier = false, location = false)
        expect(urn.copy(hasFragment = true), identifier = false, location = false)
    }

    @Test
    fun propagatesParserExceptions() {
        for (error in
            listOf(IllegalStateException("Parser failure"), CancellationException("Cancelled"))) {
            val parser = PolicyUriParser { throw error }
            for (test in listOf(PolicyUriRules::isIdentifier, PolicyUriRules::isLocation)) {
                val observed =
                    assertFailsWith<IllegalStateException> {
                        assertFalse(test(LITERAL, parser))
                    }
                assertSame(expected = error, actual = observed)
            }
        }
    }

    private fun expect(facts: PolicyUriFacts, identifier: Boolean, location: Boolean) {
        val parser = PolicyUriParser { facts }
        assertEquals(expected = identifier, actual = PolicyUriRules.isIdentifier(LITERAL, parser))
        assertEquals(expected = location, actual = PolicyUriRules.isLocation(LITERAL, parser))
    }
}
