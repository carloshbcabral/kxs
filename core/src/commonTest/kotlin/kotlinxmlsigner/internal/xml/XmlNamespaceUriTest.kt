package kotlinxmlsigner.internal.xml

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection

/** Namespace spelling checks on XML characters, independent of name resolution or retrieval. */
internal class XmlNamespaceUriTest {
    @Test
    fun checksSchemeAndBody() {
        admit("A:x", "Z:y", "a:v", "z:w", "xAZaz09+.-:v", "x:/", "x:?v", "x:é")
        reject("", "relative", ":v", "x:", "x:#id", "9:v", "@:v", "[:v", "{:v", "é:v")
        reject("x_:v", "x/:v", "x;:v", "x :v", "x:bad value", "x:\u00A0", "x:\u2003")
    }

    @Test
    fun checksEscapesWithinComponents() {
        admit("x:%09%af%AF", "x:/a%20b?%aF#%Fa", "x://reg%40istry/")
        reject("x:%", "x:%0", "x:%/0", "x:%0:", "x:%G0", "x:%0g", "x:%@0", "x:%0`")
        reject("x:/%2?0", "x:/?%F#A", "x:v#%z0", "x://user%X0@host/")
    }

    @Test
    fun separatesComponentDelimiters() {
        admit("x:[a]/@?[]#b", "x:/path@v?q[]#f[]?", "x:/path#frag?query", "x:/?#")
        admit("x://registry_name:abc/path", "x:///a", "x://h?[v]")
        reject("x://", "x:/a[b]", "x:/?a b", "x:v#bad#fragment", "x:/#a b", "x://h]/")
    }

    @Test
    fun requiresAnAddressInBrackets() {
        admit("x://[::]", "x://user:info@[::1]/", "x://user%20a@[::1]?q")
        reject("x://[]", "x://[::1", "x://[::1/path]", "x://h[::1]", "x://user%GG@[::1]")
        reject("x://u@@[::1]", "x://[::1]x", "x://[::1]:one", "x://[::1]:2147483648")
    }

    @Test
    fun checksIpv6GroupsAndDottedTail() {
        admit("x://[1:2:3:4:5:6:7:ffff]", "x://[1:2:3:4:5:6:7::]", "x://[::1:2:3:4:5:6:7]")
        admit("x://[1:2:3:4:5:6:0.9.10.255]", "x://[::FFFF:192.0.2.1]")
        reject("x://[1:2:3:4:5:6:7]", "x://[1:2:3:4:5:6:7:8:9]", "x://[1:2:3:4:5:6::7:8]")
        reject("x://[:1::2]", "x://[1::2::3]", "x://[::12345]", "x://[gh::]", "x://[::abcd:]")
        reject("x://[192.0.2.1::]", "x://[::192.0.2.1:1]", "x://[::192.0.2.256]")
    }

    @Test
    fun checksScopeAndPort() {
        admit("x://[fe80::1%azAZ09_.]:0", "x://[::1]:2147483647", "x://[::1]:")
        admit("x://[1:2:3:4:5:6:7:8]/%20::v")
        reject("x://[fe80::1%]", "x://[::1%a-b]", "x://[::1%a@]", "x://[::1%a~]")
        reject("x://[::1]:-1", "x://[::1]:+1", "x://[::1]:1a")
    }

    @Test
    fun checksDecimalOctetsInRange() {
        val authority = "[::ffff:001.2.3.255]:443"
        val tail = authority.indexOf("001") until authority.indexOf(']')
        assertTrue(authority.dottedAddress(tail))
        val invalid =
            listOf(
                "",
                "1.2.3",
                ".1.2.3",
                "1..2.3",
                "1.2.3.",
                "1.2.3.4.5",
                "256.2.3.4",
                "1.2.a.4",
                "1.2.3.4:",
            )
        for (address in invalid) assertFalse(address.dottedAddress(address.indices), address)
    }

    @Test
    fun readerPreservesExactSpelling() {
        val uri = "X://[::1]:80/a%2Fb?x=%41#frag"
        val xml = "<p:r xmlns:p='$uri' p:a='1'/>"
        val root = assertIs<XmlElement>(SecureXmlReader.read(xml, XmlLimits()) {}.children.single())
        assertEquals(expected = uri, actual = root.name.namespaceUri)
        assertEquals(expected = uri, actual = root.attributes.single().name.namespaceUri)
        assertEquals(
            expected = XmlNamespace(prefix = "p", uri = uri),
            actual = root.namespaces.single(),
        )
        val failure =
            assertFailsWith<XmlProcessingException> {
                SecureXmlReader.read("<p:r xmlns:p='x:/%0G'/>", XmlLimits()) {}
            }
        assertEquals(expected = XmlRejection.INVALID_NAMESPACE, actual = failure.reason)
    }

    private fun admit(vararg uris: String) {
        for (uri in uris) assertTrue(isAbsoluteNamespaceUri(uri), uri)
    }

    private fun reject(vararg uris: String) {
        for (uri in uris) assertFalse(isAbsoluteNamespaceUri(uri), uri)
    }
}
