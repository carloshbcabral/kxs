package kotlinxmlsigner.internal.crypto

import dev.whyoleg.cryptography.CryptographyProvider
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlCanonicalizer
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureOperationException

internal class DigestOracleTest {
    private val messageLengths = listOf(0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 4097)

    @Test
    fun matchesJca() {
        val provider = CryptographyProvider.Default.get(dev.whyoleg.cryptography.algorithms.SHA256)
        assertTrue(provider::class.java.name.startsWith("dev.whyoleg.cryptography.providers.jdk."))
        val hashes = ReferenceDigests {}
        for (length in messageLengths) {
            val input = ByteArray(length) { it.toByte() }
            val before = input.copyOf()
            for (algorithm in Sha2.entries) {
                val oracle =
                    MessageDigest.getInstance(algorithm.name.replace(oldChar = '_', newChar = '-'))
                assertContentEquals(
                    expected = oracle.digest(before),
                    actual = hashes.digest(algorithm, input),
                )
                assertContentEquals(expected = before, actual = input)
            }
        }
    }

    @Test
    fun readsCorrectedParser() {
        val source = "<?pi data?><𐀀 z='2' a='1'/>"
        val canonical = "<?pi data?>\n" + """<𐀀 a="1" z="2"></𐀀>"""
        val processor = XmlCanonicalizer()
        runBlocking {
            assertEquals(
                expected = canonical,
                actual = processor.canonicalizeDocument(source).decodeToString(),
            )
            assertContentEquals(
                expected = canonical.encodeToByteArray(),
                actual = processor.canonicalizeDocument(source.encodeToByteArray()),
            )
            assertEquals(
                expected = "<?π data?>\n<r></r>",
                actual = processor.canonicalizeDocument("<?π data?><r/>").decodeToString(),
            )
            assertFailsWith<XmlProcessingException> { processor.canonicalizeDocument("<:r/>") }
            assertFailsWith<XmlProcessingException> { processor.canonicalizeDocument("<r></x>") }
        }
    }

    @Test
    fun requiresCanonicalBase64() {
        assertContentEquals(
            expected = byteArrayOf(1),
            actual =
                SignatureBase64.decode(
                    lexical = "AQ==",
                    maximumLexicalCharacters = 4,
                    maximumDecodedBytes = 1,
                ) {},
        )
        for (invalid in listOf("AR==", "AQ=", "=Q==")) {
            assertFailsWith<SignatureOperationException> {
                SignatureBase64.decode(
                    lexical = invalid,
                    maximumLexicalCharacters = 4,
                    maximumDecodedBytes = 1,
                ) {}
            }
        }
        assertFailsWith<SignatureOperationException> {
            SignatureBase64.decode(
                lexical = "AQ==",
                maximumLexicalCharacters = 4,
                maximumDecodedBytes = 0,
            ) {}
        }
    }
}
