package kotlinxmlsigner.privatefixtures.enveloping

import java.security.PrivateKey
import java.util.concurrent.atomic.AtomicInteger
import kotlinxmlsigner.XmlEnvelopingSignatureOptions
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSignatureIdPolicy

internal class EnvelopingRejectionCases(private val fixture: EnvelopingFixture) {
    suspend fun run(): Unit {
        val key = fixture.keys("RSA_2048_01")
        for ((offset, case) in grammarCases().withIndex()) {
            val sentinel = UnavailableEnvelopingKey()
            val result =
                fixture.creator.createEnveloping(
                    xml = case.source,
                    privateKey = sentinel,
                    publicKey = key.public,
                    options = XmlEnvelopingSignatureOptions(case.objectId),
                    idPolicy = case.policy ?: fixture.policy,
                )
            check(rejection(result) == case.expected && sentinel.reads.get() == 0)
            fixture.record(
                "EE" + (FIRST_CASE + offset).toString().padStart(ENVELOPING_CASE_ID_WIDTH, '0'),
                case.expected,
            )
        }
    }

    private fun grammarCases(): List<EnvelopingGrammarCase> =
        invalidIds() +
            listOf(
                EnvelopingGrammarCase(
                    expected = "REFERENCE.UNRESOLVED_REFERENCE",
                    policy = XmlSignatureIdPolicy(),
                ),
                EnvelopingGrammarCase(
                    expected = "REFERENCE.UNRESOLVED_REFERENCE",
                    policy =
                        XmlSignatureIdPolicy(
                            registrations =
                                listOf(
                                    XmlExpandedName(namespaceUri = "urn:wrong", localName = "Id"),
                                ),
                        ),
                ),
                EnvelopingGrammarCase(
                    source = "<r Id=\"$OBJECT_ID\"/>",
                    expected = DUPLICATE_ID,
                ),
                EnvelopingGrammarCase(
                    source = "<r xml:id=\"$OBJECT_ID\"/>",
                    expected = DUPLICATE_ID,
                ),
                EnvelopingGrammarCase(
                    source = """<r><a Id="duplicate"/><b Id="duplicate"/></r>""",
                    expected = DUPLICATE_ID,
                ),
                EnvelopingGrammarCase(source = "<r>", expected = "XML.MALFORMED_XML"),
                EnvelopingGrammarCase(
                    source = "<!DOCTYPE r><r/>",
                    expected = "XML.DTD_FORBIDDEN",
                ),
                EnvelopingGrammarCase(
                    source = "<?xml version=\"1.1\"?><r/>",
                    expected = "XML.UNSUPPORTED_XML_VERSION",
                ),
                EnvelopingGrammarCase(
                    source = "<r><ds:Signature xmlns:ds=\"$ENVELOPING_DS\"/></r>",
                    expected = "SIGNATURE.SIGNATURE_SELECTION",
                ),
            )

    private fun invalidIds(): List<EnvelopingGrammarCase> =
        listOf("", "two words", "p:name", "1first", "invalid\u0000id").map { value ->
            EnvelopingGrammarCase(objectId = value, expected = "REFERENCE.INVALID_ID")
        }

    private companion object {
        const val FIRST_CASE: Int = 61
        const val DUPLICATE_ID: String = "REFERENCE.DUPLICATE_ID"
    }
}

private data class EnvelopingGrammarCase(
    val expected: String,
    val source: String = "<r/>",
    val objectId: String = OBJECT_ID,
    val policy: XmlSignatureIdPolicy? = null,
)

/** Any private-handle access is observable and fails the supposedly public-only preflight. */
internal class UnavailableEnvelopingKey : PrivateKey {
    val reads: AtomicInteger = AtomicInteger()

    override fun getAlgorithm(): String = accessed()

    override fun getFormat(): String? = accessed()

    override fun getEncoded(): ByteArray? = accessed()

    private fun accessed(): Nothing {
        reads.incrementAndGet()
        throw AssertionError("Preflight must reject before consulting a private-key handle.")
    }
}
