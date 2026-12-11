package kotlinxmlsigner.privatefixtures.enveloping

import kotlinxmlsigner.XmlEnvelopingSignatureOptions
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureLimits

internal class EnvelopingBudgetCases(private val fixture: EnvelopingFixture) {
    suspend fun run(): Unit {
        val key = fixture.keys("RSA_2048_01")
        for ((offset, case) in cases().withIndex()) {
            val sentinel = UnavailableEnvelopingKey()
            val result =
                case.creator.createEnveloping(
                    xml = "<r/>",
                    privateKey = sentinel,
                    publicKey = key.public,
                    options = XmlEnvelopingSignatureOptions(OBJECT_ID),
                    idPolicy = fixture.policy,
                )
            val observed = rejection(result)
            check(observed == case.expected && sentinel.reads.get() == 0) {
                "EE${FIRST_CASE + offset}: expected=${case.expected}; observed=$observed; privateReads=${sentinel.reads.get()}"
            }
            fixture.record(
                "EE" + (FIRST_CASE + offset).toString().padStart(ENVELOPING_CASE_ID_WIDTH, '0'),
                case.expected,
            )
        }
    }

    private fun cases(): List<EnvelopingBudgetCase> =
        listOf(
            EnvelopingBudgetCase(
                XmlSignatureCreator(xmlLimits = XmlLimits(maxInputBytes = 0)),
                "XML.INPUT_LIMIT",
            ),
            EnvelopingBudgetCase(
                XmlSignatureCreator(xmlLimits = XmlLimits(maxOutputBytes = 0)),
                "XML.OUTPUT_LIMIT",
            ),
            EnvelopingBudgetCase(
                XmlSignatureCreator(xmlLimits = XmlLimits(maxDepth = 1)),
                "XML.DEPTH_LIMIT",
            ),
            EnvelopingBudgetCase(
                XmlSignatureCreator(xmlLimits = XmlLimits(maxNodes = 0)),
                "XML.NODE_LIMIT",
            ),
            signatureCase(XmlSignatureLimits(maxReferences = 0), "REFERENCE_COUNT_LIMIT"),
            signatureCase(
                XmlSignatureLimits(maxTransformsPerReference = 0),
                "TRANSFORM_COUNT_LIMIT",
            ),
            signatureCase(XmlSignatureLimits(maxSignatureBytes = 0), "VALUE_LIMIT"),
            signatureCase(XmlSignatureLimits(maxDigestLexicalCharacters = 0), "VALUE_LIMIT"),
            signatureCase(XmlSignatureLimits(maxReferenceBytes = 0), "REFERENCE_BYTES_LIMIT"),
            signatureCase(XmlSignatureLimits(maxCanonicalBytes = 0), "CANONICAL_BYTES_LIMIT"),
        )

    private fun signatureCase(
        limits: XmlSignatureLimits,
        reason: String,
    ): EnvelopingBudgetCase =
        EnvelopingBudgetCase(XmlSignatureCreator(signatureLimits = limits), "SIGNATURE.$reason")

    private companion object {
        const val FIRST_CASE: Int = 75
    }
}

private data class EnvelopingBudgetCase(val creator: XmlSignatureCreator, val expected: String)
