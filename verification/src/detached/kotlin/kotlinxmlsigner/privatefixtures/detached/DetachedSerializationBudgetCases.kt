package kotlinxmlsigner.privatefixtures.detached

import java.util.Base64
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureLimits

internal class DetachedSerializationBudgetCases(private val fixture: DetachedFixture) {
    private val support = DetachedBudgetSupport(fixture)

    suspend fun run(): Unit {
        xmlBounds()
        valueBounds()
    }

    private suspend fun xmlBounds(): Unit {
        check(support.original.xml.encodeToByteArray().size == DETACHED_XML_BYTES)
        val exactInput =
            support.verify(
                config = DetachedBudgetConfig(xml = XmlLimits(maxInputBytes = DETACHED_XML_BYTES)),
            )
        detachedValid(probe = exactInput, content = support.original.content)
        fixture.done(
            number = 163,
            observation = "SIGNATURE_XML_INPUT_BYTES_EXACT_VALID",
            probes = listOf(exactInput),
        )
        val shortInput =
            support.verify(
                config =
                    DetachedBudgetConfig(xml = XmlLimits(maxInputBytes = DETACHED_XML_BYTES - 1)),
            )
        detachedVerificationFailure(probe = shortInput, expected = "XML.INPUT_LIMIT", calls = 0)
        fixture.done(number = 164, observation = "XML.INPUT_LIMIT", probes = listOf(shortInput))
        val exactOutput =
            support.create(
                config = DetachedBudgetConfig(xml = XmlLimits(maxOutputBytes = DETACHED_XML_BYTES)),
            )
        check(exactOutput.xml.encodeToByteArray().size == DETACHED_XML_BYTES)
        fixture.done(number = 165, observation = "SIGNATURE_XML_OUTPUT_BYTES_EXACT_VALID")
        val outputCode =
            support.rejectCreation(
                config =
                    DetachedBudgetConfig(xml = XmlLimits(maxOutputBytes = DETACHED_XML_BYTES - 1)),
                expected = "XML.OUTPUT_LIMIT",
            )
        fixture.done(number = 166, observation = outputCode)
    }

    private suspend fun valueBounds(): Unit {
        val exactSignature =
            DetachedBudgetConfig(
                signature =
                    XmlSignatureLimits(
                        maxTransformsPerReference = 0,
                        maxSignatureBytes = DETACHED_BINARY_BYTES,
                    ),
            )
        val created = support.create(exactSignature)
        val positive = support.verify(config = exactSignature, xml = created.xml)
        detachedValid(probe = positive, content = support.original.content)
        fixture.done(
            number = 167,
            observation = "SIGNATURE_VALUE_BYTES_EXACT_VALID",
            operations = 2,
            probes = listOf(positive),
        )
        pairFailure(
            number = 168,
            config =
                DetachedBudgetConfig(
                    signature =
                        XmlSignatureLimits(
                            maxTransformsPerReference = 0,
                            maxSignatureBytes = DETACHED_BINARY_BYTES - 1,
                        ),
                ),
        )
        val exactDigest =
            DetachedBudgetConfig(
                signature =
                    XmlSignatureLimits(
                        maxTransformsPerReference = 0,
                        maxDigestLexicalCharacters = DIGEST_CHARACTERS,
                    ),
            )
        val digestCreated = support.create(exactDigest)
        val digestPositive = support.verify(config = exactDigest, xml = digestCreated.xml)
        detachedValid(probe = digestPositive, content = support.original.content)
        fixture.done(
            number = 171,
            observation = "DIGEST_LEXICAL_BYTES_EXACT_VALID",
            operations = 2,
            probes = listOf(digestPositive),
        )
        pairFailure(
            number = 172,
            config =
                DetachedBudgetConfig(
                    signature =
                        XmlSignatureLimits(
                            maxTransformsPerReference = 0,
                            maxDigestLexicalCharacters = DIGEST_CHARACTERS - 1,
                        ),
                ),
        )
    }

    private suspend fun pairFailure(number: Int, config: DetachedBudgetConfig): Unit {
        val creation = support.rejectCreation(config = config, expected = "SIGNATURE.VALUE_LIMIT")
        val verification = support.verify(config)
        detachedVerificationFailure(probe = verification, expected = creation, calls = 0)
        val additional = encodingProbes(number)
        val probes = listOf(verification) + additional
        val isSignature = number == SIGNATURE_FAILURE_ROW
        val creationName =
            if (isSignature) "SIGNATURE_BYTE_CAP_CREATE" else "DIGEST_LEXICAL_CAP_CREATE"
        val names =
            if (isSignature) {
                listOf("SIGNATURE_BYTE_CAP_VERIFY", "SIGNATURE_VALUE_MALFORMED")
            } else {
                listOf(
                    "DIGEST_LEXICAL_CAP_VERIFY",
                    "DIGEST_VALUE_MALFORMED",
                    "DIGEST_VALUE_SHORT31",
                    "DIGEST_VALUE_LONG33",
                )
            }
        fixture.done(
            number = number,
            observation =
                if (isSignature) {
                    "SIGNATURE_VALUE_LIMIT_AND_ENCODING_REJECTIONS"
                } else {
                    "DIGEST_LEXICAL_LIMIT_AND_ENCODING_REJECTIONS"
                },
            operations = 2 + additional.size,
            probes = probes,
            details = listOf("$creationName=$creation") + detachedRejectedDetails(names, probes),
        )
    }

    private suspend fun encodingProbes(number: Int): List<DetachedProbe> =
        when (number) {
            SIGNATURE_FAILURE_ROW -> {
                listOf(
                    valueMutation(
                        name = "SignatureValue",
                        value = "*",
                        expected = "SIGNATURE.SIGNATURE_ENCODING",
                    ),
                )
            }
            DIGEST_FAILURE_ROW -> {
                listOf(
                    valueMutation(name = DIGEST_VALUE, value = "*", expected = DIGEST_ENCODING),
                    valueMutation(
                        name = DIGEST_VALUE,
                        value = Base64.getEncoder().encodeToString(ByteArray(SHORT_DIGEST_BYTES)),
                        expected = DIGEST_ENCODING,
                    ),
                    valueMutation(
                        name = DIGEST_VALUE,
                        value = Base64.getEncoder().encodeToString(ByteArray(LONG_DIGEST_BYTES)),
                        expected = DIGEST_ENCODING,
                    ),
                )
            }
            else -> {
                error("Only the two predeclared value-encoding rows can use this helper.")
            }
        }

    private suspend fun valueMutation(
        name: String,
        value: String,
        expected: String,
    ): DetachedProbe {
        val xml = support.original.xml
        val opening = "<kxsds:$name>"
        val closing = "</kxsds:$name>"
        val start = xml.indexOf(opening)
        val end = xml.indexOf(closing)
        check(start >= 0 && end > start)
        val changed =
            xml.replaceRange(
                startIndex = start + opening.length,
                endIndex = end,
                replacement = value,
            )
        return detachedRejectedMutation(fixture = fixture, xml = changed, expected = expected)
    }

    private companion object {
        const val DIGEST_CHARACTERS: Int = 44
        const val SIGNATURE_FAILURE_ROW: Int = 168
        const val DIGEST_FAILURE_ROW: Int = 172
        const val SHORT_DIGEST_BYTES: Int = 31
        const val LONG_DIGEST_BYTES: Int = 33
        const val DIGEST_VALUE: String = "DigestValue"
        const val DIGEST_ENCODING: String = "SIGNATURE.DIGEST_ENCODING"
    }
}
