package kotlinxmlsigner.privatefixtures.multireference

import java.util.Base64
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentSignatureOptions
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureVerifier

internal class MultiExactBudgetCases(private val fixture: MultiFixture) {
    suspend fun run(): Unit =
        fixture.row("E01") {
            val xml = fixture.text(MULTI_DEFAULT_ASSET)
            check(xml.encodeToByteArray().size == MultiGoldens.INPUT_BYTES)
            val pair = fixture.keys(MULTI_RSA)
            val options =
                XmlSameDocumentSignatureOptions(listOf(multiTarget("A"), multiTarget("B")))
            val created =
                multiCreated(
                    fixture.create(
                        xml = xml,
                        options = options,
                        pair = pair,
                        configuration = MultiCreationConfiguration(creator = creator()),
                    ),
                )
            val output = created.xml
            assertTemplate(output)
            multiValid(
                value =
                    fixture.verify(
                        xml = output,
                        key = pair.public,
                        requirement = multiRequirement("A", 0),
                        selectedVerifier = verifier(),
                    ),
                count = 2,
                index = 0,
                id = "A",
                text = "alpha",
            )
            fixture.save(id = "E01", created = created, pair = pair, targets = listOf("A", "B"))
            listOf(
                "INPUT=${MultiGoldens.INPUT_BYTES}",
                "OUTPUT=${MultiGoldens.OUTPUT_BYTES}",
                "CANONICAL_CREATION=${MultiGoldens.CREATION_CANONICAL_BYTES}",
                "CANONICAL_VERIFICATION=${MultiGoldens.VERIFICATION_CANONICAL_BYTES}",
                "INDEPENDENT_LITERAL_TEMPLATE=true",
            )
        }

    private fun creator(): XmlSignatureCreator =
        XmlSignatureCreator(
            xmlLimits =
                XmlLimits(
                    maxInputBytes = MultiGoldens.INPUT_BYTES,
                    maxOutputBytes = MultiGoldens.OUTPUT_BYTES,
                ),
            signatureLimits = limits(MultiGoldens.CREATION_CANONICAL_BYTES),
            workerDispatcher = fixture.worker,
        )

    private fun verifier(): XmlSignatureVerifier =
        XmlSignatureVerifier(
            xmlLimits =
                XmlLimits(
                    maxInputBytes = MultiGoldens.OUTPUT_BYTES,
                    maxOutputBytes = MultiGoldens.OUTPUT_BYTES,
                ),
            signatureLimits = limits(MultiGoldens.VERIFICATION_CANONICAL_BYTES),
            workerDispatcher = fixture.worker,
        )

    private fun assertTemplate(output: String): Unit {
        check(output.encodeToByteArray().size == MultiGoldens.OUTPUT_BYTES)
        val placeholder =
            Base64.getEncoder().encodeToString(ByteArray(MultiGoldens.SIGNATURE_BYTES))
        check(
            multiReplace(
                xml = output,
                old = multiSignatureValue(output),
                replacement = placeholder,
            ) == fixture.text("goldens/output-placeholder.xml"),
        )
        val actualInfo =
            "<kxsds:SignedInfo>" +
                output.substringAfter("<kxsds:SignedInfo>").substringBefore("</kxsds:SignedInfo>") +
                "</kxsds:SignedInfo>"
        check(
            actualInfo ==
                fixture
                    .text("goldens/signed-info.xml")
                    .replace(oldValue = " xmlns:kxsds=\"$MULTI_DS\"", newValue = ""),
        )
    }

    private fun limits(canonical: Int): XmlSignatureLimits =
        XmlSignatureLimits(
            maxReferences = 2,
            maxTransformsPerReference = 1,
            maxSignedInfoBytes = MultiGoldens.SIGNED_INFO_BYTES,
            maxReferenceBytes = MultiGoldens.MAX_REFERENCE_BYTES,
            maxCanonicalBytes = canonical,
            maxSignatureBytes = MultiGoldens.SIGNATURE_BYTES,
            maxSignatureLexicalCharacters = MultiGoldens.SIGNATURE_LEXICAL,
            maxDigestLexicalCharacters = MultiGoldens.DIGEST_LEXICAL,
        )
}
