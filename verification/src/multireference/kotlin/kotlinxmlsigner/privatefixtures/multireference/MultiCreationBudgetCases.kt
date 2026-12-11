package kotlinxmlsigner.privatefixtures.multireference

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentSignatureOptions
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureLimits

private const val FIRST_CREATION_BUDGET_CASE: Int = 2
private const val LARGEST_ONLY_CASE: Int = 3
private const val REFERENCE_BYTES_CASE: Int = 4
private const val SIGNED_INFO_CASE: Int = 5
private const val INPUT_BYTES_CASE: Int = 6
private const val OUTPUT_BYTES_CASE: Int = 7
private const val SIGNATURE_BYTES_CASE: Int = 8
private const val SIGNATURE_LEXICAL_CASE: Int = 9

internal class MultiCreationBudgetCases(private val fixture: MultiFixture) {
    suspend fun run(): Unit {
        val expected =
            listOf(
                "SIGNATURE.CANONICAL_BYTES_LIMIT",
                "SIGNATURE.CANONICAL_BYTES_LIMIT",
                "SIGNATURE.REFERENCE_BYTES_LIMIT",
                "SIGNATURE.SIGNED_INFO_LIMIT",
                "XML.INPUT_LIMIT",
                "XML.OUTPUT_LIMIT",
                "SIGNATURE.VALUE_LIMIT",
                "SIGNATURE.VALUE_LIMIT",
            )
        for (number in FIRST_CREATION_BUDGET_CASE..SIGNATURE_LEXICAL_CASE) {
            fixture.row("E" + number.toString().padStart(2, '0')) {
                val key = MultiPrivateProbe()
                val creator =
                    XmlSignatureCreator(
                        xmlLimits = xmlLimits(number),
                        signatureLimits = signatureLimits(number),
                        workerDispatcher = fixture.worker,
                    )
                val options =
                    XmlSameDocumentSignatureOptions(listOf(multiTarget("A"), multiTarget("B")))
                multiCreationFailure(
                    fixture.create(
                        xml = fixture.text(MULTI_DEFAULT_ASSET),
                        options = options,
                        configuration = MultiCreationConfiguration(creator = creator),
                        privateKey = key,
                    ),
                    expected[number - 2],
                )
                check(key.algorithmReads.get() == 0 && key.exportReads.get() == 0)
                listOf(
                    expected[number - 2],
                    "PRIVATE_READS=${key.algorithmReads.get()}",
                    "EXPORT_READS=${key.exportReads.get()}",
                    "CREATED_XML=false",
                )
            }
        }
    }

    private fun xmlLimits(number: Int): XmlLimits =
        when (number) {
            INPUT_BYTES_CASE -> XmlLimits(maxInputBytes = MultiGoldens.INPUT_BYTES - 1)
            OUTPUT_BYTES_CASE -> XmlLimits(maxOutputBytes = MultiGoldens.OUTPUT_BYTES - 1)
            else -> XmlLimits()
        }

    private fun signatureLimits(number: Int): XmlSignatureLimits =
        when (number) {
            FIRST_CREATION_BUDGET_CASE ->
                XmlSignatureLimits(maxCanonicalBytes = MultiGoldens.CREATION_CANONICAL_BYTES - 1)
            LARGEST_ONLY_CASE ->
                XmlSignatureLimits(maxCanonicalBytes = MultiGoldens.LARGEST_ONLY_CREATION_BYTES)
            REFERENCE_BYTES_CASE ->
                XmlSignatureLimits(maxReferenceBytes = MultiGoldens.MAX_REFERENCE_BYTES - 1)
            SIGNED_INFO_CASE ->
                XmlSignatureLimits(maxSignedInfoBytes = MultiGoldens.SIGNED_INFO_BYTES - 1)
            SIGNATURE_BYTES_CASE ->
                XmlSignatureLimits(maxSignatureBytes = MultiGoldens.SIGNATURE_BYTES - 1)
            SIGNATURE_LEXICAL_CASE ->
                XmlSignatureLimits(
                    maxSignatureLexicalCharacters = MultiGoldens.SIGNATURE_LEXICAL - 1,
                )
            else -> XmlSignatureLimits()
        }
}
