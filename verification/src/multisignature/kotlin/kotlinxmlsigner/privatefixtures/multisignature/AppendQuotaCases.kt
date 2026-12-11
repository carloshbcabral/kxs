package kotlinxmlsigner.privatefixtures.multisignature

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureVerifier

internal class AppendQuotaCases(private val fixture: AppendFixture) {
    suspend fun run(): Unit {
        exact()
        outputMinusOne()
        canonicalMinusOne()
        selectionZero()
    }

    private suspend fun exact(): Unit =
        fixture.row("Q01") {
            val request = fixture.request()
            check(request.xml.encodeToByteArray().size == AppendGoldens.OLD_BYTES)
            val created = appendCreated(fixture.append(request, appendBoundedCreator(fixture)))
            check(created.xml.encodeToByteArray().size == AppendGoldens.OUTPUT_BYTES)
            check(appendZeroNewValue(created.xml) == fixture.text("goldens/output-placeholder.xml"))
            val signedInfo = appendInfo(appendSignatures(created.xml).last())
            check(signedInfo == fixture.text("goldens/new-signed-info.xml"))
            val document = fixture.document(created, appendInput(), appendNewSigner(fixture))
            val verifier =
                XmlSignatureVerifier(
                    xmlLimits = XmlLimits(maxInputBytes = AppendGoldens.OUTPUT_BYTES),
                    signatureLimits = appendSignatureLimits(AppendGoldens.VERIFICATION_BYTES),
                    workerDispatcher = fixture.worker,
                )
            for (signer in listOf(document.oldSigner, document.newSigner)) {
                appendValid(
                    fixture.verify(appendVerification(document.xml, signer), verifier),
                    signer.targets,
                )
            }
            fixture.save("Q01", document)
            listOf(
                "OUTPUT=3107",
                "CANONICAL=5784",
                "A=1130",
                "G=134",
                "B=1130",
                "C=1130",
                "EXPLICIT_LITERAL_TEMPLATE=true",
            )
        }

    private suspend fun outputMinusOne(): Unit =
        fixture.row("Q02") {
            val probe = AppendPrivateProbe()
            val creator = appendBoundedCreator(fixture, output = AppendGoldens.OUTPUT_BYTES - 1)
            appendRejected(
                fixture.append(fixture.request().copy(privateKey = probe), creator),
                "XML.OUTPUT_LIMIT",
            )
            appendNoPrivate(probe)
            listOf(
                "XML.OUTPUT_LIMIT",
                "OUTPUT_LIMIT=3106",
                APPEND_PRIVATE_UNTOUCHED,
                "OUTPUT_ABSENT=true",
            )
        }

    private suspend fun canonicalMinusOne(): Unit =
        fixture.row("Q03") {
            val probe = AppendPrivateProbe()
            val creator =
                appendBoundedCreator(fixture, canonical = AppendGoldens.CANONICAL_BYTES - 1)
            appendRejected(
                fixture.append(fixture.request().copy(privateKey = probe), creator),
                APPEND_CANONICAL_LIMIT,
            )
            appendNoPrivate(probe)
            listOf(
                APPEND_CANONICAL_LIMIT,
                "CAP=5783",
                "REQUIRED=5784",
                APPEND_PRIVATE_UNTOUCHED,
                "NO_REPLAY_RESET=true",
            )
        }

    private suspend fun selectionZero(): Unit =
        fixture.row("Q04") {
            val probe = AppendPrivateProbe()
            val creator =
                XmlSignatureCreator(
                    referenceLimits = XmlSignatureReferenceLimits(maxSelectionVisits = 0),
                    workerDispatcher = fixture.worker,
                )
            appendRejected(
                fixture.append(fixture.request().copy(privateKey = probe), creator),
                "REFERENCE.SELECTION_LIMIT",
            )
            appendNoPrivate(probe)
            listOf(
                "REFERENCE.SELECTION_LIMIT",
                "VISITS=0",
                APPEND_PRIVATE_UNTOUCHED,
                "OUTPUT_ABSENT=true",
            )
        }
}

internal fun appendBoundedCreator(
    fixture: AppendFixture,
    canonical: Int = AppendGoldens.CANONICAL_BYTES,
    output: Int = AppendGoldens.OUTPUT_BYTES,
): XmlSignatureCreator =
    XmlSignatureCreator(
        xmlLimits = XmlLimits(maxInputBytes = AppendGoldens.OLD_BYTES, maxOutputBytes = output),
        signatureLimits = appendSignatureLimits(canonical),
        workerDispatcher = fixture.worker,
    )

private fun appendSignatureLimits(canonical: Int): XmlSignatureLimits =
    XmlSignatureLimits(
        maxReferences = 2,
        maxTransformsPerReference = 1,
        maxSignedInfoBytes = AppendGoldens.SIGNED_INFO_BYTES,
        maxReferenceBytes = AppendGoldens.REFERENCE_BYTES,
        maxCanonicalBytes = canonical,
        maxSignatureBytes = AppendGoldens.SIGNATURE_BYTES,
        maxSignatureLexicalCharacters = AppendGoldens.SIGNATURE_LEXICAL,
        maxDigestLexicalCharacters = 44,
    )
