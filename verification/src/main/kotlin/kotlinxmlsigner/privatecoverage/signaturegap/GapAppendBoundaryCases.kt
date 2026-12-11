package kotlinxmlsigner.privatecoverage.signaturegap

import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.XmlSameDocumentSignatureOptions
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.internal.creation.AppendReferencePreparation
import kotlinxmlsigner.internal.creation.AppendValueReplacement
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureShapeParser
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xml.XmlElement

private const val APPEND_LOCATION_PARTS = 256
private const val APPEND_REPLACEMENT_LAST_BYTE: Byte = 3

internal suspend fun GapSuite.appendBoundaryCases(workerDispatcher: CoroutineDispatcher) {
    appendQuotaCases(workerDispatcher)
    appendReplayCases(workerDispatcher)
    appendReplacementCases(workerDispatcher)
}

private suspend fun GapSuite.appendQuotaCases(workerDispatcher: CoroutineDispatcher) {
    case("SG085") {
        val fixture = GapAppendProfileFixture(checkpoint)
        expectShape(SignatureRejection.REFERENCE_COUNT_LIMIT) {
            AppendReferencePreparation(fixture.context(workerDispatcher = workerDispatcher))
                .requireLimits(XmlSameDocumentSignatureOptions(emptyList()))
        }
    }
    case("SG086") {
        val fixture = GapAppendProfileFixture(checkpoint)
        val targets =
            listOf("A", "B").map { id ->
                XmlSameDocumentReferenceTarget(
                    "#$id",
                    fixture.profile.location(fixture.key(id), APPEND_LOCATION_PARTS),
                )
            }
        expectShape(SignatureRejection.REFERENCE_COUNT_LIMIT) {
            AppendReferencePreparation(
                    fixture.context(
                        workerDispatcher = workerDispatcher,
                        signatureLimits = XmlSignatureLimits(maxReferences = 1),
                    ),
                )
                .requireLimits(XmlSameDocumentSignatureOptions(targets))
        }
    }
    case("SG087") {
        val fixture = GapAppendProfileFixture(checkpoint)
        expectShape(SignatureRejection.TRANSFORM_COUNT_LIMIT) {
            AppendReferencePreparation(
                    fixture.context(
                        workerDispatcher = workerDispatcher,
                        signatureLimits = XmlSignatureLimits(maxTransformsPerReference = 0),
                    ),
                )
                .requireLimits(fixture.oneTarget())
        }
    }
    case("SG088") {
        val fixture = GapAppendProfileFixture(checkpoint)
        expectShape(SignatureRejection.VALUE_LIMIT) {
            AppendReferencePreparation(
                    fixture.context(
                        workerDispatcher = workerDispatcher,
                        signatureLimits = XmlSignatureLimits(maxDigestLexicalCharacters = 43),
                    ),
                )
                .requireLimits(fixture.oneTarget())
        }
    }
}

private suspend fun GapSuite.appendReplayCases(workerDispatcher: CoroutineDispatcher) {
    case("SG089") {
        val fixture = GapAppendProfileFixture(checkpoint)
        val context = fixture.context(workerDispatcher = workerDispatcher)
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) {
            AppendReferencePreparation(context)
                .replay(
                    snapshot = fixture.snapshot,
                    signature = fixture.signature,
                    signatures = listOf(fixture.signature),
                    expectedReferenceCount = 2,
                )
        }
        check(context.ledger.spent == 0L)
    }
    case("SG090") {
        val fixture = GapAppendProfileFixture(checkpoint, gapAppendProfileXml(nested = true))
        expectShape(SignatureRejection.SIGNATURE_SELECTION) {
            AppendValueReplacement(fixture.snapshot, fixture.signature, fixture.work)
                .replace(byteArrayOf(1, 2, APPEND_REPLACEMENT_LAST_BYTE))
        }
    }
}

private suspend fun GapSuite.appendReplacementCases(workerDispatcher: CoroutineDispatcher) {
    case("SG091") {
        val fixture = GapAppendProfileFixture(checkpoint, gapAppendProfileXml(metadata = true))
        val originalMetadata = fixture.snapshot.document.children.filterNot { it is XmlElement }
        val originalCanonical = fixture.canonicalSignedInfo()
        val replacement = byteArrayOf(1, 2, APPEND_REPLACEMENT_LAST_BYTE)
        val changed =
            AppendValueReplacement(fixture.snapshot, fixture.signature, fixture.work)
                .replace(replacement)
        check(changed.children.filterNot { it is XmlElement } == originalMetadata)
        val snapshot =
            XmlSnapshot.fromDocument(changed, idPolicy = fixture.idPolicy, work = fixture.work)
        val signature = checkNotNull(snapshot.findId("sig"))
        val shape =
            SignatureShapeParser(SignatureTree(snapshot, fixture.work), SignatureOperationLimits())
                .parse(signature)
        check(shape.signatureValue.contentEquals(replacement))
        check(fixture.canonicalSignedInfo(snapshot, shape).contentEquals(originalCanonical))
        check(fixture.shape.signatureValue.contentEquals(byteArrayOf(0)))
    }
    case("SG092") {
        val fixture = GapAppendProfileFixture(checkpoint)
        AppendReferencePreparation(
                fixture.context(
                    workerDispatcher = workerDispatcher,
                    signatureLimits = XmlSignatureLimits(maxDigestLexicalCharacters = 44),
                ),
            )
            .requireLimits(fixture.oneTarget())
    }
}

private fun GapAppendProfileFixture.oneTarget(): XmlSameDocumentSignatureOptions =
    XmlSameDocumentSignatureOptions(
        listOf(
            XmlSameDocumentReferenceTarget("#A", profile.location(key("A"), APPEND_LOCATION_PARTS)),
        ),
    )
