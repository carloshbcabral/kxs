package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureReferenceCheck
import kotlinxmlsigner.internal.signature.SignatureShape
import kotlinxmlsigner.internal.xml.elementAtPath

/** Direct selector/coverage contract only. This function does not call the admission state gate. */
internal fun ovExactPartialReceiptSelection() {
    val first =
        adUnit(AdUnitRecipe(xml = "<r><a/><b/></r>", expected = "<r><b></b></r>")) { source ->
            XmlNodeSelection.Builder(source.snapshot, source.work)
                .includeSubtree(source.target)
                .build(source.target)
                .withoutSubtree(
                    source.snapshot.elementAtPath(listOf(0), source.work.checkpoint),
                    source.work,
                )
        }
    val source = first.source
    val secondSelection =
        XmlNodeSelection.Builder(source.snapshot, source.work)
            .includeSubtree(source.target)
            .build(source.target)
            .withoutSubtree(
                source.snapshot.elementAtPath(listOf(1), source.work.checkpoint),
                source.work,
            )
    val second =
        adRender(
            source = source,
            selection = secondSelection,
            expected = "<r><a></a></r>",
            algorithm = AD_EXCLUSIVE,
        )
    val completeSelection =
        XmlNodeSelection.Builder(source.snapshot, source.work)
            .includeSubtree(source.target)
            .build(source.target)
    val complete =
        adRender(
            source = source,
            selection = completeSelection,
            expected = "<r><a></a><b></b></r>",
            algorithm = AD_EXCLUSIVE,
        )
    val partials = inactiveReceiptSelector(first, second)
    selectedSourceCoverage(result = partials, index = 0, expected = first, isComplete = false)
    selectedSourceCoverage(result = partials, index = 1, expected = second, isComplete = false)
    val alternative = inactiveReceiptSelector(first, complete)
    selectedSourceCoverage(result = alternative, index = 1, expected = complete, isComplete = true)
    selectedSourceCoverage(result = alternative, index = 0, expected = first, isComplete = false)
}

private fun inactiveReceiptSelector(first: AdUnitRun, second: AdUnitRun): SignatureEngineResult {
    check(first.source.snapshot === second.source.snapshot)
    check(first.source.target == second.source.target)
    val references = listOf(first.witness.reference, second.witness.reference)
    check(references[0] !== references[1])
    // Inactive source anchors satisfy only this helper's identity inputs, not DSig shape parsing.
    val shape =
        SignatureShape(
            signature = first.source.target,
            signedInfo = first.source.target,
            canonicalization = first.method,
            method = SignatureMethod.RSA_SHA256,
            signatureValue = byteArrayOf(),
            references = references,
        )
    val result =
        SignatureEngineResult(
            shape = shape,
            signatureState = SignatureCheckState.NOT_EVALUATED,
            references =
                listOf(
                    SignatureReferenceCheck(
                        reference = references[0],
                        state = SignatureCheckState.NOT_EVALUATED,
                        selection = first.selection,
                        canonicalization = first.method,
                        projection = first.receipt,
                    ),
                    SignatureReferenceCheck(
                        reference = references[1],
                        state = SignatureCheckState.NOT_EVALUATED,
                        selection = second.selection,
                        canonicalization = second.method,
                        projection = second.receipt,
                    ),
                ),
        )
    check(result.integrityState == SignatureCheckState.NOT_EVALUATED)
    return result
}

private fun selectedSourceCoverage(
    result: SignatureEngineResult,
    index: Int,
    expected: AdUnitRun,
    isComplete: Boolean,
) {
    val source = expected.source
    val selected =
        admissionWitness(
            snapshot = source.snapshot,
            result = result,
            referenceIndex = index,
            payloadKey = source.target,
            work = source.work,
        )
    check(selected.reference === expected.witness.reference)
    check(selected.selection === expected.selection && selected.receipt === expected.receipt)
    check(selected.root === expected.receipt.root)
    if (isComplete) {
        expected.sourceCoverage(selected)
    } else {
        adExpectCoverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED) {
            expected.sourceCoverage(selected)
        }
    }
}
