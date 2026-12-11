package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlOwningSignatureExclusion
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlSignatureReceiptRejection
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.elementAtPath

internal fun adContractCases(inputs: AdInputs): List<AdCase> =
    adContractCasesGroup1(inputs = inputs) +
        adContractCasesGroup2(inputs = inputs) +
        adContractCasesGroup3(inputs = inputs) +
        adContractCasesGroup4()

private fun adContractCasesGroup1(inputs: AdInputs): List<AdCase> =
    listOf(
        AdCase("AD007", AdSubject.INTERNAL_ADMISSION_CONTRACT) { evidence ->
            val run =
                adEngine(
                    inputs.signed(AD_BASE_FIXTURE),
                    evidence,
                    AdEngineOptions(isCapturing = false),
                )
            adRequireValid(run)
            adMismatch(adAdmit(run), XmlPayloadCoverageRejection.CONTEXT_NOT_PROVEN)
        },
        AdCase("AD008", AdSubject.INTERNAL_ADMISSION_CONTRACT) { evidence ->
            val ancestor =
                adEngine(
                    inputs.signed(AD_ENVELOPED_FIXTURE),
                    evidence,
                    AdEngineOptions(targetId = "e1"),
                )
            adRequireValid(ancestor)
            val child = checkNotNull(ancestor.snapshot.findId("p1"))
            val receipt = checkNotNull(ancestor.result.references.single().projection)
            check(receipt.element(child) != null && receipt.root?.observedSource != child)
            adReceiptMismatch(
                adAdmit(ancestor.copy(target = child)),
                XmlSignatureReceiptRejection.INVALID_TRACE,
            )
        },
        AdCase("AD009", AdSubject.INTERNAL_ADMISSION_CONTRACT) { evidence ->
            val run = adEngine(inputs.signed(AD_BASE_FIXTURE), evidence)
            val foreign = adUnit(AdUnitRecipe(xml = "<p/>", expected = "<p></p>"))
            val check = run.result.references.single().copy(selection = foreign.selection)
            adReferenceMismatch(
                adAdmit(run.copy(result = run.result.copy(references = listOf(check)))),
                XmlSignatureReferenceRejection.FOREIGN_SNAPSHOT,
            )
        },
        AdCase("AD010", AdSubject.INTERNAL_ADMISSION_CONTRACT) { evidence ->
            val run = adEngine(inputs.signed(AD_BASE_FIXTURE), evidence)
            val foreign = adUnit(AdUnitRecipe(xml = "<p/>", expected = "<p></p>"))
            val check = run.result.references.single().copy(projection = foreign.receipt)
            adReferenceMismatch(
                adAdmit(run.copy(result = run.result.copy(references = listOf(check)))),
                XmlSignatureReferenceRejection.FOREIGN_SNAPSHOT,
            )
        },
    )

private fun adContractCasesGroup2(inputs: AdInputs): List<AdCase> =
    listOf(
        AdCase("AD011", AdSubject.INTERNAL_ADMISSION_CONTRACT) { evidence ->
            val run = adEngine(inputs.signed(AD_BASE_FIXTURE), evidence)
            val originalReference = run.result.shape.references.single()
            val copiedReference = originalReference.copy()
            val shape = run.result.shape.copy(references = listOf(copiedReference))
            adReceiptMismatch(
                adAdmit(run.copy(result = run.result.copy(shape = shape))),
                XmlSignatureReceiptRejection.INVALID_TRACE,
            )
        },
    )

private fun adContractCasesGroup3(inputs: AdInputs): List<AdCase> =
    listOf(
        AdCase("AD026", AdSubject.INTERNAL_ADMISSION_CONTRACT) { evidence ->
            val run =
                adEngine(
                    inputs.signed(AD_ENVELOPED_FIXTURE),
                    evidence,
                    AdEngineOptions(targetId = "e1"),
                )
            adRequireValid(run)
            val target = checkNotNull(run.target)
            val witness =
                admissionWitness(
                    snapshot = run.snapshot,
                    result = run.result,
                    referenceIndex = 0,
                    payloadKey = target,
                    work = run.work,
                )
            val first = witness.reference.transforms.first()
            val malformed =
                witness.copy(
                    reference =
                        witness.reference.copy(
                            transforms = listOf(first.copy(element = run.result.shape.signedInfo)),
                        ),
                )
            adInvalidTransformOwner(run = run, witness = malformed, target = target)
            val canonical = witness.reference.transforms.last()
            val wrongAlgorithm =
                witness.copy(
                    reference =
                        witness.reference.copy(
                            transforms =
                                listOf(
                                    canonical.copy(
                                        algorithm = SignatureAlgorithms.ENVELOPED,
                                    ),
                                ),
                        ),
                )
            adInvalidTransformOwner(run = run, witness = wrongAlgorithm, target = target)
        },
    )

private fun adContractCasesGroup4(): List<AdCase> =
    listOf(
        AdCase("AD049", AdSubject.INTERNAL_ADMISSION_CONTRACT) { _ -> adTwoPartialReceipts() },
    )

private fun adInvalidTransformOwner(
    run: AdEngineRun,
    witness: AdmissionReceiptWitness,
    target: XmlNodeKey,
): Unit {
    adExpectReference(XmlReferenceRejection.INVALID_TRANSFORM_CONTEXT) {
        AdmissionOwnedSignature(run.snapshot, run.work)
            .excludedOwner(
                result = run.result,
                witness = witness,
                payloadKey = target,
                policy = XmlOwningSignatureExclusion.ALLOW_EXACT_TRANSFORM_OWNER,
            )
    }
}

private fun adTwoPartialReceipts(): Unit {
    val first =
        adUnit(AdUnitRecipe(xml = "<r><a/><b/></r>", expected = "<r><b></b></r>")) { source ->
            XmlNodeSelection.Builder(
                    source.snapshot,
                    source.work,
                )
                .includeSubtree(source.target)
                .build(source.target)
                .withoutSubtree(
                    source.snapshot.elementAtPath(listOf(0), source.work.checkpoint),
                    source.work,
                )
        }
    val source = first.source
    val selection =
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
            selection = selection,
            expected = "<r><a></a></r>",
            algorithm = AD_EXCLUSIVE,
        )
    adExpectCoverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED) { first.sourceCoverage() }
    adExpectCoverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED) { second.sourceCoverage() }
}
