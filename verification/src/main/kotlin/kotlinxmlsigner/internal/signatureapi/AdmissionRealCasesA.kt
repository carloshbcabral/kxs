package kotlinxmlsigner.internal.signatureapi

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.internal.signature.SignatureCheckState

internal fun adRealCasesA(
    inputs: AdInputs,
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
): List<AdCase> =
    adRealCasesAGroup1(inputs = inputs) +
        adRealCasesAGroup2(inputs = inputs, workerDispatcher = workerDispatcher) +
        adRealCasesAGroup3(inputs = inputs)

private fun adRealCasesAGroup1(inputs: AdInputs): List<AdCase> =
    listOf(
        AdCase("AD001", AdSubject.REAL_ENGINE) { evidence ->
            val source = inputs.signed(AD_BASE_FIXTURE).copy(key = inputs.wrongKey())
            val run = adEngine(source, evidence)
            check(evidence.realVerifyCalls == 1 && evidence.realDigestCalls == 0)
            check(run.result.signatureState == SignatureCheckState.INVALID)
            val admitted = adAdmit(run)
            check(
                admitted.payload == null &&
                    admitted.coverage.state == XmlPayloadCoverageState.NOT_EVALUATED,
            )
            check(run.result.signatureState == SignatureCheckState.INVALID)
        },
        AdCase("AD002", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(adMutatedSecond(inputs.signed("TWO_REFERENCES")), evidence)
            check(evidence.realVerifyCalls == 1 && evidence.realDigestCalls == 2)
            check(
                run.result.signatureState == SignatureCheckState.VALID &&
                    run.result.integrityState == SignatureCheckState.INVALID,
            )
            check(
                run.result.references[0].state == SignatureCheckState.VALID &&
                    run.result.references[0].projection != null,
            )
            check(run.result.references[1].state == SignatureCheckState.INVALID)
            val admitted = adAdmit(run)
            check(
                admitted.payload == null &&
                    admitted.coverage.state == XmlPayloadCoverageState.NOT_EVALUATED,
            )
            check(run.result.integrityState == SignatureCheckState.INVALID)
        },
        AdCase("AD003", AdSubject.REAL_ENGINE) { evidence ->
            val run =
                adEngine(
                    inputs.signed(AD_BASE_FIXTURE),
                    evidence,
                    AdEngineOptions(isIdRegistered = false),
                )
            check(run.result.signatureState == SignatureCheckState.VALID)
            check(run.result.references.single().state == SignatureCheckState.NOT_EVALUATED)
            checkNotNull(run.result.references.single().failure)
            check(evidence.realVerifyCalls == 1 && evidence.realDigestCalls == 0)
            val admitted = adAdmit(run)
            check(
                admitted.payload == null &&
                    admitted.coverage.state == XmlPayloadCoverageState.NOT_EVALUATED,
            )
        },
    )

private fun adRealCasesAGroup2(
    inputs: AdInputs,
    workerDispatcher: CoroutineDispatcher,
): List<AdCase> =
    listOf(
        AdCase("AD004", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed(AD_BASE_FIXTURE), evidence)
            adRequireValid(run)
            val requirement = adRequirement(run)
            val admitted =
                SignaturePayloadAdmission(
                        snapshot = run.snapshot,
                        work = run.work,
                        receiptLimits = XmlSignatureReceiptLimits(),
                        workerDispatcher = workerDispatcher,
                    )
                    .check(run.result, requirement, null)
            adMismatch(admitted, XmlPayloadCoverageRejection.LOCATION_MISMATCH)
            adRequireValid(run)
        },
        AdCase("AD005", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed(AD_BASE_FIXTURE), evidence)
            val actual = adRequirement(run).location
            val wrongLocations =
                listOf(
                    XmlElementLocation(
                        elementPath = listOf(1),
                        expectedName = actual.expectedName,
                        expectedParentName = actual.expectedParentName,
                    ),
                    XmlElementLocation(
                        elementPath = actual.elementPath,
                        expectedName =
                            XmlExpandedName(namespaceUri = "urn:wrong", localName = "Payload"),
                        expectedParentName = actual.expectedParentName,
                    ),
                    XmlElementLocation(
                        elementPath = actual.elementPath,
                        expectedName = actual.expectedName,
                        expectedParentName =
                            XmlExpandedName(namespaceUri = "urn:env", localName = "Wrong"),
                    ),
                )
            for (location in wrongLocations) adMismatch(
                adAdmit(run, XmlPayloadRequirement(location)),
                XmlPayloadCoverageRejection.LOCATION_MISMATCH,
            )
            adRequireValid(run)
        },
        AdCase("AD006", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed(AD_BASE_FIXTURE), evidence)
            adRequireValid(run)
            checkNotNull(run.result.references.single().projection)
            val requirement = XmlPayloadRequirement(adRequirement(run).location, referenceIndex = 1)
            adMismatch(
                adAdmit(run, requirement),
                XmlPayloadCoverageRejection.REFERENCE_WITNESS_MISSING,
            )
        },
    )

private fun adRealCasesAGroup3(inputs: AdInputs): List<AdCase> =
    listOf(
        AdCase("AD012", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed(AD_BASE_FIXTURE), evidence)
            adRequireValid(run)
            check(evidence.realVerifyCalls == 1 && evidence.realDigestCalls == 1)
            val admitted = adAdmit(run)
            adMatch(admitted)
            check(checkNotNull(admitted.payload).root.observedLocation.elementPath == listOf(0))
        },
    )
