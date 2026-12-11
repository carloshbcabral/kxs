package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlOwningSignatureExclusion
import kotlinxmlsigner.XmlPayloadComments
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlPayloadRequirement

internal fun adRealCasesB(inputs: AdInputs): List<AdCase> =
    adRealCasesBGroup1(inputs = inputs) +
        adRealCasesBGroup2(inputs = inputs) +
        adRealCasesBGroup3(inputs = inputs)

private fun adRealCasesBGroup1(inputs: AdInputs): List<AdCase> =
    listOf(
        AdCase("AD017", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed(AD_BASE_FIXTURE), evidence)
            adRequireValid(run)
            adMatch(adAdmit(run))
        },
        AdCase("AD018", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed("SHORTHAND_COMMENTS"), evidence)
            adRequireValid(run)
            val reference = run.result.references.single()
            check(checkNotNull(reference.canonicalization).isIncludingComments)
            check(!checkNotNull(reference.selection).areCommentsEligible)
            adMismatch(
                adAdmit(
                    run,
                    XmlPayloadRequirement(
                        adRequirement(run).location,
                        comments = XmlPayloadComments.REQUIRE,
                    ),
                ),
                XmlPayloadCoverageRejection.COMMENTS_NOT_COMMITTED,
            )
        },
        AdCase("AD019", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed("AD019_ELIGIBLE_NO_COMMENTS"), evidence)
            adRequireValid(run)
            val reference = run.result.references.single()
            check(checkNotNull(reference.selection).areCommentsEligible)
            check(!checkNotNull(reference.canonicalization).isIncludingComments)
            adMismatch(
                adAdmit(
                    run,
                    XmlPayloadRequirement(
                        adRequirement(run).location,
                        comments = XmlPayloadComments.REQUIRE,
                    ),
                ),
                XmlPayloadCoverageRejection.COMMENTS_NOT_COMMITTED,
            )
        },
    )

private fun adRealCasesBGroup2(inputs: AdInputs): List<AdCase> =
    listOf(
        AdCase("AD020", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed("XPOINTER_ID_COMMENTS"), evidence)
            adRequireValid(run)
            check(checkNotNull(run.result.references.single().selection).areCommentsEligible)
            check(checkNotNull(run.result.references.single().canonicalization).isIncludingComments)
            adMatch(
                adAdmit(
                    run,
                    XmlPayloadRequirement(
                        adRequirement(run).location,
                        comments = XmlPayloadComments.REQUIRE,
                    ),
                ),
            )
        },
        AdCase("AD021", AdSubject.REAL_ENGINE) { evidence ->
            val run =
                adEngine(
                    inputs.signed("TWO_REFERENCES"),
                    evidence,
                    AdEngineOptions(targetId = "p2", referenceIndex = 1),
                )
            adRequireValid(run)
            val requirement =
                XmlPayloadRequirement(
                    adRequirement(run).location,
                    referenceIndex = 1,
                    comments = XmlPayloadComments.REQUIRE,
                )
            check(!checkNotNull(run.result.references[1].canonicalization).isIncludingComments)
            adMatch(adAdmit(run, requirement))
        },
        AdCase("AD022", AdSubject.REAL_ENGINE) { evidence ->
            val run =
                adEngine(
                    inputs.signed(AD_ENVELOPED_FIXTURE),
                    evidence,
                    AdEngineOptions(targetId = "e1"),
                )
            adRequireValid(run)
            val admitted = adAdmit(run)
            adMatch(admitted)
            checkNotNull(admitted.coverage.witness?.excludedOwningSignature)
        },
    )

private fun adRealCasesBGroup3(inputs: AdInputs): List<AdCase> =
    listOf(
        AdCase("AD023", AdSubject.REAL_ENGINE) { evidence ->
            val run =
                adEngine(
                    inputs.signed(AD_ENVELOPED_FIXTURE),
                    evidence,
                    AdEngineOptions(targetId = "e1"),
                )
            val requirement =
                XmlPayloadRequirement(
                    adRequirement(run).location,
                    owningSignatureExclusion = XmlOwningSignatureExclusion.FORBID,
                )
            adMismatch(adAdmit(run, requirement), XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED)
            adRequireValid(run)
        },
        AdCase("AD027", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed(AD_ENVELOPED_FIXTURE), evidence)
            val requirement =
                XmlPayloadRequirement(
                    adRequirement(run).location,
                    owningSignatureExclusion = XmlOwningSignatureExclusion.FORBID,
                )
            adMatch(adAdmit(run, requirement))
            adRequireValid(run)
        },
        AdCase("AD028", AdSubject.REAL_ENGINE) { evidence ->
            val run =
                adEngine(
                    inputs.signed(AD_ENVELOPED_FIXTURE),
                    evidence,
                    AdEngineOptions(targetId = "sig1"),
                )
            adRequireValid(run)
            adMismatch(adAdmit(run), XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED)
        },
    )
