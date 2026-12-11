package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlRequiredNamespaceBinding
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureReceiptRejection

internal fun adRealNamespaceCases(inputs: AdInputs): List<AdCase> =
    adRealNamespaceCasesGroup1(inputs = inputs) +
        adRealNamespaceCasesGroup2(inputs = inputs) +
        adRealNamespaceCasesGroup3(inputs = inputs) +
        adRealNamespaceCasesGroup4(inputs = inputs)

private fun adRealNamespaceCasesGroup1(inputs: AdInputs): List<AdCase> =
    listOf(
        AdCase("AD029", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed("METHOD_EXCLUSIVE"), evidence)
            adRequireValid(run)
            val reference = run.result.references.single()
            check(checkNotNull(reference.canonicalization).inclusivePrefixes == emptySet<String>())
            check(
                checkNotNull(reference.projection).root?.run { namespaces["p"] } == AD_PAYLOAD_URI,
            )
            adMatch(
                adAdmit(run, adBindingRequirement(run = run, prefix = "p", uri = AD_PAYLOAD_URI)),
            )
        },
        AdCase("AD030", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed("AD030_PREFIXLIST_UNUSED"), evidence)
            adRequireValid(run)
            val reference = run.result.references.single()
            check(checkNotNull(reference.canonicalization).inclusivePrefixes == setOf("u"))
            check(
                run.snapshot.namespaceContext(checkNotNull(run.target), run.work)["u"] ==
                    AD_UNUSED_URI,
            )
            check(checkNotNull(reference.projection).root?.run { namespaces["u"] } == AD_UNUSED_URI)
            adMatch(
                adAdmit(run, adBindingRequirement(run = run, prefix = "u", uri = AD_UNUSED_URI)),
            )
        },
        AdCase("AD031", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed("METHOD_EXCLUSIVE"), evidence)
            adRequireValid(run)
            check(
                run.snapshot.namespaceContext(checkNotNull(run.target), run.work)["e"] == "urn:env",
            )
            check(
                checkNotNull(run.result.references.single().projection).root?.run {
                    namespaces["e"]
                } == null,
            )
            adMismatch(
                adAdmit(run, adBindingRequirement(run = run, prefix = "e", uri = "urn:env")),
                XmlPayloadCoverageRejection.NAMESPACE_NOT_COMMITTED,
            )
        },
    )

private fun adRealNamespaceCasesGroup2(inputs: AdInputs): List<AdCase> =
    listOf(
        AdCase("AD032", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed("AD032_SOURCE_SHADOW"), evidence)
            adRequireValid(run)
            check(
                run.snapshot.namespaceContext(checkNotNull(run.target), run.work)["s"] ==
                    "urn:evil",
            )
            check(
                checkNotNull(run.result.references.single().projection).root?.run {
                    namespaces["s"]
                } == AD_SIGNED_URI,
            )
            adMismatch(
                adAdmit(run, adBindingRequirement(run = run, prefix = "s", uri = AD_SIGNED_URI)),
                XmlPayloadCoverageRejection.NAMESPACE_NOT_COMMITTED,
            )
            adRequireValid(run)
        },
        AdCase("AD033", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed("AD033_SIGNEDINFO_ONLY"), evidence)
            adRequireValid(run)
            check(run.result.shape.canonicalization.inclusivePrefixes == setOf("u"))
            val reference = run.result.references.single()
            check(checkNotNull(reference.canonicalization).inclusivePrefixes == emptySet<String>())
            check(
                run.snapshot.namespaceContext(checkNotNull(run.target), run.work)["u"] ==
                    AD_UNUSED_URI,
            )
            check(checkNotNull(reference.projection).root?.run { namespaces["u"] } == null)
            adMismatch(
                adAdmit(run, adBindingRequirement(run = run, prefix = "u", uri = AD_UNUSED_URI)),
                XmlPayloadCoverageRejection.NAMESPACE_NOT_COMMITTED,
            )
        },
    )

private fun adRealNamespaceCasesGroup3(inputs: AdInputs): List<AdCase> =
    listOf(
        AdCase("AD035", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed(AD_BASE_FIXTURE), evidence)
            val location = adRequirement(run).location
            val wrong =
                XmlElementLocation(
                    elementPath = location.elementPath,
                    expectedName =
                        XmlExpandedName(namespaceUri = "urn:wrong", localName = "Payload"),
                    expectedParentName = location.expectedParentName,
                )
            val outside = adLocation(run.snapshot, checkNotNull(run.snapshot.findId("p2")))
            for (at in listOf(wrong, outside)) {
                val requirement =
                    XmlPayloadRequirement(
                        location,
                        requiredNamespaceBindings =
                            listOf(
                                XmlRequiredNamespaceBinding(
                                    at = at,
                                    prefix = "p",
                                    expectedNamespaceUri = AD_PAYLOAD_URI,
                                ),
                            ),
                    )
                adMismatch(adAdmit(run, requirement), XmlPayloadCoverageRejection.LOCATION_MISMATCH)
            }
            adRequireValid(run)
        },
        AdCase("AD036", AdSubject.REAL_ENGINE) { evidence ->
            val run =
                adEngine(
                    inputs.signed(AD_ENVELOPED_FIXTURE),
                    evidence,
                    AdEngineOptions(targetId = "e1"),
                )
            val at = adLocation(run.snapshot, run.result.shape.signature)
            val requirement =
                XmlPayloadRequirement(
                    adRequirement(run).location,
                    requiredNamespaceBindings =
                        listOf(
                            XmlRequiredNamespaceBinding(
                                at = at,
                                prefix = "ds",
                                expectedNamespaceUri = "http://www.w3.org/2000/09/xmldsig#",
                            ),
                        ),
                )
            adMismatch(
                adAdmit(run, requirement),
                XmlPayloadCoverageRejection.NAMESPACE_NOT_COMMITTED,
            )
            adRequireValid(run)
        },
    )

private fun adRealNamespaceCasesGroup4(inputs: AdInputs): List<AdCase> =
    listOf(
        AdCase("AD037", AdSubject.REAL_ENGINE) { evidence ->
            val run = adEngine(inputs.signed(AD_BASE_FIXTURE), evidence)
            val result =
                adAdmit(
                    run,
                    adBindingRequirement(run = run, prefix = "p", uri = AD_PAYLOAD_URI),
                    XmlSignatureReceiptLimits(maxRequiredNamespaceBindings = 0),
                )
            adReceiptMismatch(result, XmlSignatureReceiptRejection.EVENT_LIMIT)
            adRequireValid(run)
        },
    )

internal fun adBindingRequirement(
    run: AdEngineRun,
    prefix: String,
    uri: String,
): XmlPayloadRequirement {
    val location = adRequirement(run).location
    return XmlPayloadRequirement(
        location,
        requiredNamespaceBindings =
            listOf(
                XmlRequiredNamespaceBinding(
                    at = location,
                    prefix = prefix,
                    expectedNamespaceUri = uri,
                ),
            ),
    )
}
