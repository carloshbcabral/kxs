package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlCanonicalNamespaceBasis
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlRequiredNamespaceBinding

internal suspend fun ovSourceShadowView(inputs: AdInputs, evidence: AdEvidence) {
    val run = adEngine(inputs.signed("AD032_SOURCE_SHADOW"), evidence)
    adRequireValid(run)
    check(evidence.realVerifyCalls == 1 && evidence.realDigestCalls == 1)
    val target = checkNotNull(run.target)
    val sourceUri = run.snapshot.namespaceContext(target, run.work)["s"]
    check(sourceUri == "urn:evil")
    check(
        checkNotNull(run.result.references.single().projection).root?.run { namespaces["s"] } ==
            AD_SIGNED_URI,
    )
    // Without an application QName requirement, committed characters can legitimately be admitted.
    val unbound = adAdmit(run)
    adMatch(unbound)
    val root = checkNotNull(unbound.payload).root
    val lookup = checkNotNull(root.canonicalNamespace("s"))
    check(lookup.canonicalValue == AD_SIGNED_URI)
    check(lookup.basis == XmlCanonicalNamespaceBasis.OUTPUT_CONTEXT)
    check(root.observedLocation.elementPath == listOf(0))
    adMismatch(
        adAdmit(run, ovDeltaBindingRequirement(run = run, prefix = "s", uri = AD_SIGNED_URI)),
        XmlPayloadCoverageRejection.NAMESPACE_NOT_COMMITTED,
    )
    adRequireValid(run)
}

internal suspend fun ovIneffectiveReferenceList(inputs: AdInputs, evidence: AdEvidence) {
    val run = adEngine(inputs.signed("AD030_PREFIXLIST_UNUSED"), evidence)
    adRequireValid(run)
    check(evidence.realVerifyCalls == 1 && evidence.realDigestCalls == 1)
    val reference = run.result.references.single()
    check(checkNotNull(reference.canonicalization).inclusivePrefixes == setOf("u"))
    check(run.snapshot.namespaceContext(checkNotNull(run.target), run.work)["e"] == "urn:env")
    val projection = checkNotNull(checkNotNull(reference.projection).root)
    check(projection.namespaces["u"] == AD_UNUSED_URI && projection.namespaces["e"] == null)
    val unbound = adAdmit(run)
    adMatch(unbound)
    val view = checkNotNull(unbound.payload).root
    check(view.canonicalNamespace("e") == null)
    check(view.canonicalNamespace("u")?.canonicalValue == AD_UNUSED_URI)
    adMismatch(
        adAdmit(run, ovDeltaBindingRequirement(run = run, prefix = "e", uri = "urn:env")),
        XmlPayloadCoverageRejection.NAMESPACE_NOT_COMMITTED,
    )
    adRequireValid(run)
}

/** Local descriptor builder from the omitted AD case file; no case/expectation change. */
private fun ovDeltaBindingRequirement(
    run: AdEngineRun,
    prefix: String,
    uri: String,
): XmlPayloadRequirement {
    val location = adRequirement(run).location
    return XmlPayloadRequirement(
        location = location,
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
