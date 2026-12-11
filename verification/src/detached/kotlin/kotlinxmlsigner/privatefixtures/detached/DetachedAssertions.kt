package kotlinxmlsigner.privatefixtures.detached

import kotlinxmlsigner.XmlCreatedDetachedSignature
import kotlinxmlsigner.XmlDetachedSignatureChecked
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlSignatureAssessmentState
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureCreation
import kotlinxmlsigner.XmlSignatureCreationRejected
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureRejected

internal fun detachedCreationFailure(result: XmlSignatureCreation): String {
    check(result is XmlSignatureCreationRejected)
    return detachedFailure(result.failure)
}

internal fun detachedChecked(probe: DetachedProbe): XmlDetachedSignatureChecked {
    val result = probe.result
    check(result is XmlDetachedSignatureChecked)
    check(result.references.size == 1)
    check(result.references.single().canonicalization == null)
    check(result.assessments.signerTrust == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(result.assessments.certificatePath == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(result.assessments.revocation == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(result.assessments.time == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(result.assessments.profile == XmlSignatureAssessmentState.NOT_ASSESSED)
    return result
}

internal fun detachedValid(
    probe: DetachedProbe,
    content: ByteArray,
    referenceUri: String = DETACHED_URI,
): XmlDetachedSignatureChecked {
    val result = detachedChecked(probe)
    check(result.signature == XmlSignatureCheckState.VALID)
    check(result.integrity == XmlSignatureCheckState.VALID)
    check(result.references.single().state == XmlSignatureCheckState.VALID)
    check(result.references.single().failure == null)
    check(result.coverage == XmlPayloadCoverageState.MATCH)
    check(result.referenceUri == referenceUri && result.requiredReferenceUri == referenceUri)
    val payload = checkNotNull(result.payload)
    check(payload.referenceUri == referenceUri && payload.size == content.size)
    check(payload.bytes.contentEquals(content))
    check(payload.sha256Digest.contentEquals(detachedDigest(content)))
    check(probe.resolver.calls.get() == 1 && probe.resolver.deliveries.get() == 1)
    return result
}

internal fun detachedInvalid(probe: DetachedProbe, signatureIsValid: Boolean): Unit {
    val result = detachedChecked(probe)
    check(
        result.signature ==
            if (signatureIsValid) XmlSignatureCheckState.VALID else XmlSignatureCheckState.INVALID,
    )
    check(result.integrity == XmlSignatureCheckState.INVALID)
    check(
        result.references.single().state ==
            if (signatureIsValid) {
                XmlSignatureCheckState.INVALID
            } else {
                XmlSignatureCheckState.NOT_EVALUATED
            },
    )
    check(result.references.single().failure == null)
    check(result.coverage == XmlPayloadCoverageState.NOT_EVALUATED && result.payload == null)
    check(probe.resolver.calls.get() == if (signatureIsValid) 1 else 0)
}

internal fun detachedVerificationFailure(
    probe: DetachedProbe,
    expected: String,
    calls: Int,
): String {
    check(probe.resolver.calls.get() == calls)
    val result = probe.result
    val actual =
        if (result is XmlSignatureRejected) {
            detachedFailure(result.failure)
        } else {
            val checked = detachedChecked(probe)
            check(checked.signature == XmlSignatureCheckState.VALID)
            check(checked.integrity == XmlSignatureCheckState.NOT_EVALUATED)
            check(checked.references.single().state == XmlSignatureCheckState.NOT_EVALUATED)
            check(checked.payload == null)
            check(
                checked.coverage ==
                    if (expected == "REFERENCE.LOCATION_MISMATCH") {
                        XmlPayloadCoverageState.MISMATCH
                    } else {
                        XmlPayloadCoverageState.NOT_EVALUATED
                    },
            )
            detachedFailure(checkNotNull(checked.references.single().failure))
        }
    check(actual == expected) { "Expected $expected; observed $actual." }
    return actual
}

internal fun detachedCreated(result: XmlSignatureCreation): XmlCreatedDetachedSignature {
    check(result is XmlCreatedDetachedSignature)
    return result
}

/** Profile mutations must reject before any resource delivery or authenticated payload. */
internal suspend fun detachedRejectedMutation(
    fixture: DetachedFixture,
    xml: String,
    expected: String,
): DetachedProbe {
    val original = fixture.originals[DetachedBody.ALL256.ordinal]
    check(xml != original.xml)
    val probe = fixture.verify(xml = xml, key = original.pair.public, content = original.content)
    detachedVerificationFailure(probe = probe, expected = expected, calls = 0)
    check(probe.result is XmlSignatureRejected && probe.resolver.deliveries.get() == 0)
    return probe
}

/** Named atomic witnesses are emitted only after every exact typed rejection was asserted. */
internal fun detachedRejectedDetails(
    names: List<String>,
    probes: List<DetachedProbe>,
): List<String> {
    check(names.size == probes.size)
    return names.zip(probes) { name, probe ->
        val result = probe.result
        check(result is XmlSignatureRejected)
        "$name=${detachedFailure(result.failure)}"
    }
}

internal suspend fun detachedZeroReferenceCap(fixture: DetachedFixture): DetachedProbe {
    val probe =
        DetachedBudgetSupport(fixture)
            .verify(
                DetachedBudgetConfig(
                    signature =
                        XmlSignatureLimits(maxReferences = 0, maxTransformsPerReference = 0),
                ),
            )
    detachedVerificationFailure(
        probe = probe,
        expected = "SIGNATURE.REFERENCE_COUNT_LIMIT",
        calls = 0,
    )
    check(probe.result is XmlSignatureRejected && probe.resolver.deliveries.get() == 0)
    return probe
}

internal fun detachedReferenceUriXml(original: DetachedOriginal, uri: String): String =
    original.xml.replace(oldValue = "URI=\"$DETACHED_URI\"", newValue = "URI=\"$uri\"")
