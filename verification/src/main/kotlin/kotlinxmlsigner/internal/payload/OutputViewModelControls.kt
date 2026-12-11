package kotlinxmlsigner.internal.payload

import kotlinxmlsigner.XmlPayloadCoverage
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadCoverageWitness
import kotlinxmlsigner.XmlProtectedPayload
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.XmlSignatureAssessmentState
import kotlinxmlsigner.XmlSignatureAssessments
import kotlinxmlsigner.XmlSignatureCanonicalization
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureFailureDomain
import kotlinxmlsigner.XmlSignatureReceiptRejection
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.XmlSignatureReferenceResult
import kotlinxmlsigner.XmlSignatureRejection

internal fun ovClosedFailures() {
    val failures =
        listOf(
            XmlSignatureFailure.Xml(XmlRejection.MALFORMED_XML),
            XmlSignatureFailure.Signature(XmlSignatureRejection.PROVIDER_FAILURE),
            XmlSignatureFailure.Reference(XmlSignatureReferenceRejection.UNSUPPORTED_REFERENCE),
            XmlSignatureFailure.Receipt(XmlSignatureReceiptRejection.INVALID_TRACE),
            XmlSignatureFailure.Coverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED),
        )
    for (failure in failures) {
        when (failure) {
            is XmlSignatureFailure.Xml ->
                check(
                    failure.domain == XmlSignatureFailureDomain.XML &&
                        failure.reason == XmlRejection.MALFORMED_XML,
                )
            is XmlSignatureFailure.Signature ->
                check(
                    failure.domain == XmlSignatureFailureDomain.SIGNATURE &&
                        failure.reason == XmlSignatureRejection.PROVIDER_FAILURE,
                )
            is XmlSignatureFailure.Reference ->
                check(
                    failure.domain == XmlSignatureFailureDomain.REFERENCE &&
                        failure.reason == XmlSignatureReferenceRejection.UNSUPPORTED_REFERENCE,
                )
            is XmlSignatureFailure.Receipt ->
                check(
                    failure.domain == XmlSignatureFailureDomain.RECEIPT &&
                        failure.reason == XmlSignatureReceiptRejection.INVALID_TRACE,
                )
            is XmlSignatureFailure.Coverage ->
                check(
                    failure.domain == XmlSignatureFailureDomain.COVERAGE &&
                        failure.reason == XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED,
                )
        }
        check(!Throwable::class.java.isAssignableFrom(failure.javaClass))
        check(
            failure.javaClass.declaredFields.none {
                it.name in setOf("message", "cause", "suppressedExceptions")
            },
        )
    }
}

private fun uncheckedModel(
    signature: XmlSignatureCheckState,
    integrity: XmlSignatureCheckState,
    references: List<XmlSignatureReferenceResult>,
    coverage: XmlPayloadCoverage =
        XmlPayloadCoverage(
            state = XmlPayloadCoverageState.NOT_EVALUATED,
            failure = null,
            witness = null,
        ),
    payload: XmlProtectedPayload? = null,
): XmlSignatureChecked =
    XmlSignatureChecked(
        signature = signature,
        integrity = integrity,
        references = references,
        coverage = coverage,
        payload = payload,
        assessments = XmlSignatureAssessments(),
    )

internal fun ovUnassessed() {
    for (state in listOf(XmlSignatureCheckState.VALID, XmlSignatureCheckState.INVALID)) {
        val model = uncheckedModel(signature = state, integrity = state, references = emptyList())
        val assessment = model.assessments
        check(
            listOf(
                    assessment.signerTrust,
                    assessment.certificatePath,
                    assessment.revocation,
                    assessment.time,
                    assessment.profile,
                )
                .all { it == XmlSignatureAssessmentState.NOT_ASSESSED },
        )
        check(model.payload == null)
    }
}

internal fun ovOwnedReferences() {
    val references =
        arrayListOf(
            XmlSignatureReferenceResult(
                index = 0,
                state = XmlSignatureCheckState.VALID,
                canonicalization = null,
                failure = null,
            ),
            XmlSignatureReferenceResult(
                index = 1,
                state = XmlSignatureCheckState.NOT_EVALUATED,
                canonicalization = null,
                failure =
                    XmlSignatureFailure.Reference(
                        XmlSignatureReferenceRejection.UNRESOLVED_REFERENCE,
                    ),
            ),
        )
    val model =
        uncheckedModel(
            signature = XmlSignatureCheckState.VALID,
            integrity = XmlSignatureCheckState.NOT_EVALUATED,
            references = references,
        )
    references.clear()
    check(model.references.map { it.index } == listOf(0, 1))
    check(model.references[1].state == XmlSignatureCheckState.NOT_EVALUATED)
    rejectOutputListMutation(model.references)
    check(model.references.size == 2)
}

internal fun ovOwnedPrefixes() {
    val prefixes = linkedSetOf("p", "#default")
    val metadata =
        XmlSignatureCanonicalization(uri = OV_EXCLUSIVE_URI, inclusiveNamespacePrefixes = prefixes)
    prefixes.clear()
    check(metadata.inclusiveNamespacePrefixes == setOf("p", "#default"))
    rejectOutputSetMutation(metadata.inclusiveNamespacePrefixes)
    check(
        XmlSignatureCanonicalization(uri = OV_C14N_URI, inclusiveNamespacePrefixes = null)
            .inclusiveNamespacePrefixes == null,
    )
    check(
        XmlSignatureCanonicalization(
                uri = OV_EXCLUSIVE_URI,
                inclusiveNamespacePrefixes = emptySet(),
            )
            .inclusiveNamespacePrefixes == emptySet<String>(),
    )
    check(metadata.uri == OV_EXCLUSIVE_URI)
}

internal suspend fun ovPayloadStateGuard() {
    // State-only internal constructor tests do not issue an authenticated application payload.
    val view = outputFixture(OutputFixture.EMPTY).view()
    val method = XmlSignatureCanonicalization(uri = OV_C14N_URI, inclusiveNamespacePrefixes = null)
    val payload = XmlProtectedPayload(root = view, referenceIndex = 0, canonicalization = method)
    val witness =
        XmlPayloadCoverageWitness(
            referenceIndex = 0,
            canonicalization = method,
            observedLocation = view.observedLocation,
            excludedOwningSignature = null,
        )
    val coverage =
        XmlPayloadCoverage(state = XmlPayloadCoverageState.MATCH, failure = null, witness = witness)
    val valid =
        listOf(
            XmlSignatureReferenceResult(
                index = 0,
                state = XmlSignatureCheckState.VALID,
                canonicalization = method,
                failure = null,
            ),
        )
    for (state in listOf(XmlSignatureCheckState.INVALID, XmlSignatureCheckState.NOT_EVALUATED)) {
        rejectOutputState(
            state = state,
            method = method,
            valid = valid,
            coverage = coverage,
            payload = payload,
        )
    }
    expectOutputArgument {
        uncheckedModel(
            signature = XmlSignatureCheckState.VALID,
            integrity = XmlSignatureCheckState.VALID,
            references = emptyList(),
            coverage = coverage,
            payload = payload,
        )
    }
    rejectOutputCoverageStates(valid = valid, payload = payload)
    check(
        uncheckedModel(
                signature = XmlSignatureCheckState.VALID,
                integrity = XmlSignatureCheckState.VALID,
                references = valid,
                coverage = coverage,
                payload = payload,
            )
            .payload === payload,
    )
}

private fun rejectOutputCoverageStates(
    valid: List<XmlSignatureReferenceResult>,
    payload: XmlProtectedPayload,
) {
    for (state in listOf(XmlPayloadCoverageState.MISMATCH, XmlPayloadCoverageState.NOT_EVALUATED)) {
        expectOutputArgument {
            uncheckedModel(
                signature = XmlSignatureCheckState.VALID,
                integrity = XmlSignatureCheckState.VALID,
                references = valid,
                coverage = XmlPayloadCoverage(state = state, failure = null, witness = null),
                payload = payload,
            )
        }
    }
}

private fun rejectOutputState(
    state: XmlSignatureCheckState,
    method: XmlSignatureCanonicalization,
    valid: List<XmlSignatureReferenceResult>,
    coverage: XmlPayloadCoverage,
    payload: XmlProtectedPayload,
) {
    expectOutputArgument {
        uncheckedModel(
            signature = state,
            integrity = XmlSignatureCheckState.VALID,
            references = valid,
            coverage = coverage,
            payload = payload,
        )
    }
    expectOutputArgument {
        uncheckedModel(
            signature = XmlSignatureCheckState.VALID,
            integrity = state,
            references = valid,
            coverage = coverage,
            payload = payload,
        )
    }
    expectOutputArgument {
        uncheckedModel(
            signature = XmlSignatureCheckState.VALID,
            integrity = XmlSignatureCheckState.VALID,
            references =
                listOf(
                    XmlSignatureReferenceResult(
                        index = 0,
                        state = state,
                        canonicalization = method,
                        failure = null,
                    ),
                ),
            coverage = coverage,
            payload = payload,
        )
    }
}

internal fun <T> rejectOutputListMutation(values: List<T>) {
    // An intentional write attempt tests runtime ownership; it does not hide a type mismatch.
    // Deliberate forbidden-write probe of the owned unmodifiable output. Review if this local
    // ceases to be an immutability rejection fixture; no data is admitted through this cast.
    @Suppress("DontDowncastCollectionTypes") val mutable = values as MutableList<T>
    try {
        mutable.clear()
    } catch (_: UnsupportedOperationException) {
        return
    }
    error("Output list accepted mutation.")
}

private fun <T> rejectOutputSetMutation(values: Set<T>) {
    // Deliberate forbidden-write probe; the existing UnsupportedOperationException assertion
    // remains mandatory. Review if this fixture no longer tests forbidden prefix-set mutation.
    @Suppress("DontDowncastCollectionTypes") val mutable = values as MutableSet<T>
    try {
        mutable.clear()
    } catch (_: UnsupportedOperationException) {
        return
    }
    error("Output prefix set accepted mutation.")
}

private fun expectOutputArgument(action: () -> Unit) {
    try {
        action()
    } catch (_: IllegalArgumentException) {
        return
    }
    error("State-level payload guard did not reject.")
}
