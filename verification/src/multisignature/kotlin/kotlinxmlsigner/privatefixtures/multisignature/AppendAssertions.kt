package kotlinxmlsigner.privatefixtures.multisignature

import kotlinxmlsigner.XmlAppendedSameDocumentSignature
import kotlinxmlsigner.XmlCanonicalComment
import kotlinxmlsigner.XmlCanonicalInstruction
import kotlinxmlsigner.XmlCanonicalText
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadElement
import kotlinxmlsigner.XmlSignatureAssessmentState
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureCreation
import kotlinxmlsigner.XmlSignatureCreationRejected
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureVerification

internal fun appendCreated(value: XmlSignatureCreation): XmlAppendedSameDocumentSignature {
    check(value is XmlAppendedSameDocumentSignature)
    return value
}

internal fun appendObservedLocations(value: XmlAppendedSameDocumentSignature): Unit {
    val old = value.preservedSignatureLocation
    val new = value.newSignatureLocation
    check(old.elementPath == listOf(AppendTotals.OLD_SLOT))
    check(new.elementPath == listOf(AppendTotals.NEW_SLOT))
    for (location in listOf(old, new)) {
        check(location.expectedName == appendSelection(AppendTotals.OLD_SLOT).location.expectedName)
        check(
            location.expectedParentName ==
                appendSelection(AppendTotals.OLD_SLOT).location.expectedParentName,
        )
    }
}

internal fun appendFailure(failure: XmlSignatureFailure): String {
    val reason =
        when (failure) {
            is XmlSignatureFailure.Xml -> {
                failure.reason.name
            }
            is XmlSignatureFailure.Signature -> {
                failure.reason.name
            }
            is XmlSignatureFailure.Reference -> {
                failure.reason.name
            }
            is XmlSignatureFailure.Receipt -> {
                failure.reason.name
            }
            is XmlSignatureFailure.Coverage -> {
                failure.reason.name
            }
        }
    return "${failure.domain.name}.$reason"
}

internal fun appendRejected(value: XmlSignatureCreation, expected: String): Unit {
    check(value is XmlSignatureCreationRejected)
    check(appendFailure(value.failure) == expected)
}

internal fun appendVerifyRejected(value: XmlSignatureVerification, expected: String): Unit {
    check(value is XmlSignatureRejected)
    check(appendFailure(value.failure) == expected)
}

internal fun appendChecked(value: XmlSignatureVerification): XmlSignatureChecked {
    check(value is XmlSignatureChecked)
    val assessments = value.assessments
    check(
        listOf(
                assessments.signerTrust,
                assessments.certificatePath,
                assessments.revocation,
                assessments.time,
                assessments.profile,
            )
            .all { it == XmlSignatureAssessmentState.NOT_ASSESSED },
    )
    return value
}

internal suspend fun appendValid(
    value: XmlSignatureVerification,
    targets: List<String>,
): XmlSignatureChecked {
    val checked = appendChecked(value)
    check(
        checked.signature == XmlSignatureCheckState.VALID &&
            checked.integrity == XmlSignatureCheckState.VALID,
    )
    check(checked.references.size == targets.size)
    checked.references.forEachIndexed { index, reference ->
        check(
            reference.index == index &&
                reference.state == XmlSignatureCheckState.VALID &&
                reference.failure == null,
        )
        check(reference.canonicalization?.uri == APPEND_EXCLUSIVE)
    }
    check(
        checked.coverage.state == XmlPayloadCoverageState.MATCH && checked.coverage.failure == null,
    )
    val payload = checkNotNull(checked.payload)
    check(
        payload.referenceIndex == 0 &&
            payload.root.name == appendLocation(targets.first()).expectedName,
    )
    check(payload.root.observedLocation.elementPath == appendLocation(targets.first()).elementPath)
    check(
        payload.root.observedLocation.expectedParentName ==
            appendLocation(targets.first()).expectedParentName,
    )
    check(appendPayloadText(payload.root) == if (targets.first() == "A") "alpha" else "beta")
    return checked
}

internal fun appendInvalidSignature(value: XmlSignatureVerification, count: Int): Unit {
    val checked = appendChecked(value)
    check(
        checked.signature == XmlSignatureCheckState.INVALID &&
            checked.integrity == XmlSignatureCheckState.INVALID,
    )
    check(
        checked.references.size == count &&
            checked.references.all { it.state == XmlSignatureCheckState.NOT_EVALUATED },
    )
    check(
        checked.payload == null && checked.coverage.state == XmlPayloadCoverageState.NOT_EVALUATED,
    )
}

internal fun appendInvalidReference(
    value: XmlSignatureVerification,
    states: List<XmlSignatureCheckState>,
): Unit {
    val checked = appendChecked(value)
    check(
        checked.signature == XmlSignatureCheckState.VALID &&
            checked.integrity == XmlSignatureCheckState.INVALID,
    )
    check(checked.references.map { it.state } == states)
    check(
        checked.payload == null && checked.coverage.state == XmlPayloadCoverageState.NOT_EVALUATED,
    )
}

internal fun appendCoverageFailure(value: XmlSignatureVerification): Unit {
    val checked = appendChecked(value)
    check(
        checked.signature == XmlSignatureCheckState.VALID &&
            checked.integrity == XmlSignatureCheckState.VALID,
    )
    check(checked.references.all { it.state == XmlSignatureCheckState.VALID })
    check(checked.coverage.state == XmlPayloadCoverageState.MISMATCH && checked.payload == null)
    check(appendFailure(checkNotNull(checked.coverage.failure)) == "COVERAGE.CONTENT_NOT_INCLUDED")
}

internal suspend fun appendPayloadText(element: XmlPayloadElement): String = buildString {
    for (content in element.content()) {
        when (content) {
            is XmlCanonicalText -> append(content.canonicalValue)
            is XmlPayloadElement -> append(appendPayloadText(content))
            is XmlCanonicalComment -> error("Excluded fixture comment was exposed.")
            is XmlCanonicalInstruction -> error("Unexpected fixture instruction.")
        }
    }
}
