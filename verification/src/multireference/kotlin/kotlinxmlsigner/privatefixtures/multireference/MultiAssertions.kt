package kotlinxmlsigner.privatefixtures.multireference

import kotlinxmlsigner.XmlCanonicalComment
import kotlinxmlsigner.XmlCanonicalInstruction
import kotlinxmlsigner.XmlCanonicalText
import kotlinxmlsigner.XmlCreatedSameDocumentSignature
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

internal fun multiCreated(value: XmlSignatureCreation): XmlCreatedSameDocumentSignature {
    check(value is XmlCreatedSameDocumentSignature)
    return value
}

internal fun multiCreationFailure(value: XmlSignatureCreation, expected: String): Unit {
    check(value is XmlSignatureCreationRejected)
    check(multiFailure(value.failure) == expected)
}

internal fun multiVerificationFailure(value: XmlSignatureVerification, expected: String): Unit {
    check(value is XmlSignatureRejected)
    check(multiFailure(value.failure) == expected)
}

internal fun multiFailure(failure: XmlSignatureFailure): String {
    val reason =
        when (failure) {
            is XmlSignatureFailure.Xml -> failure.reason.name
            is XmlSignatureFailure.Signature -> failure.reason.name
            is XmlSignatureFailure.Reference -> failure.reason.name
            is XmlSignatureFailure.Receipt -> failure.reason.name
            is XmlSignatureFailure.Coverage -> failure.reason.name
        }
    return "${failure.domain.name}.$reason"
}

internal fun multiChecked(value: XmlSignatureVerification): XmlSignatureChecked {
    check(value is XmlSignatureChecked)
    val states = value.assessments
    check(
        listOf(
                states.signerTrust,
                states.certificatePath,
                states.revocation,
                states.time,
                states.profile,
            )
            .all { it == XmlSignatureAssessmentState.NOT_ASSESSED },
    )
    return value
}

internal suspend fun multiValid(
    value: XmlSignatureVerification,
    count: Int,
    index: Int,
    id: String,
    text: String,
): XmlSignatureChecked {
    val checked = multiChecked(value)
    check(
        checked.signature == XmlSignatureCheckState.VALID &&
            checked.integrity == XmlSignatureCheckState.VALID,
    )
    check(checked.references.size == count)
    checked.references.forEachIndexed { position, reference ->
        check(
            reference.index == position &&
                reference.state == XmlSignatureCheckState.VALID &&
                reference.failure == null,
        )
        check(reference.canonicalization?.uri == MULTI_EXCLUSIVE)
    }
    check(
        checked.coverage.state == XmlPayloadCoverageState.MATCH && checked.coverage.failure == null,
    )
    val payload = checkNotNull(checked.payload)
    check(payload.referenceIndex == index && payload.canonicalization.uri == MULTI_EXCLUSIVE)
    check(payload.root.observedLocation.elementPath == multiLocation(id).elementPath)
    check(payload.root.name == multiLocation(id).expectedName)
    check(payload.root.observedLocation.expectedParentName == multiLocation(id).expectedParentName)
    check(multiPayloadText(payload.root) == text)
    check(payload.root.attributes().none { it.name.localName in setOf("tenant", "stamp") })
    return checked
}

internal fun multiInvalid(
    value: XmlSignatureVerification,
    isSignatureValid: Boolean,
    referenceStates: List<XmlSignatureCheckState>,
): XmlSignatureChecked {
    val checked = multiChecked(value)
    check(
        checked.signature ==
            if (isSignatureValid) XmlSignatureCheckState.VALID else XmlSignatureCheckState.INVALID,
    )
    check(checked.integrity == XmlSignatureCheckState.INVALID)
    check(checked.references.map { it.state } == referenceStates)
    check(
        checked.coverage.state == XmlPayloadCoverageState.NOT_EVALUATED && checked.payload == null,
    )
    return checked
}

internal fun multiCoverageFailure(value: XmlSignatureVerification, expected: String): Unit {
    val checked = multiChecked(value)
    check(
        checked.signature == XmlSignatureCheckState.VALID &&
            checked.integrity == XmlSignatureCheckState.VALID,
    )
    check(checked.references.all { it.state == XmlSignatureCheckState.VALID })
    check(checked.coverage.state == XmlPayloadCoverageState.MISMATCH && checked.payload == null)
    check(multiFailure(checkNotNull(checked.coverage.failure)) == expected)
}

internal suspend fun multiPayloadText(element: XmlPayloadElement): String = buildString {
    for (content in element.content()) {
        when (content) {
            is XmlCanonicalText -> append(content.canonicalValue)
            is XmlPayloadElement -> append(multiPayloadText(content))
            is XmlCanonicalComment -> error("Excluded comment was exposed.")
            is XmlCanonicalInstruction -> error("Unexpected instruction in fixed payload.")
        }
    }
}
