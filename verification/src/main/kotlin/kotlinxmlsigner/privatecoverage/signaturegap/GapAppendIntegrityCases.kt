package kotlinxmlsigner.privatecoverage.signaturegap

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.c14n.CanonicalProjectionRejection
import kotlinxmlsigner.internal.creation.requireAppendIntegrity
import kotlinxmlsigner.internal.creation.requireAppendReference
import kotlinxmlsigner.internal.creation.requirePreservedSignature
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signatureapi.PayloadAdmissionValidator

/** Contract probes supply engine states explicitly; none constitutes signature verification. */
internal suspend fun GapSuite.appendIntegrityCases(
    inputs: GapInputs,
) {
    appendIntegrityRoutingCases(inputs)
    appendPreservationCases(inputs)
    appendAdmissionOrderingCase(inputs)
}

private suspend fun GapSuite.appendIntegrityRoutingCases(inputs: GapInputs) {
    case("SG067") {
        val fixture = GapAppendFixture(inputs, checkpoint)
        val failures: List<SignatureFailure?> =
            listOf(
                SignatureFailure.Shape(SignatureRejection.CANONICAL_BYTES_LIMIT),
                SignatureFailure.Reference(XmlReferenceRejection.SELECTION_LIMIT),
                SignatureFailure.Xml(XmlRejection.OUTPUT_LIMIT),
                SignatureFailure.Projection(CanonicalProjectionRejection.WORK_LIMIT),
                null,
            )
        for (failure in failures) {
            val state =
                if (failure == null) SignatureCheckState.VALID else SignatureCheckState.INVALID
            val reference = fixture.reference(state, failure)
            val result = fixture.result(references = listOf(reference))
            expectAppendFailure(failure) { requireAppendReference(reference) }
            expectAppendFailure(failure) { requireAppendIntegrity(result) }
            check(result.integrityState == state)
        }
    }
    case("SG068") {
        val fixture = GapAppendFixture(inputs, checkpoint)
        for (state in listOf(SignatureCheckState.INVALID, SignatureCheckState.NOT_EVALUATED)) {
            val reference = fixture.reference(state)
            check(reference.failure == null)
            expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) {
                requireAppendReference(reference)
            }
            val result = fixture.result(references = listOf(reference))
            check(result.integrityState == state)
            expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) {
                requireAppendIntegrity(result)
            }
        }
        requireAppendReference(fixture.reference())
        requireAppendIntegrity(fixture.result())
    }
    case("SG069") {
        val fixture = GapAppendFixture(inputs, checkpoint)
        for (state in listOf(SignatureCheckState.INVALID, SignatureCheckState.NOT_EVALUATED)) {
            val result = fixture.result(signatureState = state, references = emptyList())
            check(result.references.isEmpty() && result.integrityState == state)
            expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) {
                requireAppendIntegrity(result)
            }
        }
        requireAppendIntegrity(fixture.result())
    }
}

private suspend fun GapSuite.appendPreservationCases(inputs: GapInputs) {
    case("SG070") {
        val fixture = GapAppendFixture(inputs, checkpoint)
        val original = fixture.evaluation()
        val unchanged = GapAppendFixture(inputs, checkpoint).evaluation()
        check(original.signedInfo !== unchanged.signedInfo)
        check(original.signedInfo.contentEquals(inputs.bytes("base/signedinfo.c14n")))
        requirePreservedSignature(original = original, current = unchanged)
        val changed =
            GapAppendFixture(inputs, checkpoint, fixture.changedSignedInfoXml()).evaluation()
        check(!original.signedInfo.contentEquals(changed.signedInfo))
        check(
            original.result.shape.signatureValue.contentEquals(changed.result.shape.signatureValue),
        )
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) {
            requirePreservedSignature(original = original, current = changed)
        }
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) {
            requirePreservedSignature(original = changed, current = original)
        }
    }
    case("SG071") {
        val fixture = GapAppendFixture(inputs, checkpoint)
        val original = fixture.evaluation()
        val unchanged = GapAppendFixture(inputs, checkpoint).evaluation()
        check(original.result.shape.signatureValue !== unchanged.result.shape.signatureValue)
        requirePreservedSignature(original = original, current = unchanged)
        val changed =
            GapAppendFixture(inputs, checkpoint, fixture.changedSignatureValueXml()).evaluation()
        check(original.signedInfo.contentEquals(changed.signedInfo))
        check(
            !original.result.shape.signatureValue.contentEquals(
                changed.result.shape.signatureValue,
            ),
        )
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) {
            requirePreservedSignature(original = original, current = changed)
        }
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) {
            requirePreservedSignature(original = changed, current = original)
        }
    }
}

private suspend fun GapSuite.appendAdmissionOrderingCase(
    inputs: GapInputs,
) {
    case("SG072") {
        val fixture = GapAppendFixture(inputs, checkpoint)
        val requirement =
            XmlPayloadRequirement(
                location =
                    XmlElementLocation(
                        elementPath = emptyList(),
                        expectedName =
                            XmlExpandedName(namespaceUri = "urn:unmatched", localName = "Payload"),
                        expectedParentName = null,
                    ),
            )
        for (state in listOf(SignatureCheckState.INVALID, SignatureCheckState.NOT_EVALUATED)) {
            for (key in listOf(null, fixture.snapshot.rootKey)) {
                var checkpoints = 0
                val work =
                    XmlSelectionWork(XmlReferenceLimits(maxSelectionVisits = 1)) { checkpoints++ }
                val admission =
                    PayloadAdmissionValidator(fixture.snapshot, work, XmlSignatureReceiptLimits())
                expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) {
                    admission.validateForPreservation(
                        fixture.result(signatureState = state),
                        requirement,
                        payloadKey = key,
                    )
                }
                check(checkpoints == 1)
            }
        }
        // The single reference consumes the first visit. The location lookup needs the next one.
        val valid = fixture.result()
        check(valid.references.size == 1)
        for (visits in 0..1) {
            var checkpoints = 0
            val work =
                XmlSelectionWork(XmlReferenceLimits(maxSelectionVisits = visits)) { checkpoints++ }
            val admission =
                PayloadAdmissionValidator(fixture.snapshot, work, XmlSignatureReceiptLimits())
            expectReference(XmlReferenceRejection.SELECTION_LIMIT) {
                admission.validateForPreservation(
                    valid,
                    requirement,
                    payloadKey = fixture.snapshot.rootKey,
                )
            }
            check(checkpoints == 2 + visits)
        }
    }
}

private fun expectAppendFailure(failure: SignatureFailure?, action: () -> Unit) {
    when (failure) {
        is SignatureFailure.Shape -> {
            expectShape(failure.reason, action)
        }
        is SignatureFailure.Reference -> {
            expectReference(failure.reason, action)
        }
        is SignatureFailure.Xml -> {
            expectXml(failure.reason, action)
        }
        is SignatureFailure.Projection -> {
            try {
                action()
            } catch (rejected: CanonicalProjectionException) {
                check(rejected.reason == failure.reason)
                return
            }
            error("Expected typed projection rejection.")
        }
        null -> {
            action()
        }
    }
}
