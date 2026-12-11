package kotlinxmlsigner.privatecoverage.signaturegap

import kotlinx.coroutines.CoroutineDispatcher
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
import kotlinxmlsigner.internal.signatureapi.SignaturePayloadAdmission

/** Contract probes supply engine states explicitly; none constitutes signature verification. */
internal suspend fun GapSuite.appendIntegrityCases(
    inputs: GapInputs,
    workerDispatcher: CoroutineDispatcher,
) {
    appendIntegrityRoutingCases(inputs)
    appendPreservationCases(inputs)
    appendAdmissionOrderingCase(inputs, workerDispatcher)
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
    workerDispatcher: CoroutineDispatcher,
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
        // A null payload and exhausted selection budget are sentinels, not relaxed coverage rules.
        for (state in listOf(SignatureCheckState.INVALID, SignatureCheckState.NOT_EVALUATED)) {
            var checkpoints = 0
            val work =
                XmlSelectionWork(XmlReferenceLimits(maxSelectionVisits = 0)) { checkpoints++ }
            val admission =
                SignaturePayloadAdmission(
                    snapshot = fixture.snapshot,
                    work = work,
                    receiptLimits = XmlSignatureReceiptLimits(),
                    workerDispatcher = workerDispatcher,
                )
            expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) {
                admission.validateForPreservation(
                    fixture.result(signatureState = state),
                    requirement,
                    payloadKey = null,
                )
            }
            check(checkpoints == 1)
        }
        var checkpoints = 0
        val work = XmlSelectionWork(XmlReferenceLimits(maxSelectionVisits = 0)) { checkpoints++ }
        val admission =
            SignaturePayloadAdmission(
                snapshot = fixture.snapshot,
                work = work,
                receiptLimits = XmlSignatureReceiptLimits(),
                workerDispatcher = workerDispatcher,
            )
        // The same sentinel is reached when integrity permits reference/witness work.
        expectReference(XmlReferenceRejection.SELECTION_LIMIT) {
            admission.validateForPreservation(fixture.result(), requirement, payloadKey = null)
        }
        check(checkpoints == 2)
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
