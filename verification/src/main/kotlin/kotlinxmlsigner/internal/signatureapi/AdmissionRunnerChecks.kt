package kotlinxmlsigner.internal.signatureapi

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureReceiptRejection
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.c14n.CanonicalProjectionRejection
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.path

internal fun adLocation(snapshot: XmlSnapshot, key: XmlNodeKey): XmlElementLocation {
    val node = snapshot.element(key)
    val parent = snapshot.record(key).parent
    val parentName =
        if (parent == snapshot.documentKey) {
            null
        } else {
            val name = snapshot.element(checkNotNull(parent)).name
            XmlExpandedName(namespaceUri = name.namespaceUri, localName = name.localName)
        }
    return XmlElementLocation(
        elementPath = snapshot.path(key) {},
        expectedName =
            XmlExpandedName(namespaceUri = node.name.namespaceUri, localName = node.name.localName),
        expectedParentName = parentName,
    )
}

internal fun adRequirement(run: AdEngineRun): XmlPayloadRequirement =
    XmlPayloadRequirement(adLocation(run.snapshot, checkNotNull(run.target)))

internal fun adRequireValid(run: AdEngineRun): Unit {
    check(run.result.signatureState == SignatureCheckState.VALID)
    check(run.result.integrityState == SignatureCheckState.VALID)
    check(
        run.result.references.isNotEmpty() &&
            run.result.references.all { it.state == SignatureCheckState.VALID },
    )
}

internal suspend fun adAdmit(
    run: AdEngineRun,
    requirement: XmlPayloadRequirement = adRequirement(run),
    limits: XmlSignatureReceiptLimits = XmlSignatureReceiptLimits(),
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
): SignaturePayloadAdmissionResult =
    SignaturePayloadAdmission(
            snapshot = run.snapshot,
            work = run.work,
            receiptLimits = limits,
            workerDispatcher = workerDispatcher,
        )
        .check(run.result, requirement, run.target)

internal fun adMatch(result: SignaturePayloadAdmissionResult): Unit {
    check(result.coverage.state == XmlPayloadCoverageState.MATCH && result.coverage.failure == null)
    check(result.payload != null && result.coverage.witness != null)
}

internal fun adMismatch(
    result: SignaturePayloadAdmissionResult,
    reason: XmlPayloadCoverageRejection,
): Unit {
    check(result.coverage.state == XmlPayloadCoverageState.MISMATCH && result.payload == null)
    val failure = result.coverage.failure
    check(failure is XmlSignatureFailure.Coverage && failure.reason == reason)
}

internal fun adReceiptMismatch(
    result: SignaturePayloadAdmissionResult,
    reason: XmlSignatureReceiptRejection,
): Unit {
    check(result.coverage.state == XmlPayloadCoverageState.MISMATCH && result.payload == null)
    val failure = result.coverage.failure
    check(failure is XmlSignatureFailure.Receipt && failure.reason == reason)
}

internal fun adReferenceMismatch(
    result: SignaturePayloadAdmissionResult,
    reason: XmlSignatureReferenceRejection,
): Unit {
    check(result.coverage.state == XmlPayloadCoverageState.MISMATCH && result.payload == null)
    val failure = result.coverage.failure
    check(failure is XmlSignatureFailure.Reference && failure.reason == reason)
}

internal fun adExpectCoverage(reason: XmlPayloadCoverageRejection, operation: () -> Unit): Unit {
    try {
        operation()
    } catch (failure: PayloadCoverageException) {
        check(failure.reason == reason)
        return
    }
    error("Expected a closed coverage rejection.")
}

internal fun adExpectReceipt(reason: CanonicalProjectionRejection, operation: () -> Unit): Unit {
    try {
        operation()
    } catch (failure: CanonicalProjectionException) {
        check(failure.reason == reason)
        return
    }
    error("Expected a closed receipt rejection.")
}

internal fun adExpectReference(reason: XmlReferenceRejection, operation: () -> Unit): Unit {
    try {
        operation()
    } catch (failure: XmlReferenceException) {
        check(failure.reason == reason)
        return
    }
    error("Expected a closed reference rejection.")
}
