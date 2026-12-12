package kotlinxmlsigner.internal.signatureapi

import java.security.PublicKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.currentCoroutineContext
import kotlinxmlsigner.SignatureCheckedDetails
import kotlinxmlsigner.XadesVerificationChecks
import kotlinxmlsigner.XmlClassicArchiveTimestamps
import kotlinxmlsigner.XmlClassicValidationReferenceObservation
import kotlinxmlsigner.XmlClassicXReferenceTimestamps
import kotlinxmlsigner.XmlClassicXlValues
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureAssessments
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureManifestIssue
import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.XmlSignatureManifestReferenceResult
import kotlinxmlsigner.XmlSignatureManifestVerification
import kotlinxmlsigner.XmlSignatureSelection
import kotlinxmlsigner.XmlSignatureTimestampInput
import kotlinxmlsigner.XmlSignatureTimestampVerification
import kotlinxmlsigner.XmlSignatureValidationData
import kotlinxmlsigner.XmlXadesCertificateAdmission
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.captureClassicValidationRefs
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureManifestResult
import kotlinxmlsigner.internal.signature.SignatureManifestStop
import kotlinxmlsigner.internal.signature.SignatureProjectionRequest
import kotlinxmlsigner.internal.signature.SignatureTimestampParser
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureVerificationEngine
import kotlinxmlsigner.internal.signature.SignatureXadesMaterial
import kotlinxmlsigner.internal.signature.SigningCertificateIdentity
import kotlinxmlsigner.internal.xades.BaselineArchiveCapture
import kotlinxmlsigner.internal.xades.ClassicArchiveCapture
import kotlinxmlsigner.internal.xades.ClassicXCapture
import kotlinxmlsigner.internal.xades.DirectTimeCapture
import kotlinxmlsigner.internal.xades.DirectTimeInput
import kotlinxmlsigner.internal.xades.JcaProfileCertificate
import kotlinxmlsigner.internal.xades.ProfileSemanticTree
import kotlinxmlsigner.internal.xades.XadesDataReference
import kotlinxmlsigner.internal.xades.XadesProfileInspection
import kotlinxmlsigner.internal.xades.XadesUnsignedCapture
import kotlinxmlsigner.internal.xades.XadesUnsignedScope
import kotlinxmlsigner.internal.xades.XadesVerificationRequest
import kotlinxmlsigner.internal.xades.XadesWorkerResult
import kotlinxmlsigner.internal.xades.captureClassicXlValues
import kotlinxmlsigner.internal.xades.isClassicEvidence
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

/** One worker-confined source, selection budget, crypto engine and authenticated output receipt. */
internal class SignatureVerificationOperation(
    private val options: SignatureVerificationOptions,
    private val workerDispatcher: CoroutineDispatcher,
    private val checkpoint: () -> Unit,
) {
    suspend fun verify(
        xml: String,
        key: PublicKey,
        requirement: XmlPayloadRequirement,
        selection: SignatureVerificationSelection,
        timestampDiscovery: TimestampDiscovery,
    ): XmlSignatureTimestampVerification {
        val verified =
            verifySnapshot(xml = xml, key = key, requirement = requirement, selection = selection)
        val xades =
            verified.admission.payload?.let {
                inspectEvidence(
                    snapshot = verified,
                    discovery = timestampDiscovery,
                    certificateDer = selection.signingCertificateDer,
                )
            }
        return evidenceResult(checked(verified.result, verified.admission), xades)
    }

    suspend fun verifyXades(
        request: XadesVerificationRequest,
        certificate: SigningCertificateIdentity,
    ): XadesWorkerResult {
        val checked =
            verifySnapshot(
                xml = request.xml,
                key = certificate.publicKey,
                requirement = request.requirement,
                selection = request.selection,
            )
        val semanticTree = ProfileSemanticTree(checked.tree)
        val digestMatcher = JcaSignatureCrypto(options.rsa, checkpoint)
        val identity =
            JcaProfileCertificate(
                der = request.certificateDer,
                certificate = certificate,
                digestMatcher = digestMatcher,
                checkpoint = checked.tree.work.checkpoint,
            )
        val inspection =
            XadesProfileInspection(
                    tree = semanticTree,
                    digestMatcher = digestMatcher,
                    unsignedScope = request.unsignedScope,
                )
                .inspect(verified = checked.result, request = request, certificate = identity)
        val admission = xadesAdmission(checked, request.requirement, inspection.dataReference)
        val protectedPayload =
            admission.payload?.takeIf {
                inspection.assessment.status == XmlXadesProfileStatus.CONFORMS
            }
        val isTimestampScope = request.unsignedScope != XadesUnsignedScope.BASE_ONLY
        val issuesSignedPayload =
            request.unsignedScope == XadesUnsignedScope.CLASSIC_VALIDATION_REFERENCES ||
                request.unsignedScope == XadesUnsignedScope.BASELINE_EVIDENCE_VALUES
        val unsigned =
            if (isTimestampScope && protectedPayload != null) {
                captureUnsigned(
                    snapshot = checked,
                    tree = semanticTree,
                    request = request,
                    properties = inspection.unsignedProperties,
                )
            } else {
                XadesUnsignedCapture.Empty
            }
        return XadesWorkerResult(
            scope = request.unsignedScope,
            checks =
                XadesVerificationChecks(
                    signature = SignaturePublicMapping.state(checked.result.signatureState),
                    integrity = SignaturePublicMapping.state(checked.result.integrityState),
                    references = publicReferences(checked.result),
                    coverage = admission.coverage,
                    certificateAdmission =
                        XmlXadesCertificateAdmission.PLATFORM_ACCEPTED_EXACT_BYTES,
                ),
            inspection = inspection.copy(dataReference = null, unsignedProperties = null),
            payload = if (!isTimestampScope || issuesSignedPayload) protectedPayload else null,
            unsigned = unsigned,
        )
    }

    private fun captureUnsigned(
        snapshot: VerifiedSignatureSnapshot,
        tree: ProfileSemanticTree,
        request: XadesVerificationRequest,
        properties: XmlNodeKey?,
    ): XadesUnsignedCapture {
        if (request.unsignedScope == XadesUnsignedScope.BASELINE_ARCHIVE) {
            val archives =
                BaselineArchiveCapture(tree, snapshot.canonicalWork)
                    .inspect(verified = snapshot.result, unsigned = properties)
            return XadesUnsignedCapture.Empty.copy(baselineArchives = archives)
        }
        val timestamp =
            captureDirectTimestamp(
                snapshot = snapshot,
                tree = tree,
                request = request,
                properties = properties,
            )
        val references =
            if (request.unsignedScope.isClassicEvidence()) {
                captureClassicValidationRefs(tree, properties)
            } else {
                XmlClassicValidationReferenceObservation.NotExamined
            }
        val isArchiveScope = request.unsignedScope == XadesUnsignedScope.CLASSIC_ARCHIVE
        val isLongTermScope =
            isArchiveScope || request.unsignedScope == XadesUnsignedScope.CLASSIC_LONG_TERM_VALUES
        val classicX =
            if (
                isLongTermScope ||
                    request.unsignedScope == XadesUnsignedScope.CLASSIC_REFERENCE_TIMESTAMPS
            ) {
                ClassicXCapture(
                        tree,
                        snapshot.canonicalWork,
                        scope = request.unsignedScope,
                    )
                    .inspect(signature = snapshot.result.shape.signature, unsigned = properties)
            } else {
                XmlClassicXReferenceTimestamps.NotExamined
            }
        val values =
            if (isLongTermScope) {
                captureClassicXlValues(tree, properties)
            } else {
                XmlClassicXlValues.NotExamined
            }
        val archives =
            if (isArchiveScope) {
                ClassicArchiveCapture(tree, snapshot.canonicalWork)
                    .inspect(verified = snapshot.result, unsigned = properties)
            } else {
                XmlClassicArchiveTimestamps.NotExamined
            }
        return XadesUnsignedCapture(
            timestamp = timestamp,
            references = references,
            classicX = classicX,
            classicXlValues = values,
            archives = archives,
        )
    }

    private fun xadesAdmission(
        checked: VerifiedSignatureSnapshot,
        requirement: XmlPayloadRequirement,
        reference: XadesDataReference?,
    ): SignaturePayloadAdmissionResult =
        if (
            reference != null &&
                (reference.index != requirement.referenceIndex ||
                    reference.target != checked.payloadKey)
        ) {
            mismatchingPayload(
                XmlSignatureFailure.Coverage(XmlPayloadCoverageRejection.REFERENCE_WITNESS_MISSING),
            )
        } else {
            checked.admission
        }

    private suspend fun verifySnapshot(
        xml: String,
        key: PublicKey,
        requirement: XmlPayloadRequirement,
        selection: SignatureVerificationSelection,
    ): VerifiedSignatureSnapshot {
        val work =
            XmlSelectionWork(options.reference, checkpoint, currentCoroutineContext()[XmlWorkFrame])
        val inputs = SignatureVerificationInputs(options, work)
        inputs.check(requirement, selection.signature)
        val snapshot =
            XmlSnapshot.prepare(
                xml = xml,
                idPolicy = inputs.idPolicy(selection.idPolicy),
                limits = options.xml,
                work = work,
            )
        val lookup = SignatureLocationLookup(snapshot, work)
        val signature = lookup.signature(selection.signature)
        val payloadKey = lookup.find(requirement.location)
        val request = payloadKey?.let { target ->
            SignatureProjectionRequest(
                target = target,
                referenceIndex = requirement.referenceIndex,
                budget = CanonicalProjectionBudget(options.projection, checkpoint, work.frame),
            )
        }
        val tree = SignatureTree(snapshot, work)
        val engine =
            SignatureVerificationEngine(
                tree = tree,
                limits = options.signature,
                xmlOutputLimit = options.xml.maxOutputBytes,
                crypto = JcaSignatureCrypto(options.rsa, checkpoint),
                projection = request,
                manifestLimits = selection.manifestLimits,
            )
        val canonicalWork = engine.canonicalWork()
        val result =
            engine.verify(
                signature = signature,
                key = key,
                allowExtendedTransforms = true,
                canonicalWork = canonicalWork,
            )
        val admission =
            SignaturePayloadAdmission(
                    snapshot = snapshot,
                    work = work,
                    receiptLimits = options.receipt,
                    workerDispatcher = workerDispatcher,
                )
                .check(result, requirement, payloadKey)
        return VerifiedSignatureSnapshot(
            tree = tree,
            canonicalWork = canonicalWork,
            result = result,
            admission = admission,
            payloadKey = payloadKey,
        )
    }

    private fun evidenceResult(
        verification: XmlSignatureChecked,
        xades: SignatureXadesMaterial?,
    ): XmlSignatureTimestampVerification =
        XmlSignatureTimestampVerification(
            verification = verification,
            timestampInputs = xades?.run { timestamps.map(::XmlSignatureTimestampInput) }.orEmpty(),
            signatureValidationData =
                xades?.run { signatureValidationData.map(::XmlSignatureValidationData) }.orEmpty(),
            directValidationData = xades?.directValidationData?.let(::XmlSignatureValidationData),
        )

    private fun inspectEvidence(
        snapshot: VerifiedSignatureSnapshot,
        discovery: TimestampDiscovery,
        certificateDer: ByteArray?,
    ): SignatureXadesMaterial? {
        if (certificateDer != null) snapshot.checkSigningCertificate(certificateDer)
        if (discovery == TimestampDiscovery.NONE) return null
        return snapshot.xadesProperties(
            capturesValidationData = discovery != TimestampDiscovery.INPUTS,
            capturesSignatureData = discovery.isSignatureDataEnabled,
            capturesDirectValues = discovery.isDirectValuesEnabled,
        )
    }

    private fun checked(
        result: SignatureEngineResult,
        admission: SignaturePayloadAdmissionResult,
    ): XmlSignatureChecked {
        val references = publicReferences(result)
        return XmlSignatureChecked(
            signature = SignaturePublicMapping.state(result.signatureState),
            integrity = SignaturePublicMapping.state(result.integrityState),
            references = references,
            coverage = admission.coverage,
            payload = admission.payload,
            details =
                SignatureCheckedDetails(
                    assessments = XmlSignatureAssessments(),
                    manifest = result.manifest?.let(::manifestResult),
                ),
        )
    }

    private fun publicReferences(result: SignatureEngineResult) =
        result.references
            .mapIndexed { index, reference ->
                checkpoint()
                SignaturePublicMapping.reference(reference, index)
            }
            .also { checkpoint() }

    private fun manifestResult(value: SignatureManifestResult): XmlSignatureManifestVerification =
        XmlSignatureManifestVerification(
            state = SignaturePublicMapping.state(value.state),
            references =
                value.references.map { reference ->
                    checkpoint()
                    XmlSignatureManifestReferenceResult(
                        path = reference.path,
                        state = SignaturePublicMapping.state(reference.state),
                        failure = reference.failure?.let(SignaturePublicMapping::failure),
                    )
                },
            issue = value.stop?.let(::manifestIssue),
        )

    private fun manifestIssue(stop: SignatureManifestStop): XmlSignatureManifestIssue =
        XmlSignatureManifestIssue(
            path = stop.path,
            rejection = stop.rejection,
            failure = stop.failure?.let(SignaturePublicMapping::failure),
        )
}

private fun captureDirectTimestamp(
    snapshot: VerifiedSignatureSnapshot,
    tree: ProfileSemanticTree,
    request: XadesVerificationRequest,
    properties: XmlNodeKey?,
): DirectTimeInput {
    val isBaselineEvidenceScope =
        request.unsignedScope == XadesUnsignedScope.BASELINE_EVIDENCE_VALUES
    return DirectTimeCapture(tree, request).inspect(properties) {
        snapshot.xadesProperties(
            capturesValidationData = isBaselineEvidenceScope,
            capturesSignatureData = false,
            capturesDirectValues = isBaselineEvidenceScope,
        )
    }
}

/** All mutable processing remains confined to the call that created this snapshot. */
private class VerifiedSignatureSnapshot(
    val tree: SignatureTree,
    val canonicalWork: SignatureCanonicalWork,
    val result: SignatureEngineResult,
    val admission: SignaturePayloadAdmissionResult,
    val payloadKey: XmlNodeKey?,
) {
    fun xadesProperties(
        capturesValidationData: Boolean,
        capturesSignatureData: Boolean,
        capturesDirectValues: Boolean,
    ): SignatureXadesMaterial {
        check(result.integrityState == SignatureCheckState.VALID)
        return SignatureTimestampParser(
                tree = tree,
                capturesValidationData = capturesValidationData,
                isSignatureDataEnabled = capturesSignatureData,
                isDirectValuesEnabled = capturesDirectValues,
            )
            .read(result) { method ->
                val node = tree.elements(result.shape.signature)[1]
                val selection =
                    XmlNodeSelection.Builder(tree.snapshot, tree.work)
                        .includeSubtree(node)
                        .build(node)
                canonicalWork.write(selection = selection, method = method, isSignedInfo = false)
            }
    }

    fun checkSigningCertificate(certificateDer: ByteArray) {
        check(result.integrityState == SignatureCheckState.VALID)
        SignatureTimestampParser(
                tree = tree,
                capturesValidationData = false,
                isSignatureDataEnabled = false,
                isDirectValuesEnabled = false,
            )
            .checkSigningCertificate(result, certificateDer)
    }
}

internal data class SignatureVerificationSelection(
    val signature: XmlSignatureSelection,
    val idPolicy: XmlSignatureIdPolicy,
    val manifestLimits: XmlSignatureManifestLimits? = null,
    val signingCertificateDer: ByteArray? = null,
)

internal enum class TimestampDiscovery {
    NONE,
    INPUTS,
    INPUTS_AND_VALIDATION_DATA,
    ALL_VALIDATION_DATA,
    INCLUDING_DIRECT_VALUES;

    val isSignatureDataEnabled: Boolean
        get() = this == ALL_VALIDATION_DATA || this == INCLUDING_DIRECT_VALUES

    val isDirectValuesEnabled: Boolean
        get() = this == INCLUDING_DIRECT_VALUES
}
