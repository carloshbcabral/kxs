package kotlinxmlsigner.internal.xades.attachment

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.XmlBaselineArchiveAttachment
import kotlinxmlsigner.XmlBaselineArchiveMaterial
import kotlinxmlsigner.XmlBaselineArchiveTimestamp
import kotlinxmlsigner.XmlBaselineArchiveTimestamps
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureSelection
import kotlinxmlsigner.XmlTimestampLimits
import kotlinxmlsigner.XmlXadesCertificateBinding
import kotlinxmlsigner.XmlXadesDirectTimestamp
import kotlinxmlsigner.XmlXadesSignedPrerequisites
import kotlinxmlsigner.XmlXadesSignedStatus
import kotlinxmlsigner.XmlXadesVerifier
import kotlinxmlsigner.internal.xmlwork.XmlPhase
import kotlinxmlsigner.internal.xmlwork.XmlWorkBudget

private const val SIGNED_BASELINE_FAILURE = "ARCHIVE_SIGNED_BASELINE"

internal class ArchiveAppendOperation(
    private val original: String,
    private val signer: ByteArray,
    private val payload: XmlPayloadRequirement,
    private val signature: XmlSignatureSelection.At,
    private val ids: XmlSignatureIdPolicy,
    private val limits: XmlTimestampLimits,
) {
    private val work = XmlWorkBudget(limits.workPolicy())
    private val path = signature.location.elementPath
    private val beforeVerifier = XmlXadesVerifier(xmlLimits = limits.xml)
    private val outputVerifier =
        XmlXadesVerifier(xmlLimits = XmlLimits(maxInputBytes = limits.maxFinalBytes))

    suspend fun append(
        candidate: XmlBaselineArchiveMaterial,
        expectedPriorCount: Int,
    ): XmlBaselineArchiveAttachment {
        require(candidate.token.size <= limits.maxTokenBytes) { "ARCHIVE_TOKEN_LIMIT" }
        val prepared =
            work.within(XmlPhase.BASE) {
                val before = originalLayout()
                require(before.archiveCount == expectedPriorCount) { "ARCHIVE_PRIOR_COUNT" }
                val archives = readArchives(beforeVerifier, original)
                require(archives.size == expectedPriorCount) { "ARCHIVE_PRIOR_COUNT" }
                requireBaselineEvidence(before)
                archives to before.original()
            }
        val draft =
            work.within(XmlPhase.ATTACH) {
                originalLayout().withCandidate(candidate)
            }
        val reopened = work.within(XmlPhase.REOPEN) { readArchives(outputVerifier, draft) }
        work.within(XmlPhase.COMPARE) {
            val context = currentCoroutineContext()
            val restored =
                ArchiveAppendLayout(
                        xml = draft,
                        path = path,
                        parseLimits = XmlLimits(maxInputBytes = limits.maxFinalBytes),
                        outputLimit = limits.maxFinalBytes,
                        context = context,
                    )
                    .withoutLastArchive()
            check(prepared.second == restored) { "ARCHIVE_XML_CHANGED" }
            check(reopened.size == expectedPriorCount + 1) { "ARCHIVE_APPEND_COUNT" }
            for ((before, after) in prepared.first.zip(reopened)) {
                context.ensureActive()
                checkSameStamp(before, after)
            }
            val latest = reopened.last()
            check(
                latest.propertyId == candidate.id &&
                    latest.canonicalizationAlgorithm == ARCHIVE_EXCLUSIVE &&
                    latest.inclusiveNamespacePrefixes.orEmpty().isEmpty(),
            ) {
                "ARCHIVE_OUTPUT_METHOD"
            }
            check(latest.copyTokens().single().contentEquals(candidate.token)) {
                "ARCHIVE_OUTPUT_TOKEN"
            }
            val newEvidence = checkNotNull(latest.validationData) { "ARCHIVE_OUTPUT_EVIDENCE" }
            check(
                newEvidence.copyCertificates().single().contentEquals(candidate.issuer) &&
                    newEvidence.copyCrls().single().contentEquals(candidate.crl) &&
                    newEvidence.copyOcspResponses().isEmpty(),
            ) {
                "ARCHIVE_OUTPUT_EVIDENCE"
            }
        }
        currentCoroutineContext().ensureActive()
        return XmlBaselineArchiveAttachment(unassessedXml = draft, stamps = reopened)
    }

    private suspend fun requireBaselineEvidence(before: ArchiveAppendLayout) {
        val base = if (before.isBaselineProjectionRequired) before.baselineOnly() else original
        val baseInspection =
            if (before.isBaselineProjectionRequired) outputVerifier else beforeVerifier
        val lt =
            baseInspection.inspectBaselineEvidenceValues(
                xml = base,
                signingCertificateDer = signer,
                requiredPayload = payload,
                signatureSelection = signature,
                idPolicy = ids,
            )
        requireSigned(lt.signedPrerequisites)
        val baseStamp =
            lt.directTimestamp as? XmlXadesDirectTimestamp.Captured ?: error("ARCHIVE_LT_TIMESTAMP")
        val tsaEvidence = checkNotNull(baseStamp.input.validationData) { "ARCHIVE_LT_TSA_EVIDENCE" }
        requireCrlValues(
            certificates = tsaEvidence.copyCertificates(),
            crls = tsaEvidence.copyCrls(),
            ocspResponses = tsaEvidence.copyOcspResponses(),
        )
        val signerEvidence = checkNotNull(lt.directValidationData) { "ARCHIVE_LT_SIGNER_EVIDENCE" }
        requireCrlValues(
            certificates = signerEvidence.copyCertificates(),
            crls = signerEvidence.copyCrls(),
            ocspResponses = signerEvidence.copyOcspResponses(),
        )
    }

    private suspend fun originalLayout(): ArchiveAppendLayout =
        ArchiveAppendLayout(
            xml = original,
            path = path,
            parseLimits = limits.xml,
            outputLimit = limits.maxFinalBytes,
            context = currentCoroutineContext(),
        )

    private suspend fun readArchives(
        verifier: XmlXadesVerifier,
        xml: String,
    ): List<XmlBaselineArchiveTimestamp> {
        val inspection =
            verifier.inspectBaselineArchiveTimestamps(
                xml = xml,
                signingCertificateDer = signer,
                requiredPayload = payload,
                signatureSelection = signature,
                idPolicy = ids,
            )
        requireSigned(inspection.signedPrerequisites)
        return when (val state = inspection.archiveTimestamps) {
            XmlBaselineArchiveTimestamps.Absent -> emptyList()
            is XmlBaselineArchiveTimestamps.Captured -> state.stamps
            is XmlBaselineArchiveTimestamps.NotCaptured -> error(state.reasonCode)
            XmlBaselineArchiveTimestamps.NotExamined -> error("ARCHIVE_NOT_EXAMINED")
        }
    }
}

private fun requireSigned(signed: XmlXadesSignedPrerequisites) {
    require(
        signed.status == XmlXadesSignedStatus.MATCHED &&
            signed.signature == XmlSignatureCheckState.VALID &&
            signed.integrity == XmlSignatureCheckState.VALID,
    ) {
        SIGNED_BASELINE_FAILURE
    }
    require(
        signed.references.isNotEmpty() &&
            signed.references.all { it.state == XmlSignatureCheckState.VALID },
    ) {
        SIGNED_BASELINE_FAILURE
    }
    require(
        signed.certificateBinding == XmlXadesCertificateBinding.MATCH &&
            signed.coverage.state == XmlPayloadCoverageState.MATCH,
    ) {
        SIGNED_BASELINE_FAILURE
    }
}

private fun requireCrlValues(
    certificates: List<ByteArray>,
    crls: List<ByteArray>,
    ocspResponses: List<ByteArray>,
) {
    require(certificates.isNotEmpty() && crls.size == 1 && ocspResponses.isEmpty()) {
        "ARCHIVE_LT_CRL_PROFILE"
    }
}

private fun sameBytes(a: List<ByteArray>, b: List<ByteArray>): Boolean =
    a.size == b.size && a.zip(b).all { (x, y) -> x.contentEquals(y) }

private fun checkSameStamp(
    before: XmlBaselineArchiveTimestamp,
    after: XmlBaselineArchiveTimestamp,
) {
    check(
        before.propertyId == after.propertyId &&
            before.canonicalizationAlgorithm == after.canonicalizationAlgorithm &&
            before.inclusiveNamespacePrefixes == after.inclusiveNamespacePrefixes,
    ) {
        "ARCHIVE_PRIOR_INPUT_CHANGED"
    }
    check(
        before.coveredUnsignedProperties == after.coveredUnsignedProperties &&
            before.copyCanonicalInput().contentEquals(after.copyCanonicalInput()) &&
            sameBytes(a = before.copyTokens(), b = after.copyTokens()),
    ) {
        "ARCHIVE_PRIOR_INPUT_CHANGED"
    }
    val oldData = checkNotNull(before.validationData) { "ARCHIVE_PRIOR_EVIDENCE_MISSING" }
    val newData = checkNotNull(after.validationData) { "ARCHIVE_PRIOR_EVIDENCE_MISSING" }
    check(
        sameBytes(a = oldData.copyCertificates(), b = newData.copyCertificates()) &&
            sameBytes(a = oldData.copyCrls(), b = newData.copyCrls()) &&
            sameBytes(a = oldData.copyOcspResponses(), b = newData.copyOcspResponses()),
    ) {
        "ARCHIVE_PRIOR_EVIDENCE_CHANGED"
    }
}
