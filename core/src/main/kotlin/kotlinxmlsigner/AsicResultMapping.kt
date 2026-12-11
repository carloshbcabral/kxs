package kotlinxmlsigner

import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.internal.asic.AsicPackageRejection
import kotlinxmlsigner.internal.asic.AsicPackageVerification as RuntimeVerification
import kotlinxmlsigner.internal.asic.AsicSignatureCheck
import kotlinxmlsigner.internal.asic.AsicSignatureState
import kotlinxmlsigner.internal.asic.AsicVerificationFault
import kotlinxmlsigner.internal.asic.AsicVerificationRejection as RuntimeRejection
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signatureapi.SignaturePublicMapping

/** Exhaustive adapter from archive verification receipts to sanitized public outcomes. */
internal object AsicResultMapping {
    fun verification(
        result: RuntimeVerification,
        dispatcher: CoroutineDispatcher,
    ): AsicPackageVerification =
        AsicPackageVerification(
            rejection = null,
            signatures = result.signatures.map { signature(result, it, dispatcher) },
            rejectedDocuments =
                result.documentsRejected.map { document ->
                    AsicRejectedSignatureDocument(
                        documentPath = document.path,
                        rejection = rejection(document.fault, isDocumentFault = true),
                        xmlFailure = xmlFailure(document.fault),
                    )
                },
            coveredPayloads = result.coveredPayloads,
            uncoveredPayloads = result.uncoveredPayloads,
        )

    private fun signature(
        result: RuntimeVerification,
        check: AsicSignatureCheck,
        dispatcher: CoroutineDispatcher,
    ): AsicSignatureVerification {
        val location = AsicSignatureLocation(check.documentPath, check.signatureIndex)
        val content =
            if (check.state == AsicSignatureState.VALID) {
                val references =
                    check.authenticatedPayloads.map { witness ->
                        AsicVerifiedReference(witness.path, witness.referenceIndexes)
                    }
                AsicVerifiedContent(references, result, dispatcher)
            } else {
                null
            }
        return AsicSignatureVerification(
            location = location,
            integrity = integrity(check.state),
            rejection = signatureRejection(check),
            content = content,
            xmlFailure = check.fault?.let(::xmlFailure),
        )
    }

    fun rejection(
        fault: AsicVerificationFault,
        isDocumentFault: Boolean = false,
    ): AsicVerificationRejection =
        when (fault) {
            is AsicVerificationFault.Profile -> profileRejection(fault.reason)
            is AsicVerificationFault.Archive -> archiveRejection(fault.reason)
            is AsicVerificationFault.Reference,
            is AsicVerificationFault.Primitive,
            is AsicVerificationFault.Xml -> xmlRejection(isDocumentFault)
        }

    private fun xmlRejection(isDocumentFault: Boolean): AsicVerificationRejection =
        if (isDocumentFault) {
            AsicVerificationRejection.SIGNATURE_DOCUMENT_REJECTED
        } else {
            AsicVerificationRejection.XML_SIGNATURE_REJECTED
        }

    private fun profileRejection(reason: RuntimeRejection): AsicVerificationRejection =
        when (reason) {
            RuntimeRejection.NO_CONFIGURED_KEY -> AsicVerificationRejection.NO_CONFIGURED_KEY
            RuntimeRejection.SIGNATURE_COUNT_LIMIT,
            RuntimeRejection.PAYLOAD_WORK_LIMIT,
            RuntimeRejection.MANIFEST_REFERENCE_LIMIT -> AsicVerificationRejection.RESOURCE_LIMIT
            RuntimeRejection.UNSUPPORTED_REFERENCE_FORM ->
                AsicVerificationRejection.UNSUPPORTED_REFERENCE
            RuntimeRejection.SIGNED_PROPERTIES ->
                AsicVerificationRejection.SIGNED_PROPERTIES_REJECTED
            RuntimeRejection.MANIFEST_TARGET -> AsicVerificationRejection.MANIFEST_REJECTED
            RuntimeRejection.PAYLOAD_REQUIRED -> AsicVerificationRejection.PAYLOAD_REQUIRED
        }

    private fun archiveRejection(reason: AsicPackageRejection): AsicVerificationRejection =
        when (reason) {
            AsicPackageRejection.BASELINE_LAYOUT_REQUIRED ->
                AsicVerificationRejection.BASELINE_LAYOUT_REQUIRED
            AsicPackageRejection.MISSING_REFERENCE_TARGET ->
                AsicVerificationRejection.MISSING_MEMBER
            AsicPackageRejection.INVALID_REFERENCE ->
                AsicVerificationRejection.UNSUPPORTED_REFERENCE
            AsicPackageRejection.UNSUPPORTED_SIGNATURE_ENVELOPE ->
                AsicVerificationRejection.UNSUPPORTED_SIGNATURE_ENVELOPE
            AsicPackageRejection.WIRE_LIMIT,
            AsicPackageRejection.ENTRY_LIMIT,
            AsicPackageRejection.PART_LIMIT,
            AsicPackageRejection.TOTAL_LIMIT -> AsicVerificationRejection.RESOURCE_LIMIT
            AsicPackageRejection.INVALID_ZIP,
            AsicPackageRejection.UNSUPPORTED_ZIP_LAYOUT,
            AsicPackageRejection.UNSUPPORTED_COMPRESSION,
            AsicPackageRejection.INVALID_NAME,
            AsicPackageRejection.CONFLICTING_NAMES,
            AsicPackageRejection.INCONSISTENT_ENTRY,
            AsicPackageRejection.INVALID_MIMETYPE,
            AsicPackageRejection.CONFLICTING_MIMETYPE,
            AsicPackageRejection.MISSING_SIGNATURE_DOCUMENT,
            AsicPackageRejection.INVALID_PAYLOAD_STRUCTURE,
            AsicPackageRejection.UNSUPPORTED_METADATA,
            AsicPackageRejection.UNSUPPORTED_SIGNATURE_FORMAT,
            AsicPackageRejection.INVALID_SIGNATURE_ENVELOPE ->
                AsicVerificationRejection.SIGNATURE_DOCUMENT_REJECTED
        }

    private fun xmlFailure(fault: AsicVerificationFault): XmlSignatureFailure? =
        when (fault) {
            is AsicVerificationFault.Profile,
            is AsicVerificationFault.Archive -> null
            is AsicVerificationFault.Reference ->
                SignaturePublicMapping.failure(SignatureFailure.Reference(fault.reason))
            is AsicVerificationFault.Primitive -> SignaturePublicMapping.failure(fault.failure)
            is AsicVerificationFault.Xml -> XmlSignatureFailure.Xml(fault.reason)
        }

    private fun integrity(state: AsicSignatureState): XmlSignatureCheckState =
        when (state) {
            AsicSignatureState.VALID -> XmlSignatureCheckState.VALID
            AsicSignatureState.INVALID_SIGNATURE,
            AsicSignatureState.INVALID_DIGEST -> XmlSignatureCheckState.INVALID
            AsicSignatureState.REJECTED -> XmlSignatureCheckState.NOT_EVALUATED
        }

    private fun signatureRejection(check: AsicSignatureCheck): AsicVerificationRejection? =
        when (check.state) {
            AsicSignatureState.VALID -> null
            AsicSignatureState.INVALID_SIGNATURE ->
                AsicVerificationRejection.SIGNATURE_VALUE_MISMATCH
            AsicSignatureState.INVALID_DIGEST -> AsicVerificationRejection.REFERENCE_DIGEST_MISMATCH
            AsicSignatureState.REJECTED -> rejection(checkNotNull(check.fault))
        }
}
