package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlSignatureCanonicalization
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureReceiptRejection
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.XmlSignatureReferenceResult
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.internal.c14n.CanonicalProjectionRejection
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureReferenceCheck
import kotlinxmlsigner.internal.signature.SignatureRejection

/** Closed conversion only; integrity, coverage and payload admission remain separate operations. */
internal object SignaturePublicMapping {
    fun failure(value: SignatureFailure): XmlSignatureFailure =
        when (value) {
            is SignatureFailure.Shape ->
                XmlSignatureFailure.Signature(signatureReason(value.reason))
            is SignatureFailure.Reference ->
                XmlSignatureFailure.Reference(referenceReason(value.reason))
            is SignatureFailure.Xml -> XmlSignatureFailure.Xml(value.reason)
            is SignatureFailure.Projection ->
                XmlSignatureFailure.Receipt(receiptReason(value.reason))
        }

    fun reference(value: SignatureReferenceCheck, index: Int): XmlSignatureReferenceResult =
        XmlSignatureReferenceResult(
            index = index,
            state = state(value.state),
            canonicalization = value.canonicalization?.let(::canonicalization),
            failure = value.failure?.let(::failure),
        )

    fun canonicalization(value: SignatureCanonicalization): XmlSignatureCanonicalization =
        XmlSignatureCanonicalization(
            uri = value.uri,
            inclusiveNamespacePrefixes = value.inclusivePrefixes,
        )

    // Every branch is an explicit enum translation, with no algorithmic decision or fallback.
    // Splitting it would obscure exhaustiveness. Revisit if processing logic is added here.
    @Suppress("CyclomaticComplexMethod")
    private fun signatureReason(value: SignatureRejection): XmlSignatureRejection =
        when (value) {
            SignatureRejection.STRUCTURE -> XmlSignatureRejection.STRUCTURE
            SignatureRejection.SIGNING_CERTIFICATE_MISMATCH ->
                XmlSignatureRejection.SIGNING_CERTIFICATE_MISMATCH
            SignatureRejection.SIGNATURE_SELECTION -> XmlSignatureRejection.SIGNATURE_SELECTION
            SignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM ->
                XmlSignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM
            SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM ->
                XmlSignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM
            SignatureRejection.UNSUPPORTED_CANONICALIZATION ->
                XmlSignatureRejection.UNSUPPORTED_CANONICALIZATION
            SignatureRejection.UNSUPPORTED_TRANSFORM -> XmlSignatureRejection.UNSUPPORTED_TRANSFORM
            SignatureRejection.UNSUPPORTED_PARAMETERS ->
                XmlSignatureRejection.UNSUPPORTED_PARAMETERS
            SignatureRejection.UNSUPPORTED_MANIFEST -> XmlSignatureRejection.UNSUPPORTED_MANIFEST
            SignatureRejection.MALFORMED_VALUE -> XmlSignatureRejection.MALFORMED_VALUE
            SignatureRejection.DIGEST_ENCODING -> XmlSignatureRejection.DIGEST_ENCODING
            SignatureRejection.SIGNATURE_ENCODING -> XmlSignatureRejection.SIGNATURE_ENCODING
            SignatureRejection.VALUE_LIMIT -> XmlSignatureRejection.VALUE_LIMIT
            SignatureRejection.REFERENCE_COUNT_LIMIT -> XmlSignatureRejection.REFERENCE_COUNT_LIMIT
            SignatureRejection.TRANSFORM_COUNT_LIMIT -> XmlSignatureRejection.TRANSFORM_COUNT_LIMIT
            SignatureRejection.SIGNED_INFO_LIMIT -> XmlSignatureRejection.SIGNED_INFO_LIMIT
            SignatureRejection.REFERENCE_BYTES_LIMIT -> XmlSignatureRejection.REFERENCE_BYTES_LIMIT
            SignatureRejection.CANONICAL_BYTES_LIMIT -> XmlSignatureRejection.CANONICAL_BYTES_LIMIT
            SignatureRejection.KEY_TYPE -> XmlSignatureRejection.KEY_TYPE
            SignatureRejection.KEY_SIZE -> XmlSignatureRejection.KEY_SIZE
            SignatureRejection.SIGNATURE_WIDTH -> XmlSignatureRejection.SIGNATURE_WIDTH
            SignatureRejection.SIGNATURE_PROCESSING_FAILURE ->
                XmlSignatureRejection.SIGNATURE_PROCESSING_FAILURE
            SignatureRejection.ALGORITHM_UNAVAILABLE -> XmlSignatureRejection.ALGORITHM_UNAVAILABLE
            SignatureRejection.KEY_UNUSABLE -> XmlSignatureRejection.KEY_UNUSABLE
            SignatureRejection.PROVIDER_FAILURE -> XmlSignatureRejection.PROVIDER_FAILURE
            SignatureRejection.RESOURCE_BYTES_LIMIT -> XmlSignatureRejection.RESOURCE_BYTES_LIMIT
            SignatureRejection.RESOURCE_DIGEST_BYTES_LIMIT ->
                XmlSignatureRejection.RESOURCE_DIGEST_BYTES_LIMIT
            SignatureRejection.RESOURCE_RESOLVER_CALL_LIMIT ->
                XmlSignatureRejection.RESOURCE_RESOLVER_CALL_LIMIT
            SignatureRejection.RESOURCE_RESOLUTION_FAILURE ->
                XmlSignatureRejection.RESOURCE_RESOLUTION_FAILURE
        }

    // Preserve one exhaustive typed translation; revisit if processing logic is added here.
    @Suppress("CyclomaticComplexMethod")
    private fun referenceReason(value: XmlReferenceRejection): XmlSignatureReferenceRejection =
        when (value) {
            XmlReferenceRejection.INVALID_ID -> XmlSignatureReferenceRejection.INVALID_ID
            XmlReferenceRejection.DUPLICATE_ID -> XmlSignatureReferenceRejection.DUPLICATE_ID
            XmlReferenceRejection.INVALID_ID_POLICY ->
                XmlSignatureReferenceRejection.INVALID_ID_POLICY
            XmlReferenceRejection.ID_LIMIT -> XmlSignatureReferenceRejection.ID_LIMIT
            XmlReferenceRejection.REFERENCE_LIMIT -> XmlSignatureReferenceRejection.REFERENCE_LIMIT
            XmlReferenceRejection.SELECTION_LIMIT -> XmlSignatureReferenceRejection.SELECTION_LIMIT
            XmlReferenceRejection.FOREIGN_SNAPSHOT ->
                XmlSignatureReferenceRejection.FOREIGN_SNAPSHOT
            XmlReferenceRejection.INVALID_KEY -> XmlSignatureReferenceRejection.INVALID_KEY
            XmlReferenceRejection.MALFORMED_REFERENCE ->
                XmlSignatureReferenceRejection.MALFORMED_REFERENCE
            XmlReferenceRejection.UNSUPPORTED_REFERENCE ->
                XmlSignatureReferenceRejection.UNSUPPORTED_REFERENCE
            XmlReferenceRejection.UNRESOLVED_REFERENCE ->
                XmlSignatureReferenceRejection.UNRESOLVED_REFERENCE
            XmlReferenceRejection.MISSING_REFERENCE_CONTEXT ->
                XmlSignatureReferenceRejection.MISSING_REFERENCE_CONTEXT
            XmlReferenceRejection.LOCATION_MISMATCH ->
                XmlSignatureReferenceRejection.LOCATION_MISMATCH
            XmlReferenceRejection.INVALID_TRANSFORM_CONTEXT ->
                XmlSignatureReferenceRejection.INVALID_TRANSFORM_CONTEXT
        }

    private fun receiptReason(value: CanonicalProjectionRejection): XmlSignatureReceiptRejection =
        when (value) {
            CanonicalProjectionRejection.EVENT_LIMIT -> XmlSignatureReceiptRejection.EVENT_LIMIT
            CanonicalProjectionRejection.TEXT_LIMIT -> XmlSignatureReceiptRejection.TEXT_LIMIT
            CanonicalProjectionRejection.WORK_LIMIT -> XmlSignatureReceiptRejection.WORK_LIMIT
            CanonicalProjectionRejection.INVALID_TRACE -> XmlSignatureReceiptRejection.INVALID_TRACE
        }

    fun state(value: SignatureCheckState): XmlSignatureCheckState =
        when (value) {
            SignatureCheckState.VALID -> XmlSignatureCheckState.VALID
            SignatureCheckState.INVALID -> XmlSignatureCheckState.INVALID
            SignatureCheckState.NOT_EVALUATED -> XmlSignatureCheckState.NOT_EVALUATED
        }
}
