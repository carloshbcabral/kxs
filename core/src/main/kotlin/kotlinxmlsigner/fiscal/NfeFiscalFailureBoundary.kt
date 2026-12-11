package kotlinxmlsigner.fiscal

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.c14n.CanonicalOutputLimitExceeded
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.c14n.InvalidUnicodeSequence
import kotlinxmlsigner.internal.c14n.InvalidXmlCharacter
import kotlinxmlsigner.internal.fiscal.NfeCancellationException
import kotlinxmlsigner.internal.fiscal.NfeGenerationException
import kotlinxmlsigner.internal.fiscal.NfeGenerationRejection
import kotlinxmlsigner.internal.fiscal.NfeIntegrityException
import kotlinxmlsigner.internal.fiscal.NfeIntegrityRejection
import kotlinxmlsigner.internal.fiscal.NfeInutilizationTargetException
import kotlinxmlsigner.internal.fiscal.NfeSignatureLayoutException
import kotlinxmlsigner.internal.fiscal.NfeTargetException
import kotlinxmlsigner.internal.fiscal.NfeWireException
import kotlinxmlsigner.internal.reference.XmlReferenceException

internal fun <T> fiscalFailureBoundary(operation: () -> T): T =
    try {
        operation()
    } catch (failure: IllegalArgumentException) {
        throw failure.asFiscalFailure()
    }

private fun IllegalArgumentException.asFiscalFailure(): IllegalArgumentException =
    when (this) {
        is NfeCancellationException,
        is NfeInutilizationTargetException,
        is NfeTargetException -> fiscal(NfeFiscalRejection.INVALID_IDENTITY)
        is NfeSignatureLayoutException,
        is NfeWireException -> fiscal(NfeFiscalRejection.SIGNATURE_LAYOUT)
        is XmlReferenceException,
        is CanonicalProjectionException -> fiscal(NfeFiscalRejection.REFERENCES)
        is NfeGenerationException -> fiscal(reason.publicReason())
        is NfeIntegrityException -> fiscal(reason.publicReason())
        is XmlProcessingException ->
            NfeFiscalException(
                reason =
                    if (reason == XmlRejection.OUTPUT_LIMIT) {
                        NfeFiscalRejection.OUTPUT_LIMIT
                    } else {
                        NfeFiscalRejection.XML
                    },
                xmlReason = reason,
            )
        is CanonicalOutputLimitExceeded -> fiscal(NfeFiscalRejection.OUTPUT_LIMIT)
        is InvalidUnicodeSequence,
        is InvalidXmlCharacter ->
            NfeFiscalException(NfeFiscalRejection.XML, XmlRejection.INVALID_CHARACTER)
        else -> this
    }

private fun NfeGenerationRejection.publicReason(): NfeFiscalRejection =
    when (this) {
        NfeGenerationRejection.CERTIFICATE_FORMAT -> NfeFiscalRejection.CERTIFICATE
        NfeGenerationRejection.KEY_MISMATCH,
        NfeGenerationRejection.KEY_PARAMETERS -> NfeFiscalRejection.KEY
        NfeGenerationRejection.OUTPUT_LIMIT -> NfeFiscalRejection.OUTPUT_LIMIT
        NfeGenerationRejection.PROVIDER_FAILURE -> NfeFiscalRejection.PROVIDER
    }

private fun NfeIntegrityRejection.publicReason(): NfeFiscalRejection =
    when (this) {
        NfeIntegrityRejection.CERTIFICATE_FORMAT -> NfeFiscalRejection.CERTIFICATE
        NfeIntegrityRejection.CERTIFICATE_MISMATCH -> NfeFiscalRejection.CERTIFICATE_MISMATCH
        NfeIntegrityRejection.DIGEST_MISMATCH,
        NfeIntegrityRejection.SIGNATURE_MISMATCH -> NfeFiscalRejection.INTEGRITY
        NfeIntegrityRejection.KEY_PARAMETERS -> NfeFiscalRejection.KEY
        NfeIntegrityRejection.PROVIDER_FAILURE -> NfeFiscalRejection.PROVIDER
        NfeIntegrityRejection.TARGET_BINDING -> NfeFiscalRejection.REFERENCES
    }

private fun fiscal(reason: NfeFiscalRejection): NfeFiscalException = NfeFiscalException(reason)
