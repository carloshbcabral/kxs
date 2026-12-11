package kotlinxmlsigner.fiscal

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.internal.fiscal.NfeCancellationBatch
import kotlinxmlsigner.internal.fiscal.NfeCancellationIdentity
import kotlinxmlsigner.internal.fiscal.NfeDocumentModel
import kotlinxmlsigner.internal.fiscal.NfeDocumentSigning
import kotlinxmlsigner.internal.fiscal.NfeFiscalRequest
import kotlinxmlsigner.internal.fiscal.NfeInutilizationIdentity
import kotlinxmlsigner.internal.fiscal.NfeInvoiceIdentity
import kotlinxmlsigner.internal.fiscal.NfePinnedIntegrity
import kotlinxmlsigner.internal.fiscal.NfeSigningCredentials

internal fun signFiscal(
    xml: String,
    operation: NfeOperation,
    credentials: NfeSigningCredentials,
    limits: XmlLimits,
    checkpoint: () -> Unit,
): String =
    when (operation) {
        is NfeOperation.Invoice ->
            NfeDocumentSigning.create(
                xml = xml,
                invoice = operation.identity(),
                credentials = credentials,
                limits = limits,
                checkpoint = checkpoint,
            )
        is NfeOperation.CancellationBatch ->
            NfeDocumentSigning.create(
                xml = xml,
                batch = operation.batch(),
                credentials = credentials,
                limits = limits,
                checkpoint = checkpoint,
            )
        is NfeOperation.Inutilization ->
            NfeDocumentSigning.create(
                xml = xml,
                request = operation.request(),
                credentials = credentials,
                limits = limits,
                checkpoint = checkpoint,
            )
    }

internal fun verifyFiscal(
    xml: String,
    operation: NfeOperation,
    certificate: ByteArray,
    limits: XmlLimits,
    checkpoint: () -> Unit,
): List<XmlSameDocumentReferenceTarget> =
    when (operation) {
        is NfeOperation.Invoice ->
            listOf(
                NfePinnedIntegrity.verify(
                    xml = xml,
                    invoice = operation.identity(),
                    pinnedCertificate = certificate,
                    limits = limits,
                    checkpoint = checkpoint,
                ),
            )
        is NfeOperation.CancellationBatch ->
            NfePinnedIntegrity.verify(
                xml = xml,
                batch = operation.batch(),
                pinnedCertificate = certificate,
                limits = limits,
                checkpoint = checkpoint,
            )
        is NfeOperation.Inutilization ->
            listOf(
                NfePinnedIntegrity.verify(
                    xml = xml,
                    request = operation.request(),
                    pinnedCertificate = certificate,
                    limits = limits,
                    checkpoint = checkpoint,
                ),
            )
    }

private fun NfeOperation.Invoice.identity(): NfeInvoiceIdentity =
    NfeInvoiceIdentity(accessKey, model.internalModel())

private fun NfeOperation.CancellationBatch.batch(): NfeCancellationBatch =
    NfeCancellationBatch(
        events.map { event ->
            NfeCancellationIdentity(
                accessKey = event.accessKey,
                model = event.model.internalModel(),
                sequence = event.sequence,
            )
        },
    )

private fun NfeOperation.Inutilization.request(): NfeFiscalRequest =
    NfeFiscalRequest.Inutilization(
        NfeInutilizationIdentity(
            stateCode = stateCode,
            year = year,
            cnpj = cnpj,
            model = model.internalModel(),
            series = range.series,
            firstNumber = range.firstNumber,
            lastNumber = range.lastNumber,
            environment = environment,
        ),
    )

private fun NfeModel.internalModel(): NfeDocumentModel =
    when (this) {
        NfeModel.NFE -> NfeDocumentModel.NFE
        NfeModel.NFCE -> NfeDocumentModel.NFCE
    }
