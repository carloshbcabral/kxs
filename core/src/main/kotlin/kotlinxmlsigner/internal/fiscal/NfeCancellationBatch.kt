package kotlinxmlsigner.internal.fiscal

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.xml.SecureXmlReader

/** Owns the caller's ordered identity list for an entire cancellation envelope. */
internal class NfeCancellationBatch(expected: List<NfeCancellationIdentity>) {
    private val identities: List<NfeCancellationIdentity>

    init {
        if (expected.size !in 1..NfeCancellationTarget.MAX_EVENTS) {
            throw NfeCancellationException(NfeCancellationRejection.CALLER_IDENTITY)
        }
        identities = expected.toList()
    }

    fun read(
        xml: String,
        form: NfeWireForm,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): List<NfeDocumentAdmission> {
        val document = SecureXmlReader.read(xml, limits, checkpoint)
        val targets = NfeCancellationTarget.selectBatch(document, identities, checkpoint)
        val paths = targets.map { it.location.elementPath.dropLast(1) }
        val wire =
            NfeWireNamespaces.checkMany(
                document = document,
                form = form,
                rootName = "envEvento",
                ownerPaths = paths,
                checkpoint = checkpoint,
            )
        return targets.mapIndexed { index, target ->
            val item = wire.getOrNull(index)
            val signature = item?.let {
                NfeSignatureLayout(checkpoint).read(it.element, target.referenceUri)
            }
            NfeDocumentAdmission(
                document = document,
                target = target,
                signature = signature,
                signaturePath = item?.path,
            )
        }
    }
}
