package kotlinxmlsigner.internal.fiscal

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlDocument

/** The reviewed, single-target fiscal request layouts. */
internal sealed class NfeFiscalRequest(val rootName: String, val ownerPath: List<Int>) {
    abstract fun select(
        document: XmlDocument,
        checkpoint: () -> Unit,
    ): XmlSameDocumentReferenceTarget

    class Cancellation(private val identity: NfeCancellationIdentity) :
        NfeFiscalRequest("envEvento", listOf(1)) {
        override fun select(
            document: XmlDocument,
            checkpoint: () -> Unit,
        ): XmlSameDocumentReferenceTarget =
            NfeCancellationTarget.select(document, identity, checkpoint)
    }

    class Inutilization(private val identity: NfeInutilizationIdentity) :
        NfeFiscalRequest("inutNFe", emptyList()) {
        override fun select(
            document: XmlDocument,
            checkpoint: () -> Unit,
        ): XmlSameDocumentReferenceTarget =
            NfeInutilizationTarget.select(document, identity, checkpoint)
    }

    fun read(
        xml: String,
        form: NfeWireForm,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): NfeDocumentAdmission {
        val document = SecureXmlReader.read(xml, limits, checkpoint)
        val wire =
            NfeWireNamespaces.check(
                document = document,
                form = form,
                rootName = rootName,
                ownerPath = ownerPath,
                checkpoint = checkpoint,
            )
        val selected = select(document, checkpoint)
        check(selected.location.elementPath.dropLast(1) == ownerPath)
        val signature = wire?.let {
            NfeSignatureLayout(checkpoint).read(it.element, selected.referenceUri)
        }
        return NfeDocumentAdmission(
            document = document,
            target = selected,
            signature = signature,
            signaturePath = wire?.path,
        )
    }
}
