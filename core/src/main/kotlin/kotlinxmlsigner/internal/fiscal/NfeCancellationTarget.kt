package kotlinxmlsigner.internal.fiscal

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlText

internal data class NfeCancellationIdentity(
    val accessKey: String,
    val model: NfeDocumentModel,
    val sequence: Int,
)

internal enum class NfeCancellationRejection {
    CALLER_IDENTITY,
    LAYOUT,
    EVENT_IDENTITY,
}

internal class NfeCancellationException(val reason: NfeCancellationRejection) :
    IllegalArgumentException("NF-e cancellation target rejected: ${reason.name}.")

internal object NfeCancellationTarget {
    private const val NAMESPACE = "http://www.portalfiscal.inf.br/nfe"
    private const val VERSION = "1.00"
    private const val VERSION_ATTRIBUTE = "versao"
    private const val EVENT_CODE = "110111"

    const val MAX_EVENTS: Int = 20

    fun select(
        document: XmlDocument,
        expected: NfeCancellationIdentity,
        checkpoint: () -> Unit,
    ): XmlSameDocumentReferenceTarget = selectBatch(document, listOf(expected), checkpoint).single()

    fun selectBatch(
        document: XmlDocument,
        expected: List<NfeCancellationIdentity>,
        checkpoint: () -> Unit,
    ): List<XmlSameDocumentReferenceTarget> {
        checkpoint()
        if (
            expected.size !in 1..MAX_EVENTS ||
                expected.any { identity -> !identity.isValid() } ||
                expected.toSet().size != expected.size
        ) {
            reject(NfeCancellationRejection.CALLER_IDENTITY)
        }
        val root = document.children.filterIsInstance<XmlElement>().singleOrNull()
        if (
            root == null || !root.named("envEvento") || root.attribute(VERSION_ATTRIBUTE) != VERSION
        ) {
            reject(NfeCancellationRejection.LAYOUT)
        }
        val envelope = root.elements(checkpoint)
        if (envelope.size != expected.size + 1 || !envelope.first().named("idLote")) {
            reject(NfeCancellationRejection.LAYOUT)
        }
        return expected.mapIndexed { index, identity ->
            checkpoint()
            selectEvent(
                event = envelope[index + 1],
                ordinal = index + 1,
                expected = identity,
                checkpoint = checkpoint,
            )
        }
    }

    private fun NfeCancellationIdentity.isValid(): Boolean =
        NfeSigningTarget.isAccessKey(accessKey, model) && sequence in 1..MAX_EVENTS

    private fun selectEvent(
        event: XmlElement,
        ordinal: Int,
        expected: NfeCancellationIdentity,
        checkpoint: () -> Unit,
    ): XmlSameDocumentReferenceTarget {
        if (!event.named("evento") || event.attribute(VERSION_ATTRIBUTE) != VERSION) {
            reject(NfeCancellationRejection.LAYOUT)
        }
        val information = event.information(checkpoint)
        val fields = information.elements(checkpoint)
        val detail = fields.singleField("detEvento")
        if (
            detail == null ||
                detail.attribute(VERSION_ATTRIBUTE) != VERSION ||
                detail.elements(checkpoint).singleField("descEvento")?.text() != "Cancelamento"
        ) {
            reject(NfeCancellationRejection.LAYOUT)
        }
        val expectedId =
            "ID$EVENT_CODE${expected.accessKey}${expected.sequence.toString().padStart(2, '0')}"
        if (information.attribute("Id") != expectedId || !fields.matchesIdentity(expected)) {
            reject(NfeCancellationRejection.EVENT_IDENTITY)
        }
        return XmlSameDocumentReferenceTarget(
            referenceUri = "#$expectedId",
            location =
                XmlElementLocation(
                    elementPath = listOf(ordinal, 0),
                    expectedName =
                        XmlExpandedName(namespaceUri = NAMESPACE, localName = "infEvento"),
                    expectedParentName =
                        XmlExpandedName(namespaceUri = NAMESPACE, localName = "evento"),
                ),
        )
    }

    private fun XmlElement.information(checkpoint: () -> Unit): XmlElement {
        val elements = elements(checkpoint)
        val information = elements.firstOrNull()
        if (information == null || !information.named("infEvento") || elements.size > 2) {
            reject(NfeCancellationRejection.LAYOUT)
        }
        val signature = elements.getOrNull(1)
        if (signature != null && !signature.isSignature()) {
            reject(NfeCancellationRejection.LAYOUT)
        }
        return information
    }

    private fun XmlElement.isSignature(): Boolean =
        name.localName == "Signature" && name.namespaceUri == SignatureAlgorithms.NAMESPACE

    private fun List<XmlElement>.matchesIdentity(expected: NfeCancellationIdentity): Boolean =
        singleField("chNFe")?.text() == expected.accessKey &&
            singleField("tpEvento")?.text() == EVENT_CODE &&
            singleField("nSeqEvento")?.text() == expected.sequence.toString()

    private fun XmlElement.named(localName: String): Boolean =
        name.localName == localName && name.namespaceUri == NAMESPACE

    private fun List<XmlElement>.singleField(name: String): XmlElement? = singleOrNull {
        it.named(name)
    }

    private fun reject(reason: NfeCancellationRejection): Nothing =
        throw NfeCancellationException(reason)
}

private fun XmlElement.attribute(localName: String): String? =
    attributes
        .singleOrNull { it.name.localName == localName && it.name.namespaceUri.isEmpty() }
        ?.value

private fun XmlElement.elements(checkpoint: () -> Unit): List<XmlElement> =
    children.mapNotNull { child ->
        checkpoint()
        child as? XmlElement
    }

private fun XmlElement.text(): String? = (children.singleOrNull() as? XmlText)?.value
