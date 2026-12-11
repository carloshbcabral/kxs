package kotlinxmlsigner.internal.fiscal

import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import java.time.format.ResolverStyle
import java.util.Locale
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.fiscal.EsocialS1000Exception
import kotlinxmlsigner.fiscal.EsocialS1000Rejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureShapeParser
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlText

private const val NAMESPACE = "http://www.esocial.gov.br/schema/evt/evtInfoEmpregador/v_S_01_03_00"
private const val ROOT = "eSocial"
private const val EVENT = "evtInfoEmpregador"
private const val EMPLOYER_BASE_WIDTH = 8
private const val MAXIMUM_PROCESS_VERSION_LENGTH = 20
private const val MAXIMUM_CERTIFICATE_TEXT = 32_768
private val eventIdShape = Regex("ID1[A-Z0-9]{8}0{6}([0-9]{14})[0-9]{5}")
private val localTimestamp =
    DateTimeFormatter.ofPattern("uuuuMMddHHmmss", Locale.ROOT)
        .withResolverStyle(ResolverStyle.STRICT)

internal val esocialS1000Payload: XmlPayloadRequirement =
    XmlPayloadRequirement(
        location =
            XmlElementLocation(
                elementPath = emptyList(),
                expectedName = XmlExpandedName(namespaceUri = NAMESPACE, localName = ROOT),
                expectedParentName = null,
            ),
    )

internal class EsocialS1000Document(
    private val limits: XmlLimits,
    private val signatureLimits: SignatureOperationLimits,
    private val work: XmlSelectionWork,
) {
    fun read(xml: String, expectedEventId: String, form: NfeWireForm): ByteArray? {
        work.checkpoint()
        checkEventId(expectedEventId)
        val document = SecureXmlReader.read(xml, limits, work.checkpoint)
        val root =
            document.children.filterIsInstance<XmlElement>().singleOrNull() ?: eventRejected()
        if (root.name.localName != ROOT || root.name.namespaceUri != NAMESPACE) eventRejected()
        val declared =
            try {
                NfeWireNamespaces.checkStandalone(
                    document = document,
                    form = form,
                    root = XmlName(namespaceUri = NAMESPACE, localName = ROOT, prefix = ""),
                    checkpoint = work.checkpoint,
                )
            } catch (_: NfeWireException) {
                layoutRejected()
            }
        val event = root.children.filterIsInstance<XmlElement>().firstOrNull()
        val expectedChildren = if (declared == null) listOf(EVENT) else listOf(EVENT, "Signature")
        if (root.attributes.isNotEmpty() || elementNames(root) != expectedChildren) layoutRejected()
        checkEmployerEvent(checkNotNull(event), expectedEventId)
        if (declared == null) return null
        val snapshot = XmlSnapshot.fromDocument(document = document, limits = limits, work = work)
        val grammar = SignatureTree(snapshot, work)
        val signature = grammar.elements(snapshot.rootKey)[1]
        return readCertificate(grammar, signature)
    }

    private fun checkEventId(eventId: String) {
        val match = eventIdShape.matchEntire(eventId) ?: eventRejected()
        val timestamp = match.groupValues[1]
        try {
            if (LocalDateTime.parse(timestamp, localTimestamp).year < 1) eventRejected()
        } catch (_: DateTimeParseException) {
            eventRejected()
        }
    }

    private fun checkEmployerEvent(event: XmlElement, expectedEventId: String) {
        val id = event.attributes.singleOrNull() ?: eventRejected()
        if (id.name.localName != "Id" || id.value != expectedEventId) eventRejected()
        val (eventInfo, employer, operation) =
            businessChildren(event, "ideEvento", "ideEmpregador", "infoEmpregador")
        val (environment, emitter, producer) =
            businessChildren(eventInfo, "tpAmb", "procEmi", "verProc")
        if (environment.value() !in setOf("1", "2") || emitter.value() != "1") eventRejected()
        val version = producer.value()
        if (version.length !in 1..MAXIMUM_PROCESS_VERSION_LENGTH || version.isBlank()) {
            eventRejected()
        }
        val (kind, base) = businessChildren(employer, "tpInsc", "nrInsc")
        val registration = base.value()
        if (kind.value() != "1" || !expectedEventId.startsWith("ID1${registration}000000")) {
            eventRejected()
        }
        if (registration.length != EMPLOYER_BASE_WIDTH) eventRejected()
        val (inclusion) = businessChildren(operation, "inclusao")
        businessChildren(inclusion, "idePeriodo", "infoCadastro")
    }

    private fun businessChildren(parent: XmlElement, vararg names: String): List<XmlElement> {
        if (parent.attributes.isNotEmpty() && parent.name.localName != EVENT) eventRejected()
        if (elementNames(parent) != names.toList()) eventRejected()
        return parent.children.filterIsInstance<XmlElement>()
    }

    private fun elementNames(parent: XmlElement): List<String> = buildList {
        for (child in parent.children) {
            work.selectionVisit()
            when (child) {
                is XmlElement -> add(child.name.localName)
                is XmlText -> if (child.value.any { it !in " \t\r\n" }) eventRejected()
                is XmlComment,
                is XmlInstruction -> Unit
            }
        }
    }

    private fun XmlElement.value(): String {
        if (attributes.isNotEmpty()) eventRejected()
        return (children.singleOrNull() as? XmlText)?.value ?: eventRejected()
    }

    private fun readCertificate(tree: SignatureTree, signature: XmlNodeKey): ByteArray =
        try {
            val shape = SignatureShapeParser(tree, signatureLimits).parse(signature)
            val reference = shape.references.singleOrNull() ?: layoutRejected()
            if (
                shape.method != SignatureMethod.RSA_SHA256 ||
                    shape.canonicalization.uri != SignatureAlgorithms.C14N10 ||
                    reference.transforms.map { it.algorithm } != expectedTransforms
            ) {
                layoutRejected()
            }
            if (tree.attributes(reference.element, setOf("URI"))["URI"] != "") layoutRejected()
            tree.attributes(signature, emptySet())
            tree.attributes(shape.signedInfo, emptySet())
            val children = tree.elements(signature)
            if (children.size != SIGNATURE_CHILDREN) layoutRejected()
            tree.attributes(children[1], emptySet())
            decodeLeaf(tree, children[2])
        } catch (_: SignatureOperationException) {
            layoutRejected()
        }

    private fun decodeLeaf(tree: SignatureTree, keyInfo: XmlNodeKey): ByteArray {
        tree.element(keyInfo, "KeyInfo")
        tree.attributes(keyInfo, emptySet())
        val data = onlySignatureChild(tree, keyInfo, "X509Data")
        val leaf = onlySignatureChild(tree, data, "X509Certificate")
        return SignatureBase64.decode(
            lexical = tree.text(leaf, MAXIMUM_CERTIFICATE_TEXT),
            maximumLexicalCharacters = MAXIMUM_CERTIFICATE_TEXT,
            maximumDecodedBytes = SigningCertificateInput.MAXIMUM_BYTES,
            checkpoint = work.checkpoint,
        )
    }

    private fun onlySignatureChild(
        tree: SignatureTree,
        parent: XmlNodeKey,
        name: String,
    ): XmlNodeKey {
        val key = tree.elements(parent).singleOrNull() ?: layoutRejected()
        tree.element(key, name)
        tree.attributes(key, emptySet())
        return key
    }

    private companion object {
        const val SIGNATURE_CHILDREN = 3
        val expectedTransforms = listOf(SignatureAlgorithms.ENVELOPED, SignatureAlgorithms.C14N10)
    }
}

private fun eventRejected(): Nothing =
    throw EsocialS1000Exception(EsocialS1000Rejection.INVALID_EVENT)

private fun layoutRejected(): Nothing =
    throw EsocialS1000Exception(EsocialS1000Rejection.SIGNATURE_LAYOUT)
