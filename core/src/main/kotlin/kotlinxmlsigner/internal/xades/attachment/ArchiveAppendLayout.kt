package kotlinxmlsigner.internal.xades.attachment

import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.XmlBaselineArchiveMaterial
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.c14n.AttachmentShellWriter
import kotlinxmlsigner.internal.xades.XadesCreationElements
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlText
import kotlinxmlsigner.internal.xmlwork.XmlTraversalWork
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

private const val DS = "http://www.w3.org/2000/09/xmldsig#"
private const val XADES = "http://uri.etsi.org/01903/v1.3.2#"
private const val BASELINE_LT_PREFIX_SIZE = 4
private const val ARCHIVE_PAIR_SIZE = 2
private const val MAXIMUM_ARCHIVES = 2
private const val ARCHIVE_LAYOUT = "ARCHIVE_LAYOUT"
private const val TIMESTAMP_VALIDATION_DATA = "TimeStampValidationData"

private const val TIME = "http://uri.etsi.org/01903/v1.4.1#"
internal const val ARCHIVE_EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#"

private fun XmlElement.named(uri: String, local: String): Boolean =
    name.namespaceUri == uri && name.localName == local

internal class ArchiveAppendLayout(
    xml: String,
    path: List<Int>,
    parseLimits: XmlLimits,
    private val outputLimit: Int,
    private val context: CoroutineContext,
) {
    private val frame = checkNotNull(context[XmlWorkFrame])
    private val document =
        SecureXmlReader.read(
            xml = xml,
            limits = parseLimits,
            checkpoint = context::ensureActive,
            frame = frame,
        )
    private val observedIds = mutableSetOf<String>()
    private val ancestors = mutableListOf<XmlElement>()
    private val prefix: List<XmlElement>
    private val properties: XmlElement
    private val selectedSignature: XmlElement
    private val qualifyingObject: XmlElement
    internal val archiveCount: Int
    internal val isBaselineProjectionRequired: Boolean

    init {
        val soleSignature = findSingleSignature()
        var current = elements(document.children).single()
        ancestors.add(current)
        for (ordinal in path) {
            current =
                elements(current.children).getOrNull(ordinal)
                    ?: error("ARCHIVE_SIGNATURE_SELECTION")
            ancestors.add(current)
        }
        require(current === soleSignature) { "ARCHIVE_SIGNATURE_SELECTION" }
        selectedSignature = soleSignature
        val objects = elements(current.children).filter { it.named(uri = DS, local = "Object") }
        val owners = objects.flatMap { obj ->
            elements(obj.children)
                .filter { it.named(uri = XADES, local = "QualifyingProperties") }
                .map { obj to it }
        }
        val (obj, qualifying) = owners.single()
        qualifyingObject = obj
        val unsigned =
            elements(qualifying.children).single {
                it.named(uri = XADES, local = "UnsignedProperties")
            }
        properties =
            elements(unsigned.children).single {
                it.named(uri = XADES, local = "UnsignedSignatureProperties")
            }
        ancestors.addAll(listOf(obj, qualifying, unsigned, properties))
        val direct = elements(properties.children)
        val archiveChildren = direct.size - BASELINE_LT_PREFIX_SIZE
        require(
            archiveChildren in 0..(MAXIMUM_ARCHIVES * ARCHIVE_PAIR_SIZE) &&
                archiveChildren % ARCHIVE_PAIR_SIZE == 0,
        ) {
            ARCHIVE_LAYOUT
        }
        prefix = direct.take(BASELINE_LT_PREFIX_SIZE)
        val (timestamp, timestampEvidence) = prefix
        val (certificates, revocations) =
            prefix.subList(fromIndex = ARCHIVE_PAIR_SIZE, toIndex = BASELINE_LT_PREFIX_SIZE)
        require(
            timestamp.named(uri = XADES, local = "SignatureTimeStamp") &&
                timestampEvidence.named(uri = TIME, local = TIMESTAMP_VALIDATION_DATA),
        ) {
            "ARCHIVE_LT_LAYOUT"
        }
        require(
            certificates.named(uri = XADES, local = "CertificateValues") &&
                revocations.named(uri = XADES, local = "RevocationValues"),
        ) {
            "ARCHIVE_LT_LAYOUT"
        }
        val tail = direct.drop(BASELINE_LT_PREFIX_SIZE).chunked(ARCHIVE_PAIR_SIZE)
        require(
            tail.all { pair ->
                pair[0].named(uri = TIME, local = "ArchiveTimeStamp") &&
                    pair[1].named(uri = TIME, local = TIMESTAMP_VALIDATION_DATA)
            },
        ) {
            ARCHIVE_LAYOUT
        }
        archiveCount = tail.size
        isBaselineProjectionRequired = archiveCount != 0 || objects.size > 1
    }

    private fun visit() {
        context.ensureActive()
        frame.tree()
    }

    private fun elements(nodes: List<XmlNode>): List<XmlElement> = nodes.mapNotNull { node ->
        visit()
        node as? XmlElement
    }

    private fun findSingleSignature(): XmlElement {
        val pending = ArrayDeque<XmlNode>().apply { addAll(document.children) }
        var signature: XmlElement? = null
        while (pending.isNotEmpty()) {
            visit()
            val candidate = pending.removeLast() as? XmlElement ?: continue
            if (candidate.named(uri = DS, local = "Signature")) {
                require(signature == null) { "ARCHIVE_MULTIPLE_SIGNATURES" }
                signature = candidate
            }
            for (attribute in candidate.attributes) {
                visit()
                if (attribute.name.localName == "Id" || attribute.name.localName == "id") {
                    observedIds.add(attribute.value)
                }
            }
            pending.addAll(candidate.children)
        }
        return requireNotNull(signature) { "ARCHIVE_SIGNATURE_MISSING" }
    }

    internal fun baselineOnly(): String {
        val retained =
            properties.children.filter { node ->
                visit()
                node !is XmlElement || prefix.any { node === it }
            }
        return serialize(replacing(retained, baselineProjection = true))
    }

    internal fun withCandidate(candidate: XmlBaselineArchiveMaterial): String {
        require(archiveCount < MAXIMUM_ARCHIVES) { "ARCHIVE_CHAIN_LIMIT" }
        require(candidate.id !in observedIds && candidate.evidenceId !in observedIds) {
            "ARCHIVE_ID_COLLISION"
        }
        val encodedBytes =
            listOf(candidate.token, candidate.issuer, candidate.crl).sumOf {
                4 * ((it.size + 2) / 3)
            }
        require(encodedBytes <= outputLimit) { "ARCHIVE_OUTPUT_LIMIT" }
        frame.requireOutput(encodedBytes)
        return serialize(replacing(properties.children + archiveNodes(candidate)))
    }

    /** A stable structural serialization, excluding the newly appended two child elements. */
    internal fun withoutLastArchive(): String {
        require(archiveCount > 0) { ARCHIVE_LAYOUT }
        val last = elements(properties.children).takeLast(ARCHIVE_PAIR_SIZE)
        val preserved =
            properties.children.filter { node ->
                visit()
                node !== last[0] && node !== last[1]
            }
        return serialize(replacing(preserved))
    }

    internal fun original(): String = serialize(document)

    private fun replacing(
        children: List<XmlNode>,
        baselineProjection: Boolean = false,
    ): XmlDocument {
        var replacement = properties.copy(children = children)
        for (index in ancestors.lastIndex downTo 1) {
            val old = ancestors[index]
            val parent = ancestors[index - 1]
            replacement =
                parent.copy(
                    children =
                        parent.children.mapNotNull { child ->
                            visit()
                            when {
                                child === old -> replacement
                                baselineProjection &&
                                    parent === selectedSignature &&
                                    isExtraObject(child) -> null
                                else -> child
                            }
                        },
                )
        }
        return document.copy(
            children =
                document.children.map { child ->
                    visit()
                    if (child === ancestors.first()) replacement else child
                },
        )
    }

    private fun isExtraObject(node: XmlNode): Boolean =
        node is XmlElement && node !== qualifyingObject && node.named(uri = DS, local = "Object")

    private fun serialize(tree: XmlDocument): String =
        AttachmentShellWriter.write(
                document = tree,
                includeComments = true,
                maxOutputBytes = outputLimit,
                work = XmlTraversalWork(context::ensureActive, frame),
                observe = { _, _ -> context.ensureActive() },
            )
            .decodeToString(throwOnInvalidSequence = true)
}

private fun archiveNodes(candidate: XmlBaselineArchiveMaterial): List<XmlElement> {
    val elements = XadesCreationElements
    // Namespace prefixes are part of the first archive's bytes at renewal. This writer fixes its
    // three local prefixes as a wire contract and carries declarations on the element using them.
    val token =
        XmlElement(
            name = XmlName(namespaceUri = XADES, localName = "EncapsulatedTimeStamp", prefix = "x"),
            namespaces = listOf(XmlNamespace(prefix = "x", uri = XADES)),
            attributes = emptyList(),
            children = listOf(XmlText(elements.base64(candidate.token))),
        )
    val method =
        XmlElement(
            name = XmlName(namespaceUri = DS, localName = "CanonicalizationMethod", prefix = "ds"),
            namespaces = listOf(XmlNamespace(prefix = "ds", uri = DS)),
            attributes = listOf(elements.attribute(name = "Algorithm", value = ARCHIVE_EXCLUSIVE)),
            children = emptyList(),
        )
    val stamp =
        XmlElement(
            name = XmlName(namespaceUri = TIME, localName = "ArchiveTimeStamp", prefix = "a"),
            namespaces = listOf(XmlNamespace(prefix = "a", uri = TIME)),
            attributes = listOf(elements.attribute(name = "Id", value = candidate.id)),
            children = listOf(method, token),
        )
    fun property(name: String, child: XmlNode): XmlElement =
        XmlElement(
            name = XmlName(namespaceUri = XADES, localName = name, prefix = "x"),
            namespaces = emptyList(),
            attributes = emptyList(),
            children = listOf(child),
        )
    val issuer = property("EncapsulatedX509Certificate", XmlText(elements.base64(candidate.issuer)))
    val crl = property("EncapsulatedCRLValue", XmlText(elements.base64(candidate.crl)))
    val evidence =
        XmlElement(
            name =
                XmlName(namespaceUri = TIME, localName = TIMESTAMP_VALIDATION_DATA, prefix = "a"),
            namespaces =
                listOf(
                    XmlNamespace(prefix = "a", uri = TIME),
                    XmlNamespace(prefix = "x", uri = XADES),
                ),
            attributes = listOf(elements.attribute(name = "Id", value = candidate.evidenceId)),
            children =
                listOf(
                    property("CertificateValues", issuer),
                    property("RevocationValues", property("CRLValues", crl)),
                ),
        )
    return listOf(stamp, evidence)
}
