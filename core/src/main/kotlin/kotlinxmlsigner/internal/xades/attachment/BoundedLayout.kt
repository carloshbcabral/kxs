package kotlinxmlsigner.internal.xades.attachment

import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.c14n.AttachmentShellWriter
import kotlinxmlsigner.internal.c14n.CanonicalOutputLimitExceeded
import kotlinxmlsigner.internal.xades.XadesCreationElements
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlText
import kotlinxmlsigner.internal.xmlwork.XmlTraversalWork
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

private const val DS = "http://www.w3.org/2000/09/xmldsig#"
private const val XADES = "http://uri.etsi.org/01903/v1.3.2#"
private const val EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#"

private fun List<XmlNode>.oneElement(
    context: CoroutineContext,
    uri: String? = null,
    local: String? = null,
): XmlElement {
    context.ensureActive()
    val frame = context[XmlWorkFrame]
    var found: XmlElement? = null
    for (node in this) {
        context.ensureActive()
        frame?.tree()
        if (node !is XmlElement) continue
        if (uri == null || node.name.namespaceUri == uri && node.name.localName == local) {
            check(found == null)
            found = node
        }
    }
    return checkNotNull(found)
}

private fun XmlElement.direct(context: CoroutineContext, uri: String, local: String): XmlElement =
    children.oneElement(context, uri, local)

private fun XmlElement.ordinalOf(target: XmlElement, context: CoroutineContext): Int {
    context.ensureActive()
    val frame = context[XmlWorkFrame]
    var ordinal = 0
    for (node in children) {
        context.ensureActive()
        frame?.tree()
        if (node === target) return ordinal
        if (node is XmlElement) ordinal++
    }
    return -1
}

private fun List<XmlNode>.replace(
    original: XmlElement,
    replacement: XmlElement,
    context: CoroutineContext,
) = map { node ->
    context.ensureActive()
    context[XmlWorkFrame]?.tree()
    if (node === original) replacement else node
}

/**
 * Private experiment over one post-verification immutable input string and a single direct
 * signature.
 */
internal class BoundedLayout(
    xml: String,
    private val context: CoroutineContext,
    limits: XmlLimits = XmlLimits(),
) {
    private val workFrame = context[XmlWorkFrame]
    private val document: XmlDocument =
        SecureXmlReader.read(
            xml = xml,
            limits = limits,
            checkpoint = context::ensureActive,
            frame = workFrame,
        )
    private val root = document.children.oneElement(context)
    private val signature = root.direct(context, uri = DS, local = "Signature")
    private val value = signature.direct(context, uri = DS, local = "SignatureValue")
    private val container = signature.direct(context, uri = DS, local = "Object")
    private val properties = container.direct(context, uri = XADES, local = "QualifyingProperties")
    val signatureValuePath: List<Int> =
        listOf(
            root.ordinalOf(signature, context),
            signature.ordinalOf(value, context),
        )

    init {
        check(signatureValuePath.all { it >= 0 })
        check(
            properties.children.oneElement(context) ===
                properties.direct(context, uri = XADES, local = "SignedProperties"),
        )
    }

    fun addToken(token: ByteArray, ledger: OutputLedger): String {
        val encodedSize = ledger.encodedLength(token.size)
        val marker = XmlText("")
        val result = withTimestamp(unsignedProperty(marker))
        var insertion = -1
        val shell =
            try {
                AttachmentShellWriter.write(
                    document = result,
                    includeComments = true,
                    maxOutputBytes = ledger.shellLimit(encodedSize),
                    work = XmlTraversalWork(context::ensureActive, workFrame),
                    observe = { node, offset ->
                        ledger.visit()
                        if (node === marker) {
                            check(insertion < 0)
                            insertion = offset
                        }
                    },
                )
            } catch (failure: CanonicalOutputLimitExceeded) {
                ledger.shellFailure(encodedSize, cause = failure)
            }
        check(insertion in 0..shell.size)
        return ledger.finish(
            shell = shell,
            offset = insertion,
            token = token,
            encodedSize = encodedSize,
            context = context,
        )
    }

    private fun unsignedProperty(marker: XmlText): XmlElement {
        context.ensureActive()
        val elements = XadesCreationElements
        val stamp =
            elements.xades(
                "SignatureTimeStamp",
                children =
                    listOf(
                        elements.algorithm(name = "CanonicalizationMethod", uri = EXCLUSIVE),
                        elements.xades("EncapsulatedTimeStamp", children = listOf(marker)),
                    ),
            )
        return elements
            .xades(
                "UnsignedProperties",
                children =
                    listOf(
                        elements.xades("UnsignedSignatureProperties", children = listOf(stamp)),
                    ),
            )
            .copy(namespaces = elements.namespaces())
    }

    private fun withTimestamp(unsigned: XmlElement): XmlDocument {
        context.ensureActive()
        workFrame?.tree(properties.children.size)
        val children = ArrayList<XmlNode>(properties.children.size + 1)
        for (child in properties.children) {
            context.ensureActive()
            children.add(child)
        }
        children.add(unsigned)
        val withStamp = properties.copy(children = children)
        val withProperties =
            container.copy(
                children =
                    container.children.replace(
                        original = properties,
                        replacement = withStamp,
                        context = context,
                    ),
            )
        val withObject =
            signature.copy(
                children =
                    signature.children.replace(
                        original = container,
                        replacement = withProperties,
                        context = context,
                    ),
            )
        val withSignature =
            root.copy(
                children =
                    root.children.replace(
                        original = signature,
                        replacement = withObject,
                        context = context,
                    ),
            )
        return document.copy(
            children =
                document.children.replace(
                    original = root,
                    replacement = withSignature,
                    context = context,
                ),
        )
    }
}
