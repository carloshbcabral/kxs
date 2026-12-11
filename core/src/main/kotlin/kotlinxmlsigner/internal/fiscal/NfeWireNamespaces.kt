package kotlinxmlsigner.internal.fiscal

import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlText

private const val SIGNATURE_NAMESPACE = "http://www.w3.org/2000/09/xmldsig#"

internal enum class NfeWireForm {
    UNSIGNED,
    SIGNED,
}

internal enum class NfeWireRejection {
    DOCUMENT_NAMESPACE,
    SIGNATURE_POSITION,
    NAMESPACE_REDECLARATION,
    QUALIFIED_NAME,
}

internal class NfeWireException(val reason: NfeWireRejection) :
    IllegalArgumentException("NF-e wire form rejected: ${reason.name}.")

internal data class NfeWireSignature(val element: XmlElement, val path: List<Int>)

internal object NfeWireNamespaces {
    private const val FISCAL_NAMESPACE = "http://www.portalfiscal.inf.br/nfe"

    fun check(document: XmlDocument, form: NfeWireForm, checkpoint: () -> Unit): NfeWireSignature? =
        check(
            document = document,
            form = form,
            rootName = "NFe",
            ownerPath = emptyList(),
            checkpoint = checkpoint,
        )

    fun check(
        document: XmlDocument,
        form: NfeWireForm,
        rootName: String,
        ownerPath: List<Int>,
        checkpoint: () -> Unit,
    ): NfeWireSignature? =
        checkMany(
                document = document,
                form = form,
                rootName = rootName,
                ownerPaths = listOf(ownerPath),
                checkpoint = checkpoint,
            )
            .singleOrNull()

    fun checkMany(
        document: XmlDocument,
        form: NfeWireForm,
        rootName: String,
        ownerPaths: List<List<Int>>,
        checkpoint: () -> Unit,
    ): List<NfeWireSignature> =
        checkMany(
            document = document,
            form = form,
            root = XmlName(namespaceUri = FISCAL_NAMESPACE, localName = rootName, prefix = ""),
            ownerPaths = ownerPaths,
            checkpoint = checkpoint,
        )

    fun checkCte(
        document: XmlDocument,
        form: NfeWireForm,
        checkpoint: () -> Unit,
    ): NfeWireSignature? =
        checkMany(
                document = document,
                form = form,
                root = XmlName(namespaceUri = CTE_NAMESPACE, localName = "CTe", prefix = ""),
                ownerPaths = listOf(emptyList()),
                checkpoint = checkpoint,
            )
            .singleOrNull()

    fun checkMdfe(
        document: XmlDocument,
        form: NfeWireForm,
        checkpoint: () -> Unit,
    ): NfeWireSignature? =
        checkMany(
                document = document,
                form = form,
                root = XmlName(namespaceUri = MDFE_NAMESPACE, localName = "MDFe", prefix = ""),
                ownerPaths = listOf(emptyList()),
                checkpoint = checkpoint,
            )
            .singleOrNull()

    fun checkStandalone(
        document: XmlDocument,
        form: NfeWireForm,
        root: XmlName,
        checkpoint: () -> Unit,
    ): NfeWireSignature? =
        checkMany(
                document = document,
                form = form,
                root = root,
                ownerPaths = listOf(emptyList()),
                checkpoint = checkpoint,
            )
            .singleOrNull()

    private fun checkMany(
        document: XmlDocument,
        form: NfeWireForm,
        root: XmlName,
        ownerPaths: List<List<Int>>,
        checkpoint: () -> Unit,
    ): List<NfeWireSignature> {
        checkpoint()
        val documentRoot =
            document.children.filterIsInstance<XmlElement>().singleOrNull()
                ?: reject(NfeWireRejection.DOCUMENT_NAMESPACE)
        if (
            documentRoot.name.localName != root.localName ||
                documentRoot.namespaces.singleOrNull() !=
                    XmlNamespace(prefix = root.prefix, uri = root.namespaceUri)
        ) {
            reject(NfeWireRejection.DOCUMENT_NAMESPACE)
        }
        val signatures = ownerPaths.mapNotNull { path ->
            val owner = elementAt(documentRoot, path, checkpoint)
            directSignature(owner, form, checkpoint)?.let {
                NfeWireSignature(it.element, path + it.ordinal)
            }
        }
        checkSubtree(
            root = documentRoot,
            namespace = root.namespaceUri,
            signatures = signatures,
            checkpoint = checkpoint,
        )
        for ((signature) in signatures) {
            if (
                signature.namespaces.singleOrNull() !=
                    XmlNamespace(prefix = "", uri = SIGNATURE_NAMESPACE)
            ) {
                reject(NfeWireRejection.NAMESPACE_REDECLARATION)
            }
            checkSubtree(
                root = signature,
                namespace = SIGNATURE_NAMESPACE,
                signatures = emptyList(),
                checkpoint = checkpoint,
            )
        }
        return signatures
    }

    private fun elementAt(root: XmlElement, path: List<Int>, checkpoint: () -> Unit): XmlElement {
        var owner = root
        for (ordinal in path) {
            var elementIndex = -1
            val child =
                owner.children.firstOrNull { candidate ->
                    checkpoint()
                    candidate is XmlElement && ++elementIndex == ordinal
                }
            owner = child as? XmlElement ?: reject(NfeWireRejection.SIGNATURE_POSITION)
        }
        return owner
    }

    private data class DirectSignature(val element: XmlElement, val ordinal: Int)

    private fun directSignature(
        root: XmlElement,
        form: NfeWireForm,
        checkpoint: () -> Unit,
    ): DirectSignature? {
        var signature: DirectSignature? = null
        var elementOrdinal = -1
        for (node in root.children) {
            checkpoint()
            if (node is XmlElement) {
                elementOrdinal++
                if (
                    node.name.localName == "Signature" &&
                        node.name.namespaceUri == SIGNATURE_NAMESPACE
                ) {
                    if (signature != null) reject(NfeWireRejection.SIGNATURE_POSITION)
                    signature = DirectSignature(node, elementOrdinal)
                }
            }
        }
        val isMissingOrMisplaced = signature == null || signature.ordinal != elementOrdinal
        val isInvalid =
            when (form) {
                NfeWireForm.SIGNED -> isMissingOrMisplaced
                NfeWireForm.UNSIGNED -> signature != null
            }
        if (isInvalid) reject(NfeWireRejection.SIGNATURE_POSITION)
        return signature
    }

    private fun checkSubtree(
        root: XmlElement,
        namespace: String,
        signatures: List<NfeWireSignature>,
        checkpoint: () -> Unit,
    ) {
        checkNames(root, namespace, checkpoint)
        val pending = ArrayDeque<Iterator<XmlNode>>()
        pending.addLast(root.children.iterator())
        while (pending.isNotEmpty()) {
            checkpoint()
            val children = pending.last()
            if (!children.hasNext()) {
                pending.removeLast()
            } else {
                val node = children.next()
                if (node is XmlElement && !isOwnedSignature(node, signatures)) {
                    if (node.namespaces.isNotEmpty()) {
                        reject(NfeWireRejection.NAMESPACE_REDECLARATION)
                    }
                    checkNames(node, namespace, checkpoint)
                    pending.addLast(node.children.iterator())
                }
            }
        }
    }

    private fun checkNames(element: XmlElement, namespace: String, checkpoint: () -> Unit) {
        if (element.name.prefix.isNotEmpty() || element.name.namespaceUri != namespace) {
            reject(NfeWireRejection.QUALIFIED_NAME)
        }
        for (attribute in element.attributes) {
            checkpoint()
            if (attribute.name.prefix.isNotEmpty() || attribute.name.namespaceUri.isNotEmpty()) {
                reject(NfeWireRejection.QUALIFIED_NAME)
            }
        }
    }
}

/** Only signature candidates need the identity scan, bounded by the fiscal batch size. */
private fun isOwnedSignature(node: XmlElement, signatures: List<NfeWireSignature>): Boolean =
    node.name.localName == "Signature" &&
        node.name.namespaceUri == SIGNATURE_NAMESPACE &&
        signatures.any { it.element === node }

private fun reject(reason: NfeWireRejection): Nothing = throw NfeWireException(reason)

internal fun requireCompactFiscalInput(
    document: XmlDocument,
    root: XmlElement,
    checkpoint: () -> Unit,
    rejectLayout: () -> Nothing,
) {
    if (document.children.singleOrNull() !== root) rejectLayout()
    val pending = ArrayDeque<XmlElement>()
    pending.addLast(root)
    while (pending.isNotEmpty()) {
        checkpoint()
        val current = pending.removeLast()
        val hasElements = current.children.any { it is XmlElement }
        for (node in current.children) {
            checkpoint()
            when (node) {
                is XmlElement -> pending.addLast(node)
                is XmlText -> if (hasElements) rejectLayout()
                is XmlComment,
                is XmlInstruction -> rejectLayout()
            }
        }
    }
}
