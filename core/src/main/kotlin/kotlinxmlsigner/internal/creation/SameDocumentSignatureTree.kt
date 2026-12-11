package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Inserts one Signature outside every admitted target, without changing target subtree nodes. */
internal class SameDocumentSignatureTree(
    private val method: SignatureCanonicalization,
    private val signatureMethod: SignatureMethod,
    private val checkpoint: () -> Unit,
) {
    fun append(
        source: XmlSnapshot,
        references: List<SameDocumentReferenceDigest>,
        signature: ByteArray,
    ): XmlDocument =
        place(source = source, references = references, signature = signature, parent = null)

    fun prepend(
        source: XmlSnapshot,
        references: List<SameDocumentReferenceDigest>,
        signature: ByteArray,
        parent: XmlNodeKey,
    ): XmlDocument =
        place(source = source, references = references, signature = signature, parent = parent)

    private fun place(
        source: XmlSnapshot,
        references: List<SameDocumentReferenceDigest>,
        signature: ByteArray,
        parent: XmlNodeKey?,
    ): XmlDocument {
        checkpoint()
        val first = references.first()
        val extra =
            references.drop(1).map { reference ->
                checkpoint()
                elements(reference.uri).reference(reference.digest)
            }
        val created =
            elements(first.uri)
                .signature(
                    digest = first.digest,
                    signature = signature,
                    additionalReferences = extra,
                )
        val root = source.element(source.rootKey)
        val replaced =
            if (parent == null) {
                root.copy(children = root.children + created)
            } else {
                prependAt(source, parent, created)
            }
        val children = ArrayList<XmlNode>(source.document.children.size)
        for (node in source.document.children) {
            checkpoint()
            children.add(if (node === root) replaced else node)
        }
        return XmlDocument(children)
    }

    private fun prependAt(
        source: XmlSnapshot,
        parent: XmlNodeKey,
        signature: XmlElement,
    ): XmlElement {
        val security = source.element(parent)
        var replacement = security.copy(children = listOf(signature) + security.children)
        var current = parent
        while (current != source.rootKey) {
            checkpoint()
            val previous = source.element(current)
            current = checkNotNull(source.record(current).parent)
            val ancestor = source.element(current)
            replacement =
                ancestor.copy(
                    children =
                        ancestor.children.map { child ->
                            checkpoint()
                            if (child === previous) replacement else child
                        },
                )
        }
        return replacement
    }

    private fun elements(uri: String): CreationSignatureElements =
        CreationSignatureElements(
            signedInfoMethod = method,
            referenceUri = uri,
            signatureMethod = signatureMethod,
            transformUris = listOf(SignatureAlgorithms.EXCLUSIVE),
            checkpoint = checkpoint,
        )
}

/** Digest bytes are owned by this operation and never exposed through the public options. */
internal data class SameDocumentReferenceDigest(val uri: String, val digest: ByteArray)
