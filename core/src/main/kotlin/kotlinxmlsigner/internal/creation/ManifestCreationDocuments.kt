package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement

/**
 * Builds and canonicalizes child declarations in their final namespace and XML attribute context.
 */
internal class ManifestCreationDocuments(
    private val documents: CreationDocumentSupport,
    private val work: XmlSelectionWork,
    private val signatureMethod: SignatureMethod,
) {
    val signedInfoMethod =
        checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE))
    private val manifestMethod =
        checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.C14N10))
    private val elements =
        CreationSignatureElements(
            signedInfoMethod = signedInfoMethod,
            referenceUri = "",
            signatureMethod = signatureMethod,
            transformUris = emptyList(),
            checkpoint = work.checkpoint,
        )

    fun prepare(
        source: XmlSnapshot,
        plan: ManifestCreationPlan,
        canonical: SignatureCanonicalWork,
        crypto: CreationCanonicalBudget<*>,
    ): ManifestPreparedContent {
        val digests = HashMap<String, ManifestCreationDigest>()
        for (payload in plan.payloads) {
            val selection = XmlReferenceSelection.resolve(source, payload.parsed, work)
            val bytes = canonical.write(selection, signedInfoMethod, isSignedInfo = false)
            digests[checkNotNull(payload.parsed.targetId)] = digest(bytes, crypto)
        }
        val declarations =
            plan.manifestOrder.map { id ->
                work.checkpoint()
                val definition =
                    elements.manifest(id, references(plan.definitions.getValue(id), digests))
                val bytes =
                    canonicalDeclaration(
                        source = source,
                        manifest = definition,
                        id = id,
                        canonical = canonical,
                    )
                digests[id] = digest(bytes, crypto)
                definition
            }
        val rootBytes = plan.roots.sumOf { digests.getValue(it.id).bytes.toLong() }
        val replay = replay(plan, digests)
        return ManifestPreparedContent(
            references = references(plan.roots, digests),
            declarations = declarations,
            expectedDirectUris = plan.roots.map { "#" + it.id },
            replay = ManifestCreationReplay(rootBytes + replay.bytes, replay.childUris),
        )
    }

    fun document(
        source: XmlSnapshot,
        prepared: ManifestPreparedContent,
        signature: ByteArray,
    ): XmlDocument {
        val signatureElement =
            elements.signatureWithReferences(
                references = prepared.references,
                signature = signature,
                objects = listOf(elements.manifestObject(prepared.declarations)),
            )
        val root = source.element(source.rootKey)
        return XmlDocument(
            source.document.children.map { node ->
                work.checkpoint()
                if (node === root) root.copy(children = root.children + signatureElement) else node
            },
        )
    }

    private fun canonicalDeclaration(
        source: XmlSnapshot,
        manifest: XmlElement,
        id: String,
        canonical: SignatureCanonicalWork,
    ): ByteArray {
        // A subtree digest depends on its ancestors, not on sibling markup.
        val signature =
            elements.signatureWithReferences(
                references = emptyList(),
                signature = EMPTY_SIGNATURE,
                objects = listOf(elements.manifestObject(listOf(manifest))),
            )
        val root = source.element(source.rootKey).copy(children = listOf(signature))
        val context = documents.snapshot(XmlDocument(listOf(root)))
        val key = context.findId(id) ?: rejectSignature(SignatureRejection.UNSUPPORTED_MANIFEST)
        val selection = XmlNodeSelection.Builder(context, work).includeSubtree(key).build(key)
        return canonical.write(selection, manifestMethod, isSignedInfo = false)
    }

    private fun references(
        targets: List<ManifestCreationTarget>,
        digests: Map<String, ManifestCreationDigest>,
    ): List<XmlElement> = targets.map { target ->
        work.selectionVisit()
        val isManifest = target is ManifestCreationTarget.Manifest
        val method = if (isManifest) manifestMethod else signedInfoMethod
        CreationSignatureElements(
                signedInfoMethod = signedInfoMethod,
                referenceUri = "#" + target.id,
                signatureMethod = signatureMethod,
                transformUris = listOf(method.uri),
                checkpoint = work.checkpoint,
            )
            .reference(
                digests.getValue(target.id).digest,
                type = SignatureAlgorithms.MANIFEST.takeIf { isManifest },
            )
    }

    private fun replay(
        plan: ManifestCreationPlan,
        digests: Map<String, ManifestCreationDigest>,
    ): ManifestCreationReplay {
        val references = ArrayList<String>()
        val frames = ArrayDeque<Iterator<ManifestCreationTarget>>()
        frames.addLast(plan.roots.iterator())
        var childBytes = 0L
        while (frames.isNotEmpty()) {
            work.selectionVisit()
            val frame = frames.last()
            if (!frame.hasNext()) {
                frames.removeLast()
            } else {
                val target = frame.next()
                if (frames.size > 1) {
                    references.add("#" + target.id)
                    childBytes += digests.getValue(target.id).bytes
                }
                if (target is ManifestCreationTarget.Manifest) {
                    frames.addLast(plan.definitions.getValue(target.id).iterator())
                }
            }
        }
        return ManifestCreationReplay(childBytes, references)
    }

    private fun digest(
        bytes: ByteArray,
        crypto: CreationCanonicalBudget<*>,
    ): ManifestCreationDigest = ManifestCreationDigest(crypto.digest(bytes), bytes.size)

    private data class ManifestCreationDigest(val digest: ByteArray, val bytes: Int)

    private companion object {
        val EMPTY_SIGNATURE = byteArrayOf()
    }
}

internal data class ManifestCreationReplay(val bytes: Long, val childUris: List<String>)

internal data class ManifestPreparedContent(
    val references: List<XmlElement>,
    val declarations: List<XmlElement>,
    val expectedDirectUris: List<String>,
    val replay: ManifestCreationReplay,
)
