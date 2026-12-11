package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.XmlManifestCreationTarget
import kotlinxmlsigner.XmlManifestSignatureOptions
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs

/** The exact independently resolved leaves and ordered new declaration graph. */
internal data class ManifestCreationPlan(
    val roots: List<ManifestCreationTarget>,
    val definitions: Map<String, List<ManifestCreationTarget>>,
    val manifestOrder: List<String>,
    val payloads: List<SameDocumentReferenceInput>,
)

internal class ManifestCreationPreflight(
    private val operationLimits: SignatureOperationLimits,
    private val work: XmlSelectionWork,
    private val inputs: SignatureVerificationInputs,
) {
    fun resolve(source: XmlSnapshot, options: XmlManifestSignatureOptions): ManifestCreationPlan {
        if (options.roots.isEmpty() || options.roots.size > operationLimits.maxReferences) {
            rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)
        }
        if (operationLimits.maxTransformsPerReference < 1) {
            rejectSignature(SignatureRejection.TRANSFORM_COUNT_LIMIT)
        }
        if (operationLimits.maxDigestLexicalCharacters < SHA256_DIGEST_CHARACTERS) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        val count = options.manifestLimits.maxReferences
        if (options.payloads.size > count + options.roots.size || options.manifests.size > count) {
            rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)
        }
        val payloads = SameDocumentTargetSelection(source, work, inputs).resolve(options.payloads)
        val payloadIds = payloads.map { checkNotNull(it.parsed.targetId) }.toSet()
        var remaining = count
        val definitions =
            options.manifests.map { manifest ->
                work.selectionVisit()
                if (manifest.references.size > remaining) {
                    rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)
                }
                remaining -= manifest.references.size
                requireNewId(source, manifest.id)
                ManifestCreationDefinition(manifest.id, manifest.references.map(::toGraphTarget))
            }
        val graph =
            ManifestCreationGraph(
                limits =
                    ManifestCreationGraphLimits(
                        maxDepth = options.manifestLimits.maxDepth,
                        maxEdges = count + options.roots.size,
                        maxIdCharacters = work.limits.maxIdValueUtf8Bytes,
                    ),
                checkpoint = work::selectionVisit,
            )
        val roots = options.roots.map(::toGraphTarget)
        val order = graph.order(roots, definitions, payloadIds)
        val childrenById = definitions.associate { it.id to it.children }
        val usedPayloads =
            (roots + childrenById.values.flatten())
                .filterIsInstance<ManifestCreationTarget.Payload>()
                .map { it.id }
                .toSet()
        if (usedPayloads != payloadIds) rejectSignature(SignatureRejection.UNSUPPORTED_MANIFEST)
        return ManifestCreationPlan(
            roots = roots,
            definitions = childrenById,
            manifestOrder = order,
            payloads = payloads,
        )
    }

    private fun requireNewId(source: XmlSnapshot, id: String) {
        // UTF-16 length is a lower bound on valid UTF-8 byte count. Reserve the '#' too.
        if (id.length >= work.limits.maxUriUtf8Bytes) {
            rejectReference(XmlReferenceRejection.REFERENCE_LIMIT)
        }
        if (id.length > work.limits.maxIdValueUtf8Bytes) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        val parsed = XmlReferenceSelection.describe(present = true, value = "#$id", work = work)
        if (parsed.targetId != id || source.findId(id) != null) {
            rejectSignature(SignatureRejection.UNSUPPORTED_MANIFEST)
        }
    }

    private fun toGraphTarget(value: XmlManifestCreationTarget): ManifestCreationTarget =
        when (value) {
            is XmlManifestCreationTarget.Manifest -> ManifestCreationTarget.Manifest(value.id)
            is XmlManifestCreationTarget.Payload -> ManifestCreationTarget.Payload(value.id)
        }

    private companion object {
        const val SHA256_DIGEST_CHARACTERS = 44
    }
}
