package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNames

/** Exact IDs from owned descriptors. Payload IDs must already have independent source admission. */
internal sealed interface ManifestCreationTarget {
    val id: String

    data class Manifest(override val id: String) : ManifestCreationTarget

    data class Payload(override val id: String) : ManifestCreationTarget
}

internal data class ManifestCreationDefinition(
    val id: String,
    val children: List<ManifestCreationTarget>,
)

internal data class ManifestCreationGraphLimits(
    val maxDepth: Int,
    val maxEdges: Int,
    val maxIdCharacters: Int,
) {
    init {
        require(maxDepth >= 0) { "Manifest depth limit must be non-negative." }
        require(maxEdges >= 0) { "Manifest edge limit must be non-negative." }
        require(maxIdCharacters >= 0) { "Manifest ID limit must be non-negative." }
    }
}

/**
 * Preflights a bounded explicitly rooted graph and returns its Manifest IDs in dependency order.
 *
 * Roots, definitions, and the payload admission set belong to this operation. An edge from
 * SignedInfo counts towards the traversal budget. Shared targets are allowed across different
 * parents and charged again along each path, including their descendant edges. A child Manifest is
 * emitted once, before its first parent. Depth counts Manifest nodes, with a direct root at one.
 */
internal class ManifestCreationGraph(
    private val limits: ManifestCreationGraphLimits,
    private val checkpoint: () -> Unit,
) {
    fun order(
        roots: List<ManifestCreationTarget>,
        definitions: List<ManifestCreationDefinition>,
        admittedPayloadIds: Set<String>,
    ): List<String> {
        checkpoint()
        if (roots.isEmpty() || definitions.isEmpty()) rejectManifest()
        if (roots.size > limits.maxEdges || definitions.size > limits.maxEdges) limitEdges()
        requireDistinctTargets(roots)
        var remainingDeclaredEdges = limits.maxEdges - roots.size
        val indexed = HashMap<String, ManifestCreationDefinition>()
        for (definition in definitions) {
            checkpoint()
            requireId(definition.id)
            if (definition.id in admittedPayloadIds || definition.children.isEmpty()) {
                rejectManifest()
            }
            if (indexed.put(definition.id, definition) != null) rejectManifest()
            if (definition.children.size > remainingDeclaredEdges) limitEdges()
            remainingDeclaredEdges -= definition.children.size
            requireDistinctTargets(definition.children)
        }
        return traverse(roots, indexed, admittedPayloadIds)
    }

    private fun traverse(
        roots: List<ManifestCreationTarget>,
        definitions: Map<String, ManifestCreationDefinition>,
        admittedPayloadIds: Set<String>,
    ): List<String> {
        val active = HashSet<String>()
        val ordered = LinkedHashSet<String>()
        val frames = ArrayDeque<ManifestFrame>()
        frames.addLast(ManifestFrame(manifestId = null, targets = roots.iterator()))
        var remainingEdges = limits.maxEdges
        while (frames.isNotEmpty()) {
            checkpoint()
            val frame = frames.last()
            if (!frame.targets.hasNext()) {
                frames.removeLast()
                frame.manifestId?.let { id ->
                    active.remove(id)
                    ordered.add(id)
                }
                continue
            }
            if (remainingEdges == 0) limitEdges()
            remainingEdges--
            when (val target = frame.targets.next()) {
                is ManifestCreationTarget.Manifest -> {
                    val definition = definitions[target.id] ?: rejectManifest()
                    requireAvailableDepth(target.id, active)
                    active.add(target.id)
                    frames.addLast(
                        ManifestFrame(
                            manifestId = target.id,
                            targets = definition.children.iterator(),
                        ),
                    )
                }
                is ManifestCreationTarget.Payload -> {
                    if (target.id !in admittedPayloadIds) rejectManifest()
                }
            }
        }
        if (ordered.size != definitions.size) rejectManifest()
        return snapshotList(ordered)
    }

    private fun requireAvailableDepth(id: String, active: Set<String>) {
        if (id in active) rejectManifest()
        if (active.size >= limits.maxDepth) rejectSignature(SignatureRejection.VALUE_LIMIT)
    }

    private fun requireDistinctTargets(targets: List<ManifestCreationTarget>) {
        val seen = HashSet<String>()
        for (target in targets) {
            checkpoint()
            requireId(target.id)
            if (!seen.add(target.id)) rejectManifest()
        }
    }

    private fun requireId(id: String) {
        if (id.length > limits.maxIdCharacters) rejectSignature(SignatureRejection.VALUE_LIMIT)
        try {
            XmlNames.requireNcName(id, checkpoint)
        } catch (_: XmlProcessingException) {
            rejectManifest()
        }
    }

    private fun rejectManifest(): Nothing = rejectSignature(SignatureRejection.UNSUPPORTED_MANIFEST)

    private fun limitEdges(): Nothing = rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)

    private data class ManifestFrame(
        val manifestId: String?,
        val targets: Iterator<ManifestCreationTarget>,
    )
}
