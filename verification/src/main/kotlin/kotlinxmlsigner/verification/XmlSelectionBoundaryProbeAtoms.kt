package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.xml.XmlSnapshotNodeKind
import kotlinxmlsigner.internal.xml.children
import kotlinxmlsigner.internal.xml.elementAtPath

internal object XmlSelectionBoundaryProbeAtoms {
    fun namespace(vector: XmlSelectionBoundaryVector, checkpoint: () -> Unit) {
        val snapshot =
            XmlSelectionBoundaryProbeOperations.snapshot(checkpoint, isNamespaceFixture = true)
        val child = snapshot.elementAtPath(listOf(0), checkpoint)
        val work =
            XmlSelectionWork(
                XmlReferenceLimits(maxNamespaceVisits = vector.numbers.first()),
                checkpoint,
            )
        val context = snapshot.namespaceContext(child, work)
        check(
            context ==
                mapOf(
                    "xml" to "http://www.w3.org/XML/1998/namespace",
                    "" to "",
                    "p" to "urn:p",
                    "q" to "urn:q",
                ),
        )
    }

    fun atoms(vector: XmlSelectionBoundaryVector, checkpoint: () -> Unit) {
        val snapshot = XmlSelectionBoundaryProbeOperations.snapshot(checkpoint)
        val maximum = vector.numbers.firstOrNull() ?: XmlReferenceLimits().maxSelectionAtoms
        val work = XmlSelectionWork(XmlReferenceLimits(maxSelectionAtoms = maximum), checkpoint)
        val builder = XmlNodeSelection.Builder(snapshot, work)
        when (vector.variant) {
            "EMPTY" -> {
                check(!builder.build().contains(snapshot.rootKey, work))
            }
            "INCLUDE" -> {
                builder.includeAtom(snapshot.rootKey)
            }
            "DUPLICATE" -> {
                builder.includeAtom(snapshot.rootKey).includeAtom(snapshot.rootKey)
                check(builder.build().contains(snapshot.rootKey, work))
            }
            "INCLUDE_EXCLUDE" -> {
                builder.includeAtom(snapshot.rootKey).excludeAtom(snapshot.rootKey)
                check(!builder.build().contains(snapshot.rootKey, work))
            }
            "DUPLICATE_SUBTREE" -> {
                builder.includeSubtree(snapshot.rootKey).includeSubtree(snapshot.rootKey)
                val child = snapshot.elementAtPath(listOf(0), checkpoint)
                check(builder.build().contains(child, work))
            }
            "TEXT_SUBTREE" -> {
                val text =
                    snapshot.children(snapshot.rootKey, checkpoint).single {
                        it.kind == XmlSnapshotNodeKind.TEXT
                    }
                builder.includeSubtree(text)
            }
            else -> {
                error("The boundary atom operation is unknown.")
            }
        }
    }

    fun prune(vector: XmlSelectionBoundaryVector, checkpoint: () -> Unit) {
        val snapshot = XmlSelectionBoundaryProbeOperations.snapshot(checkpoint)
        val work =
            XmlSelectionWork(
                XmlReferenceLimits(maxSelectionAtoms = vector.numbers.first()),
                checkpoint,
            )
        val original = XmlReferenceSelection.rootElement(snapshot, work)
        val child = snapshot.elementAtPath(listOf(0), checkpoint)
        if (vector.variant == "FIRST") {
            try {
                original.withoutSubtree(child, work)
            } finally {
                check(
                    original.contains(child, XmlSelectionWork(XmlReferenceLimits(), checkpoint)),
                ) {
                    "A failed prune changed the immutable original selection."
                }
            }
        } else {
            check(vector.variant == "DUPLICATE")
            val removed = original.withoutSubtree(child, work).withoutSubtree(child, work)
            check(!removed.contains(child, work))
            check(original.contains(child, work))
        }
    }

    fun path(vector: XmlSelectionBoundaryVector, checkpoint: () -> Unit) {
        val snapshot = XmlSelectionBoundaryProbeOperations.snapshot(checkpoint)
        val work = XmlSelectionWork(XmlReferenceLimits(), checkpoint)
        val child = snapshot.elementAtPath(listOf(0), checkpoint)
        when (vector.variant) {
            "ROOT" ->
                XmlReferenceSelection.rootElement(snapshot, work).requirePath(emptyList(), work)
            "WRONG_LENGTH" ->
                XmlNodeSelection.Builder(snapshot, work)
                    .includeSubtree(child)
                    .build(child)
                    .requirePath(emptyList(), work)
            "WRONG_ORDINAL" ->
                XmlNodeSelection.Builder(snapshot, work)
                    .includeSubtree(child)
                    .build(child)
                    .requirePath(listOf(1), work)
            "NULL_TARGET" ->
                XmlNodeSelection.Builder(snapshot, work)
                    .includeAtom(snapshot.rootKey)
                    .build()
                    .requirePath(emptyList(), work)
            "DEFAULT_PARENT" ->
                XmlReferenceSelection.rootElement(snapshot, work).requireLocation(snapshot.rootKey)
            else -> error("The boundary location operation is unknown.")
        }
    }
}
