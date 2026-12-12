package kotlinxmlsigner.internal.reference

import kotlinxmlsigner.internal.collections.snapshotSet
import kotlinxmlsigner.internal.xml.XmlAtomKey
import kotlinxmlsigner.internal.xml.XmlAttributeKey
import kotlinxmlsigner.internal.xml.XmlMembershipWork
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSelectionView
import kotlinxmlsigner.internal.xml.XmlSnapshotNodeKind
import kotlinxmlsigner.internal.xml.path

private data class XmlSelectionMembers(
    val roots: Set<XmlNodeKey>,
    val included: Set<XmlAtomKey>,
    val excluded: Set<XmlAtomKey>,
    val pruned: Set<XmlNodeKey>,
)

internal enum class XmlReferenceForm {
    DOCUMENT,
    ROOT_ELEMENT,
    SHORTHAND,
    XPOINTER_ROOT,
    XPOINTER_ID,
    EXACT_ATOMS,
}

/** Owned membership over source identities; no selected apex or parser tree is reconstructed. */
internal class XmlNodeSelection
private constructor(
    override val snapshot: XmlSnapshot,
    val targetKey: XmlNodeKey?,
    val referenceForm: XmlReferenceForm,
    val areCommentsEligible: Boolean,
    private val members: XmlSelectionMembers,
) : XmlSelectionView {
    override fun contains(atom: XmlAtomKey, work: XmlMembershipWork): Boolean {
        work.selectionVisit()
        val owner = snapshot.ownerNode(atom, work)
        val isMember = containsValidated(atom, owner, work)
        work.completedMembershipCheck()
        return isMember
    }

    private fun containsValidated(
        atom: XmlAtomKey,
        owner: XmlNodeKey,
        work: XmlMembershipWork,
    ): Boolean {
        return when {
            !areCommentsEligible && owner.kind == XmlSnapshotNodeKind.COMMENT -> false
            members.pruned.any { snapshot.containsInSubtree(it, atom, work) } -> false
            atom in members.excluded -> false
            else ->
                atom in members.included ||
                    members.roots.any { snapshot.containsInSubtree(it, atom, work) }
        }
    }

    fun withoutSubtree(root: XmlNodeKey, work: XmlSelectionWork): XmlNodeSelection {
        snapshot.element(root)
        work.selectionVisit()
        if (root !in members.pruned && totalAtoms() >= work.limits.maxSelectionAtoms.toLong()) {
            rejectReference(XmlReferenceRejection.SELECTION_LIMIT)
        }
        work.selectionVisits(members.pruned.size)
        val removed = buildSet {
            addAll(members.pruned)
            add(root)
        }
        return XmlNodeSelection(
                snapshot = snapshot,
                targetKey = targetKey,
                referenceForm = referenceForm,
                areCommentsEligible = areCommentsEligible,
                members = members.copy(pruned = removed),
            )
            .also { work.checkpoint() }
    }

    fun requireLocation(expected: XmlNodeKey, expectedParent: XmlNodeKey? = null) {
        snapshot.element(expected)
        if (expectedParent != null) snapshot.record(expectedParent)
        if (
            targetKey != expected ||
                (expectedParent != null && snapshot.record(expected).parent != expectedParent)
        ) {
            rejectReference(XmlReferenceRejection.LOCATION_MISMATCH)
        }
    }

    fun requirePath(expectedPath: List<Int>, work: XmlSelectionWork) {
        work.selectionVisit()
        val target = targetKey ?: rejectReference(XmlReferenceRejection.LOCATION_MISMATCH)
        val actual = snapshot.path(target, work.checkpoint)
        if (actual.size != expectedPath.size) {
            rejectReference(XmlReferenceRejection.LOCATION_MISMATCH)
        }
        for (index in actual.indices) {
            work.selectionVisit()
            if (actual[index] != expectedPath[index]) {
                rejectReference(XmlReferenceRejection.LOCATION_MISMATCH)
            }
        }
    }

    private fun totalAtoms(): Long =
        members.roots.size.toLong() +
            members.included.size +
            members.excluded.size +
            members.pruned.size

    internal class Builder(
        private val snapshot: XmlSnapshot,
        private val work: XmlSelectionWork,
        private val areCommentsEligible: Boolean = true,
        private val referenceForm: XmlReferenceForm = XmlReferenceForm.EXACT_ATOMS,
    ) {
        private val roots: MutableSet<XmlNodeKey> = LinkedHashSet()
        private val included: MutableSet<XmlAtomKey> = LinkedHashSet()
        private val excluded: MutableSet<XmlAtomKey> = LinkedHashSet()

        fun includeSubtree(root: XmlNodeKey): Builder {
            val node = snapshot.record(root)
            if (
                node.key.kind != XmlSnapshotNodeKind.ELEMENT &&
                    node.key.kind != XmlSnapshotNodeKind.DOCUMENT
            ) {
                rejectReference(XmlReferenceRejection.INVALID_KEY)
            }
            reserve(root !in roots)
            roots.add(root)
            return this
        }

        fun includeAtom(atom: XmlAtomKey): Builder {
            snapshot.ownerNode(atom, work)
            reserve(atom !in included)
            included.add(atom)
            return this
        }

        fun excludeAtom(atom: XmlAtomKey): Builder {
            snapshot.ownerNode(atom, work)
            reserve(atom !in excluded)
            excluded.add(atom)
            return this
        }

        fun includeElementShell(element: XmlNodeKey): Builder {
            includeAtom(element)
            for (attribute in snapshot.element(element).attributes) {
                includeAtom(
                    XmlAttributeKey(
                        element = element,
                        namespaceUri = attribute.name.namespaceUri,
                        localName = attribute.name.localName,
                    ),
                )
            }
            for (binding in snapshot.namespaceAxis(element, work)) includeAtom(binding.key)
            return this
        }

        fun build(targetKey: XmlNodeKey? = null): XmlNodeSelection {
            if (targetKey != null) snapshot.record(targetKey)
            work.selectionVisit()
            work.selectionVisits(roots.size)
            work.selectionVisits(included.size)
            work.selectionVisits(excluded.size)
            return XmlNodeSelection(
                    snapshot = snapshot,
                    targetKey = targetKey,
                    referenceForm = referenceForm,
                    areCommentsEligible = areCommentsEligible,
                    members =
                        XmlSelectionMembers(
                            roots = snapshotSet(roots),
                            included = snapshotSet(included),
                            excluded = snapshotSet(excluded),
                            pruned = emptySet(),
                        ),
                )
                .also { work.checkpoint() }
        }

        private fun reserve(isNew: Boolean) {
            work.selectionVisit()
            if (
                isNew &&
                    roots.size.toLong() + included.size + excluded.size >=
                        work.limits.maxSelectionAtoms.toLong()
            ) {
                rejectReference(XmlReferenceRejection.SELECTION_LIMIT)
            }
        }
    }
}
