package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlAtomKey
import kotlinxmlsigner.internal.xml.XmlText
import kotlinxmlsigner.internal.xml.children
import kotlinxmlsigner.internal.xml.elementAtPath

/** Translates predeclared typed atom recipes into checked source identities. */
internal object XmlSelectionProbeAtoms {
    fun select(
        input: XmlSelectionSpec,
        snapshot: XmlSnapshot,
        work: XmlSelectionWork,
    ): XmlNodeSelection =
        when (input.mode) {
            "REFERENCE" ->
                XmlReferenceSelection.resolve(
                    snapshot = snapshot,
                    present = input.isPresent,
                    value = input.value,
                    work = work,
                )
            "ROOT_SUBTREE" -> XmlReferenceSelection.rootElement(snapshot = snapshot, work = work)
            "EXPLICIT_ATOMS" -> explicit(input = input, snapshot = snapshot, work = work)
            else -> error("The fixture selection mode is unknown.")
        }

    private fun explicit(
        input: XmlSelectionSpec,
        snapshot: XmlSnapshot,
        work: XmlSelectionWork,
    ): XmlNodeSelection {
        val builder =
            XmlNodeSelection.Builder(
                snapshot = snapshot,
                work = work,
                areCommentsEligible = input.isCommentsEligible,
            )
        for (atom in input.include) include(
            atom = atom,
            builder = builder,
            snapshot = snapshot,
            work = work,
        )
        for (atom in input.exclude) builder.excludeAtom(
            key(atom = atom, snapshot = snapshot, work = work),
        )
        return builder.build()
    }

    private fun include(
        atom: XmlSelectionAtom,
        builder: XmlNodeSelection.Builder,
        snapshot: XmlSnapshot,
        work: XmlSelectionWork,
    ): Unit {
        val owner = snapshot.elementAtPath(path = atom.elementPath, checkpoint = work.checkpoint)
        when (atom.kind) {
            "SUBTREE" -> {
                builder.includeSubtree(owner)
            }
            "ELEMENT_SHELL" -> {
                check(atom.attributes == "ALL" && atom.namespaces == "ALL")
                builder.includeElementShell(owner)
            }
            else -> {
                builder.includeAtom(key(atom = atom, snapshot = snapshot, work = work))
            }
        }
    }

    fun key(atom: XmlSelectionAtom, snapshot: XmlSnapshot, work: XmlSelectionWork): XmlAtomKey {
        val owner = snapshot.elementAtPath(path = atom.elementPath, checkpoint = work.checkpoint)
        return when (atom.kind) {
            "ELEMENT" -> {
                owner
            }
            "ATTRIBUTE" -> {
                snapshot.attributeKey(
                    element = owner,
                    namespaceUri = atom.namespaceUri,
                    localName = atom.localName,
                )
            }
            "NAMESPACE" -> {
                checkNotNull(
                    snapshot.namespaceKey(element = owner, prefix = atom.prefix, work = work),
                )
            }
            "TEXT" -> {
                val child =
                    snapshot
                        .children(key = owner, checkpoint = work.checkpoint)[
                            atom.normalizedChildIndex]
                check(snapshot.record(child).node is XmlText)
                child
            }
            else -> {
                error("The fixture atom kind is unknown.")
            }
        }
    }
}
