package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlIdValuePolicy
import kotlinxmlsigner.internal.xml.XmlName

/** Mutates the actual caller-owned registration/key containers and builder after freezing. */
internal object XmlSelectionProbeMutation {
    fun apply(session: XmlSelectionProbeSession): Unit {
        val operation = session.vector.assertions.operation
        check(operation.isRequiringSnapshotStable)
        check(operation.mutation == "clear registrations and replace source key in caller lists")
        val target = checkNotNull(session.initial.targetKey)
        val callerKeys = mutableListOf(target)
        val builder = XmlNodeSelection.Builder(snapshot = session.snapshot, work = session.work)
        for (key in callerKeys) builder.includeSubtree(key)
        val frozen = builder.build(targetKey = target)
        callerKeys[0] = session.snapshot.rootKey
        callerKeys.clear()
        builder.includeSubtree(session.snapshot.rootKey)
        builder.excludeAtom(target)
        session.registrations.clear()
        session.registrations.add(XmlIdRegistration(namespaceUri = "", localName = "Changed"))
        check(
            session.policy.valuePolicy(XmlName(namespaceUri = "", localName = "Id", prefix = "")) ==
                XmlIdValuePolicy.EXACT_NCNAME,
        )
        check(
            session.policy.valuePolicy(
                XmlName(namespaceUri = "", localName = "Changed", prefix = ""),
            ) == null,
        )
        check(frozen.contains(atom = target, work = session.work))
        check(!frozen.contains(atom = session.snapshot.rootKey, work = session.work))
        check(
            session.snapshot.findId(
                checkNotNull(session.vector.input.selection.value).removePrefix("#"),
            ) == target,
        )
        check(session.snapshot.idClaimCount == session.initialIdClaims)
        session.replaceSelection(frozen)
        session.observations.add("callerRegistrationCollectionMutated")
        session.observations.add("callerKeyCollectionReplacedAndCleared")
        session.observations.add("builderMutatedAfterSelectionFreeze")
        session.observations.add("snapshotAndMembershipRemainedStable")
    }
}
