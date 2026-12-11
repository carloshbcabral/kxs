package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.xml.XmlSnapshotNodeKind
import kotlinxmlsigner.internal.xml.XmlText
import kotlinxmlsigner.internal.xml.children

/** Tests original node, text, ID and namespace identity independently of output equality. */
internal object XmlSelectionProbeIdentity {
    fun check(session: XmlSelectionProbeSession): Unit {
        val assertions = session.vector.assertions.identity
        if (assertions.isDocumentDistinctFromRoot) {
            check(session.snapshot.documentKey != session.snapshot.rootKey)
            check(
                session.snapshot.record(session.snapshot.rootKey).parent ==
                    session.snapshot.documentKey,
            )
            session.observations.add("documentAndRootDistinct")
        }
        for (pair in assertions.distinctPairs) {
            check(pair.size == 2)
            val first = XmlSelectionProbeChecks.element(session = session, path = pair[0])
            val second = XmlSelectionProbeChecks.element(session = session, path = pair[1])
            check(first != second)
            session.observations.add("sourceElementKeysDistinct")
        }
        if (assertions.textNodesAtRoot != null) text(session)
        if (assertions.sourceIdStillResolves != null) sourceId(session)
        namespaces(session)
        if (assertions.hasNoSyntheticIdClaims) {
            check(session.snapshot.idClaimCount == session.initialIdClaims)
            session.observations.add("hasNoSyntheticIdClaims")
        }
    }

    private fun text(session: XmlSelectionProbeSession): Unit {
        val expected = session.vector.assertions.identity
        val keys =
            session.snapshot
                .children(key = session.snapshot.rootKey, checkpoint = session.work.checkpoint)
                .filter { it.kind == XmlSnapshotNodeKind.TEXT }
        val values = keys.map { key ->
            val node = session.snapshot.record(key).node
            check(node is XmlText)
            node.value
        }
        check(keys.size == expected.textNodesAtRoot && values == expected.textValues)
        if (expected.hasDistinctTextKeys) check(keys.toSet().size == keys.size)
        session.observations.add("normalizedSourceTextIdentityChecked")
    }

    private fun sourceId(session: XmlSelectionProbeSession): Unit {
        val expected = checkNotNull(session.vector.assertions.identity.sourceIdStillResolves)
        val owner = XmlSelectionProbeChecks.element(session = session, path = expected.elementPath)
        check(session.snapshot.findId(expected.value) == owner)
        session.observations.add("excludedIdStillResolvesToOriginalOwner")
    }

    private fun namespaces(session: XmlSelectionProbeSession): Unit {
        for (pair in session.vector.assertions.identity.distinctNamespacePairs) {
            val first = XmlSelectionProbeChecks.element(session = session, path = pair.firstOwner)
            val second = XmlSelectionProbeChecks.element(session = session, path = pair.secondOwner)
            val firstKey =
                session.snapshot.namespaceKey(
                    element = first,
                    prefix = pair.prefix,
                    work = session.work,
                )
            val secondKey =
                session.snapshot.namespaceKey(
                    element = second,
                    prefix = pair.prefix,
                    work = session.work,
                )
            check(firstKey != null && secondKey != null && firstKey != secondKey)
            check(
                session.snapshot
                    .namespaceContext(element = first, work = session.work)[pair.prefix] ==
                    pair.sameUri,
            )
            check(
                session.snapshot
                    .namespaceContext(element = second, work = session.work)[pair.prefix] ==
                    pair.sameUri,
            )
            session.observations.add("inheritedNamespaceOwnersDistinct")
        }
    }
}
