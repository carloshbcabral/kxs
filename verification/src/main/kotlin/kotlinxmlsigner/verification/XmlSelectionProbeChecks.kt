package kotlinxmlsigner.verification

import java.security.MessageDigest
import kotlinxmlsigner.internal.xml.XmlAttributeKey
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.elementAtPath

/** Every declared byte and required-membership assertion is evaluated against the source owner. */
internal object XmlSelectionProbeChecks {
    fun bytes(expected: XmlSelectionExpected, output: ByteArray): Unit {
        val text = checkNotNull(expected.utf8)
        check(output.contentEquals(text.encodeToByteArray())) { "Canonical bytes differ." }
        check(output.size == expected.bytes) { "Canonical byte length differs." }
        check(output.toHexString() == expected.hex) { "Canonical byte hex differs." }
        check(
            MessageDigest.getInstance("SHA-256").digest(output).toHexString() == expected.sha256,
        ) {
            "Canonical byte digest differs."
        }
    }

    fun assertions(session: XmlSelectionProbeSession): Unit {
        membership(session)
        coverage(session)
        XmlSelectionProbeIdentity.check(session)
        check(session.snapshot.idClaimCount == session.initialIdClaims)
        session.observations.add("sourceIdIndexUnchanged")
    }

    private fun membership(session: XmlSelectionProbeSession): Unit {
        val declared = session.vector.assertions.membership
        for (path in declared.retainedElementPaths) {
            check(
                session.selected.contains(
                    atom = element(session = session, path = path),
                    work = session.work,
                ),
            )
            session.observations.add("retainedElementChecked")
        }
        for (path in declared.excludedElementPaths) {
            check(
                !session.selected.contains(
                    atom = element(session = session, path = path),
                    work = session.work,
                ),
            )
            session.observations.add("excludedElementChecked")
        }
    }

    private fun coverage(session: XmlSelectionProbeSession): Unit {
        val requirement = session.vector.assertions.coverageRequirement ?: return
        val expected = checkNotNull(session.vector.assertions.expectedCoverage)
        val owner = element(session = session, path = requirement.elementPath)
        val isPresent = session.selected.contains(atom = owner, work = session.work)
        check(isPresent == expected.isElementPresent)
        val isCovered =
            when (requirement.kind) {
                "EXACT_SOURCE_ELEMENT" -> {
                    check(session.initial.targetKey == owner)
                    check(session.initial.contains(atom = owner, work = session.work))
                    session.observations.add("resolvedTargetRemovedByActualTransform")
                    isPresent
                }
                "EXACT_SOURCE_ATTRIBUTE" -> {
                    val key =
                        XmlAttributeKey(
                            element = owner,
                            namespaceUri = requirement.namespaceUri,
                            localName = requirement.localName,
                        )
                    session.snapshot.attribute(key)
                    val isAttributePresent =
                        session.selected.contains(atom = key, work = session.work)
                    check(isAttributePresent == expected.isAttributePresent)
                    session.observations.add("requiredPhysicalAttributeAbsent")
                    isAttributePresent
                }
                else -> {
                    error("The fixture coverage requirement is unknown.")
                }
            }
        check(!isCovered && expected.outcome == "MISSING_REQUIRED_MEMBERSHIP")
        session.observations.add("missingRequiredMembershipChecked")
    }

    fun element(session: XmlSelectionProbeSession, path: List<Int>): XmlNodeKey =
        session.snapshot.elementAtPath(path = path, checkpoint = session.work.checkpoint)

    fun outputOwnership(session: XmlSelectionProbeSession, first: ByteArray): Unit {
        val second = session.write()
        check(first !== second && first.contentEquals(second))
        if (first.isNotEmpty()) first[0] = (first[0].toInt() xor 1).toByte()
        val third = session.write()
        check(second.contentEquals(third))
        session.observations.add("outputCopiesAreOwned")
    }
}
