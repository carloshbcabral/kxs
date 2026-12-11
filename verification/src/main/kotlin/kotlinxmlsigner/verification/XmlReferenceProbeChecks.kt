package kotlinxmlsigner.verification

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.xml.SNAPSHOT_XML_URI
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlIdIndex
import kotlinxmlsigner.internal.xml.XmlSnapshotNodeKind
import kotlinxmlsigner.internal.xml.elementAtPath
import kotlinxmlsigner.internal.xml.path

internal object XmlReferenceProbeChecks {
    fun assertSelection(session: XmlReferenceProbeSession, vector: XmlReferenceVector) {
        val target =
            checkNotNull(session.selection.targetKey) { "A resolved target has no identity." }
        val expected = vector.expected
        when (expected.outcome) {
            XmlReferenceOutcome.DOCUMENT -> {
                check(target == session.snapshot.documentKey) {
                    "Document selection incorrectly substituted an element identity."
                }
            }
            XmlReferenceOutcome.ELEMENT -> {
                check(target.kind == XmlSnapshotNodeKind.ELEMENT) {
                    "Selected target is not an element."
                }
                val path = checkNotNull(expected.elementPath)
                check(target == session.snapshot.elementAtPath(path, session.work.checkpoint)) {
                    "Reference selected a different element identity."
                }
                check(session.snapshot.path(target, session.work.checkpoint) == path) {
                    "Selected source path differs from the frozen path."
                }
            }
            XmlReferenceOutcome.IDENTITY_DISTINCT,
            XmlReferenceOutcome.DECODED_FRAGMENT,
            XmlReferenceOutcome.REJECT,
            XmlReferenceOutcome.CANCELLED,
            XmlReferenceOutcome.ISOLATED_CONCURRENT_SELECTIONS -> {
                error("The ordinary selection assertion received a different operation kind.")
            }
        }
        val areCommentsEligible = checkNotNull(expected.areCommentsEligible)
        check(session.selection.areCommentsEligible == areCommentsEligible) {
            "Source-comment eligibility changed."
        }
        XmlReferenceProbeMembership.assertClosure(session, target, areCommentsEligible)
        if (vector.checks.hasDocumentPiRequirement) {
            XmlReferenceProbeMembership.assertDocumentPis(session)
        }
        assertSourceValues(session, vector)
        assertAliases(session, vector)
    }

    fun assertSourceValues(session: XmlReferenceProbeSession, vector: XmlReferenceVector) {
        val target = checkNotNull(session.selection.targetKey)
        val checks = vector.checks
        checks.normalizedXmlId?.let { expected ->
            val key =
                session.snapshot.attributeKey(
                    element = target,
                    namespaceUri = SNAPSHOT_XML_URI,
                    localName = "id",
                )
            check(session.snapshot.attribute(key).value == expected) {
                "Source xml:id was not normalized."
            }
        }
        checks.elementNamespace?.let { expected ->
            val name = session.snapshot.element(target).name
            check(name.namespaceUri == expected && name.localName == checks.elementLocalName) {
                "Expanded target name changed."
            }
        }
        for ((prefix, uri) in checks.namespaces) {
            check(session.snapshot.namespaceContext(target, session.work)[prefix] == uri) {
                "Selected target lost its source namespace context."
            }
        }
        checks.claims?.let { expected ->
            check(
                session.snapshot.idClaimCount == expected &&
                    session.work.processedIdClaims == expected,
            ) {
                "Physical ID claim accounting differs from the frozen count."
            }
        }
        checks.parsedSourceUri?.let { expected ->
            val path = checkNotNull(vector.operations.sourceUriPath)
            val owner = session.snapshot.elementAtPath(path, session.work.checkpoint)
            val key =
                session.snapshot.attributeKey(element = owner, namespaceUri = "", localName = "URI")
            check(session.snapshot.attribute(key).value == expected) {
                "Semantic mapping rewrote source URI."
            }
        }
        assertIdMappings(session, vector)
    }

    fun assertIdMappings(session: XmlReferenceProbeSession, vector: XmlReferenceVector) {
        for ((value, path) in vector.checks.idMappings) {
            check(
                session.snapshot.findId(value) ==
                    session.snapshot.elementAtPath(path, session.work.checkpoint),
            ) {
                "Canonical serialization introduced or moved a source ID claim."
            }
        }
        if (vector.checks.hasSourceOnlyIndexRequirement) {
            check(session.snapshot.idClaimCount == vector.checks.idMappings.size) {
                "A synthetic serialization attribute was counted as a source ID."
            }
            val target = checkNotNull(session.selection.targetKey)
            check(
                session.snapshot.element(target).attributes.none {
                    it.name.namespaceUri == SNAPSHOT_XML_URI && it.name.localName == "id"
                },
            ) {
                "An inherited serialization attribute escaped into the source snapshot."
            }
        }
    }

    fun assertAliases(session: XmlReferenceProbeSession, vector: XmlReferenceVector) {
        for (alias in vector.operations.aliases) {
            val selected =
                XmlReferenceSelection.resolve(
                    snapshot = session.snapshot,
                    present = true,
                    value = alias.uri,
                    work = session.work,
                )
            val expected =
                session.snapshot.elementAtPath(alias.elementPath, session.work.checkpoint)
            check(
                selected.targetKey == expected &&
                    selected.areCommentsEligible == alias.areCommentsEligible,
            ) {
                "An additional reference did not retain its exact source identity."
            }
            val isSamePath = alias.elementPath == vector.expected.elementPath
            check((selected.targetKey == session.selection.targetKey) == isSamePath) {
                "ID aliases or distinct Unicode ID values collapsed identities."
            }
        }
    }

    fun assertRejection(failure: XmlReferenceException, vector: XmlReferenceVector) {
        check(failure.reason == vector.expected.reason) { "Wrong semantic reference rejection." }
        check(failure.message == "XML reference rejected: ${failure.reason.name}.") {
            "Reference diagnostics are not the safe fixed format."
        }
        check(failure.cause == null && failure.suppressed.isEmpty()) {
            "Native failure payload escaped."
        }
        for (value in vector.checks.redactedValues) {
            check(!failure.toString().contains(value)) {
                "Supplied content escaped into diagnostics."
            }
        }
    }

    fun assertParsedNormalization(vector: XmlReferenceVector, work: XmlSelectionWork) {
        val expected = vector.checks.parsedXmlId ?: return
        val parsed = SecureXmlReader.read(vector.input.xml, XmlLimits(), work.checkpoint)
        val root = parsed.children.filterIsInstance<XmlElement>().single()
        val value =
            root.attributes
                .single {
                    it.name.namespaceUri == SNAPSHOT_XML_URI && it.name.localName == "id"
                }
                .value
        check(value == expected) { "The first XML attribute normalization pass changed." }
        val collapsed = XmlIdIndex.collapseXmlIdSpaces(value, work.checkpoint)
        check(collapsed == vector.checks.collapsedXmlId) {
            "ID normalization lost referenced whitespace."
        }
    }
}
