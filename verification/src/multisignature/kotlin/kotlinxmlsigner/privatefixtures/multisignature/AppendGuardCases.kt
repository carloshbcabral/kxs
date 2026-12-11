package kotlinxmlsigner.privatefixtures.multisignature

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPreservedSignatureRequirement
import kotlinxmlsigner.XmlSignatureSelection

internal class AppendGuardCases(private val fixture: AppendFixture) {
    suspend fun run(): Unit {
        ordinary()
        badDigest()
        wrongOldKey()
        third()
        wholeDocument()
        nested()
    }

    private suspend fun ordinary(): Unit =
        fixture.row("N01") {
            val probe = AppendPrivateProbe()
            appendRejected(
                fixture.ordinaryCreate(fixture.request().copy(privateKey = probe)),
                APPEND_SELECTION_FAILURE,
            )
            appendNoPrivate(probe)
            listOf(
                APPEND_SELECTION_FAILURE,
                "LEGACY_UNSIGNED_REQUIREMENT_RETAINED=true",
                "PRIVATE_READS=0",
                "EXPORT_READS=0",
            )
        }

    private suspend fun badDigest(): Unit {
        val request = fixture.request()
        rejected(
            id = "N02",
            reason = APPEND_PRESERVATION_FAILURE,
            request =
                request.copy(
                    xml =
                        appendReplaceOnce(
                            xml = request.xml,
                            old = ">alpha<",
                            replacement = ">changed<",
                        ),
                ),
        )
    }

    private suspend fun wrongOldKey(): Unit {
        val request = fixture.request()
        val preserved =
            XmlPreservedSignatureRequirement(
                selection = appendSelection(AppendTotals.OLD_SLOT),
                key = fixture.key(APPEND_NEW_RSA).public,
                requiredPayload = appendRequirement("A"),
            )
        rejected(
            id = "N03",
            reason = APPEND_PRESERVATION_FAILURE,
            request = request.copy(preserved = preserved),
        )
    }

    private suspend fun third(): Unit {
        val existing = checkNotNull(fixture.documents["P01"])
        val duplicate = appendSignatures(existing.xml).first()
        val xml =
            appendReplaceOnce(
                xml = existing.xml,
                old = "</e:Envelope>",
                replacement = duplicate + "</e:Envelope>",
            )
        rejected(
            id = "N04",
            reason = APPEND_SELECTION_FAILURE,
            request = fixture.request().copy(xml = xml),
        )
    }

    private suspend fun wholeDocument(): Unit {
        val request = fixture.request()
        // This mandatory asset must be independently produced and verified before execution.
        val xml = fixture.text("old/N05.xml")
        rejected(id = "N05", reason = APPEND_UNSUPPORTED, request = request.copy(xml = xml))
    }

    private suspend fun nested(): Unit {
        val request = fixture.request()
        val signature = appendSignatures(request.xml).single()
        val stripped = appendReplaceOnce(xml = request.xml, old = signature, replacement = "")
        val xml =
            appendReplaceOnce(xml = stripped, old = "</p:A>", replacement = signature + "</p:A>")
        val selection =
            XmlSignatureSelection.At(
                XmlElementLocation(
                    elementPath = listOf(0, 0, 1),
                    expectedName =
                        XmlExpandedName(namespaceUri = APPEND_DS, localName = "Signature"),
                    expectedParentName =
                        XmlExpandedName(namespaceUri = APPEND_PAYLOAD, localName = "A"),
                ),
            )
        val preserved =
            XmlPreservedSignatureRequirement(
                selection,
                request.preserved.key,
                appendRequirement("A"),
            )
        rejected(
            id = "N06",
            reason = APPEND_SELECTION_FAILURE,
            request = request.copy(xml = xml, preserved = preserved),
        )
    }

    suspend fun rejected(id: String, reason: String, request: AppendRequest): Unit =
        fixture.row(id) {
            val probe = AppendPrivateProbe()
            appendRejected(fixture.append(request.copy(privateKey = probe)), reason)
            appendNoPrivate(probe)
            listOf(reason, "PRIVATE_READS=0", "EXPORT_READS=0", "OUTPUT_ABSENT=true")
        }
}

internal fun appendNoPrivate(probe: AppendPrivateProbe): Unit =
    check(probe.algorithmReads.get() == 0 && probe.exportReads.get() == 0)
