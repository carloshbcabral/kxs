package kotlinxmlsigner.privatefixtures.multireference

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.XmlSameDocumentSignatureOptions

internal class MultiOwnershipCases(private val fixture: MultiFixture) {
    suspend fun ownedDescriptors(): Unit =
        fixture.row("F10") {
            val path = mutableListOf(0, 0)
            val location =
                XmlElementLocation(
                    elementPath = path,
                    expectedName = XmlExpandedName(namespaceUri = "urn:payload", localName = "A"),
                    expectedParentName =
                        XmlExpandedName(
                            namespaceUri = MULTI_ENVELOPE_NAMESPACE,
                            localName = "Body",
                        ),
                )
            val targets =
                mutableListOf(XmlSameDocumentReferenceTarget("#A", location), multiTarget("B"))
            val options = XmlSameDocumentSignatureOptions(targets)
            path.clear()
            path.add(MultiTotals.MUTATED_PATH_SENTINEL)
            targets.clear()
            targets.add(multiTarget("R"))
            check(
                options.targets.size == 2 &&
                    options.targets[0].location.elementPath == listOf(0, 0),
            )
            check(options.targets !== targets && location.elementPath !== path)
            val pair = fixture.keys(MULTI_RSA)
            val created =
                multiCreated(fixture.create(fixture.text(MULTI_DEFAULT_ASSET), options, pair))
            multiValid(
                value = fixture.verify(created.xml, pair.public, multiRequirement("A", 0)),
                count = 2,
                index = 0,
                id = "A",
                text = "alpha",
            )
            multiValid(
                value = fixture.verify(created.xml, pair.public, multiRequirement("B", 1)),
                count = 2,
                index = 1,
                id = "B",
                text = "beta",
            )
            fixture.save(id = "F10", created = created, pair = pair, targets = listOf("A", "B"))
            listOf("CALLER_LISTS_CHANGED=true", "OWNED_TARGETS=A,B", "PAYLOADS=MATCH,MATCH")
        }

    suspend fun foreignPrefix(): Unit =
        fixture.row("F12") {
            val pair = fixture.keys(MULTI_RSA)
            val options =
                XmlSameDocumentSignatureOptions(listOf(multiTarget("A"), multiTarget("B")))
            val created =
                multiCreated(
                    fixture.create(fixture.text("assets/foreign-prefix.xml"), options, pair),
                )
            check("xmlns:kxsds=\"urn:foreign\"" in created.xml)
            check("<kxsds:Signature></kxsds:Signature>" in created.xml)
            check("<kxsds:Signature xmlns:kxsds=\"$MULTI_DS\">" in created.xml)
            multiValid(
                value = fixture.verify(created.xml, pair.public, multiRequirement("A", 0)),
                count = 2,
                index = 0,
                id = "A",
                text = "alpha",
            )
            multiValid(
                value = fixture.verify(created.xml, pair.public, multiRequirement("B", 1)),
                count = 2,
                index = 1,
                id = "B",
                text = "beta",
            )
            fixture.save(id = "F12", created = created, pair = pair, targets = listOf("A", "B"))
            listOf(
                "FOREIGN_PREFIX_RETAINED=true",
                "UNIQUE_ACTUAL_SIGNATURE=true",
                "PAYLOADS=MATCH,MATCH",
            )
        }
}
