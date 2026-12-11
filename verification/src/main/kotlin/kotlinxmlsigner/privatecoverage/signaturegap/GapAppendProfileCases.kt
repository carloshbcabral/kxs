package kotlinxmlsigner.privatecoverage.signaturegap

import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSignatureSelection
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signatureapi.SignatureLocationLookup

/** Each negative changes one declared profile fact on a real parsed descriptor. */
internal suspend fun GapSuite.appendProfileCases() {
    appendShapeCases()
    appendTargetCases()
    appendLocationCases()
}

private suspend fun GapSuite.appendShapeCases() {
    case("SG073") {
        val fixture = GapAppendProfileFixture(checkpoint)
        val location = fixture.profile.location(fixture.signature, maximumPathParts = 256)
        check(
            fixture.profile.cohort(XmlSignatureSelection.At(location), expectedCount = 1) ==
                listOf(fixture.signature),
        )
        fixture.profile.requireShape(fixture.shape, listOf(fixture.signature))
    }
    case("SG074") {
        val fixture =
            GapAppendProfileFixture(
                checkpoint,
                gapAppendProfileXml(extraSignatureChild = "<ds:Object/>"),
            )
        expectShape(SignatureRejection.STRUCTURE) {
            fixture.profile.requireShape(fixture.shape, listOf(fixture.signature))
        }
    }
    case("SG075") {
        val fixture =
            GapAppendProfileFixture(
                checkpoint,
                gapAppendProfileXml(canonicalization = SignatureAlgorithms.C14N10),
            )
        expectShape(SignatureRejection.UNSUPPORTED_CANONICALIZATION) {
            fixture.profile.requireShape(fixture.shape, listOf(fixture.signature))
        }
    }
    case("SG076") {
        val fixture = GapAppendProfileFixture(checkpoint)
        val reference = fixture.shape.references.single()
        val inconsistent = fixture.shape.copy(references = listOf(reference.copy(uri = "#B")))
        expectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE) {
            fixture.profile.requireShape(inconsistent, listOf(fixture.signature))
        }
    }
    case("SG077") {
        val fixture =
            GapAppendProfileFixture(
                checkpoint,
                gapAppendProfileXml(
                    references = gapAppendProfileReference(type = " Type=\"urn:type\""),
                ),
            )
        expectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE) {
            fixture.profile.requireShape(fixture.shape, listOf(fixture.signature))
        }
    }
}

private suspend fun GapSuite.appendTargetCases() {
    case("SG078") {
        val reference = gapAppendProfileReference()
        val start = reference.indexOf("<ds:Transforms>")
        val end = reference.indexOf("</ds:Transforms>") + "</ds:Transforms>".length
        check(start >= 0 && end > start)
        val fixture =
            GapAppendProfileFixture(
                checkpoint,
                gapAppendProfileXml(
                    references = reference.removeRange(startIndex = start, endIndex = end),
                ),
            )
        expectShape(SignatureRejection.UNSUPPORTED_TRANSFORM) {
            fixture.profile.requireShape(fixture.shape, listOf(fixture.signature))
        }
    }
    case("SG079") {
        val reference =
            gapAppendProfileReference()
                .replace(
                    oldValue = "<ds:Transform Algorithm=\"${SignatureAlgorithms.EXCLUSIVE}\"/>",
                    newValue = "<ds:Transform Algorithm=\"${SignatureAlgorithms.C14N10}\"/>",
                )
        val fixture =
            GapAppendProfileFixture(checkpoint, gapAppendProfileXml(references = reference))
        expectShape(SignatureRejection.UNSUPPORTED_TRANSFORM) {
            fixture.profile.requireShape(fixture.shape, listOf(fixture.signature))
        }
    }
    case("SG080") {
        val fixture =
            GapAppendProfileFixture(
                checkpoint,
                gapAppendProfileXml(references = gapAppendProfileReference("#missing")),
            )
        expectReference(XmlReferenceRejection.UNRESOLVED_REFERENCE) {
            fixture.profile.requireShape(fixture.shape, listOf(fixture.signature))
        }
    }
    case("SG081") {
        for (targets in listOf(listOf("#A", "#C"), listOf("#C", "#A"))) {
            val references =
                targets.joinToString(separator = "\n") { gapAppendProfileReference(it) }
            val fixture =
                GapAppendProfileFixture(checkpoint, gapAppendProfileXml(references = references))
            expectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE) {
                fixture.profile.requireShape(fixture.shape, listOf(fixture.signature))
            }
        }
    }
    case("SG082") {
        val fixture = GapAppendProfileFixture(checkpoint)
        expectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE) {
            fixture.profile.requireTarget(fixture.snapshot.rootKey, listOf(fixture.signature))
        }
    }
}

private suspend fun GapSuite.appendLocationCases() {
    case("SG083") {
        val fixture = GapAppendProfileFixture(checkpoint)
        val location = fixture.profile.location(fixture.snapshot.rootKey, maximumPathParts = 256)
        check(location.elementPath.isEmpty())
        check(
            location.expectedName ==
                XmlExpandedName(namespaceUri = "urn:append-gap", localName = "Envelope"),
        )
        check(location.expectedParentName == null)
        check(
            SignatureLocationLookup(fixture.snapshot, fixture.work).find(location) ==
                fixture.snapshot.rootKey,
        )
    }
    case("SG084") {
        val fixture = GapAppendProfileFixture(checkpoint)
        val location = fixture.profile.location(fixture.signature, maximumPathParts = 256)
        check(
            location.expectedName ==
                XmlExpandedName(
                    namespaceUri = SignatureAlgorithms.NAMESPACE,
                    localName = "Signature",
                ),
        )
        check(
            location.expectedParentName ==
                XmlExpandedName(namespaceUri = "urn:append-gap", localName = "Envelope"),
        )
        check(
            SignatureLocationLookup(fixture.snapshot, fixture.work)
                .signature(XmlSignatureSelection.At(location)) == fixture.signature,
        )
    }
}
