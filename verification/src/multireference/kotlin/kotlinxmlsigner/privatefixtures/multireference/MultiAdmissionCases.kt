package kotlinxmlsigner.privatefixtures.multireference

import kotlinxmlsigner.XmlPayloadComments
import kotlinxmlsigner.XmlPayloadRequirement

internal class MultiAdmissionCases(private val fixture: MultiFixture) {
    private val original: MultiOriginal
        get() = checkNotNull(fixture.originals["A01"])

    suspend fun first(): Unit {
        ancestry()
        noUnion()
        order()
    }

    private suspend fun ancestry(): Unit {
        fixture.row("B05") {
            val xml =
                multiReplace(
                    xml = original.xml,
                    old = "stamp=\"unsigned\"",
                    replacement = "stamp=\"changed\"",
                )
            multiValid(
                value = fixture.verify(xml, original.pair.public, multiRequirement("A", 0)),
                count = 2,
                index = 0,
                id = "A",
                text = "alpha",
            )
            listOf("UNSIGNED_ANCESTOR_CHANGED=true", "A=MATCH")
        }
        fixture.row("B06") {
            val xml = original.xml.replace(oldValue = "e:Body", newValue = "e:Renamed")
            check(xml != original.xml)
            multiCoverageFailure(
                fixture.verify(xml, original.pair.public, multiRequirement("A", 0)),
                MULTI_COVERAGE_LOCATION_MISMATCH,
            )
            listOf(MULTI_INTEGRITY_VALID, MULTI_COVERAGE_LOCATION_MISMATCH)
        }
    }

    private suspend fun noUnion(): Unit {
        for (index in 0..1) {
            fixture.row("B0${index + MultiTotals.FIRST_NO_UNION_CASE}") {
                multiCoverageFailure(
                    fixture.verify(
                        original.xml,
                        original.pair.public,
                        multiRequirement("Body", index),
                    ),
                    MULTI_CONTENT_NOT_INCLUDED,
                )
                listOf(MULTI_INTEGRITY_VALID, "WITNESS=$index", MULTI_CONTENT_NOT_INCLUDED)
            }
        }
        fixture.row("B09") {
            multiCoverageFailure(
                fixture.verify(original.xml, original.pair.public, multiRequirement("A", 1)),
                MULTI_CONTENT_NOT_INCLUDED,
            )
            listOf(MULTI_INTEGRITY_VALID, "WRONG_SINGLE_WITNESS=true", MULTI_CONTENT_NOT_INCLUDED)
        }
    }

    private suspend fun order(): Unit =
        fixture.row("B10") {
            val a = multiElement(xml = original.xml, name = "A")
            val b = multiElement(xml = original.xml, name = "B")
            val xml = multiReplace(xml = original.xml, old = a + b, replacement = b + a)
            multiCoverageFailure(
                fixture.verify(xml, original.pair.public, multiRequirement("A", 0)),
                MULTI_COVERAGE_LOCATION_MISMATCH,
            )
            listOf(
                MULTI_INTEGRITY_VALID,
                "SIBLING_ORDER_CHANGED=true",
                MULTI_COVERAGE_LOCATION_MISMATCH,
            )
        }

    suspend fun last(): Unit {
        fixture.row("B13") {
            val xml =
                multiReplace(
                    xml = original.xml,
                    old = "<!--comment-->",
                    replacement = "<!--changed-comment-->",
                )
            multiValid(
                value = fixture.verify(xml, original.pair.public, multiRequirement("A", 0)),
                count = 2,
                index = 0,
                id = "A",
                text = "alpha",
            )
            listOf("COMMENT_ONLY_CHANGED=true", "A=MATCH", "EXPOSED_COMMENTS=0")
        }
        fixture.row("B14") {
            val requirement =
                XmlPayloadRequirement(multiLocation("A"), comments = XmlPayloadComments.REQUIRE)
            multiCoverageFailure(
                fixture.verify(original.xml, original.pair.public, requirement),
                "COVERAGE.COMMENTS_NOT_COMMITTED",
            )
            listOf(MULTI_INTEGRITY_VALID, "COVERAGE.COMMENTS_NOT_COMMITTED")
        }
    }
}
