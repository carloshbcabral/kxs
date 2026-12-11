package kotlinxmlsigner.privatefixtures.multireference

import kotlinxmlsigner.XmlSignatureCheckState

internal class MultiIntegrityCases(private val fixture: MultiFixture) {
    private val original: MultiOriginal
        get() = checkNotNull(fixture.originals["A01"])

    suspend fun first(): Unit {
        for ((offset, text) in listOf("alpha", "beta").withIndex()) {
            fixture.row("B0${offset + 1}") {
                val xml = multiReplace(xml = original.xml, old = text, replacement = "tampered")
                val references =
                    if (offset == 0) {
                        listOf(XmlSignatureCheckState.INVALID, XmlSignatureCheckState.VALID)
                    } else {
                        listOf(XmlSignatureCheckState.VALID, XmlSignatureCheckState.INVALID)
                    }
                multiInvalid(
                    fixture.verify(xml, original.pair.public, multiRequirement("A", 0)),
                    true,
                    references,
                )
                listOf(
                    "SIGNATURE=VALID",
                    "REFERENCES=${references.joinToString(",")}",
                    MULTI_PAYLOAD_ABSENT,
                )
            }
        }
        fixture.row("B03") {
            val xml =
                multiReplace(
                    xml = original.xml,
                    old = "<kxsds:SignedInfo>",
                    replacement = "<kxsds:SignedInfo Id=\"changed\">",
                )
            invalidSignature(xml)
            listOf("SIGNATURE=INVALID", "REFERENCES=NOT_EVALUATED", MULTI_PAYLOAD_ABSENT)
        }
        fixture.row("B04") {
            val replacement = multiSignatureValue(checkNotNull(fixture.originals["A02"]).xml)
            val previous = multiSignatureValue(original.xml)
            check(replacement != previous && replacement.length == previous.length)
            invalidSignature(
                multiReplace(xml = original.xml, old = previous, replacement = replacement),
            )
            listOf("SIGNATURE=INVALID", "WELL_FORMED_SAME_KEY_RSA_VALUE=true", MULTI_PAYLOAD_ABSENT)
        }
    }

    suspend fun last(): Unit {
        fixture.row("B11") {
            val value =
                fixture.verify(
                    multiReplace(xml = original.xml, old = "Id=\"C\"", replacement = "Id=\"A\""),
                    original.pair.public,
                    multiRequirement("A", 0),
                )
            multiVerificationFailure(value, "REFERENCE.DUPLICATE_ID")
            listOf("REFERENCE.DUPLICATE_ID")
        }
        fixture.row("B12") {
            val xml =
                multiReplace(
                    xml =
                        multiReplace(xml = original.xml, old = "alpha", replacement = "beta-value"),
                    old = "beta</p:Value>",
                    replacement = "alpha</p:Value>",
                )
            val both = multiReplace(xml = xml, old = "beta-value", replacement = "beta")
            multiInvalid(
                fixture.verify(both, original.pair.public, multiRequirement("A", 0)),
                true,
                List(2) { XmlSignatureCheckState.INVALID },
            )
            listOf("SIGNATURE=VALID", "REFERENCES=INVALID,INVALID", MULTI_PAYLOAD_ABSENT)
        }
    }

    private suspend fun invalidSignature(xml: String): Unit {
        multiInvalid(
            fixture.verify(xml, original.pair.public, multiRequirement("A", 0)),
            false,
            List(2) { XmlSignatureCheckState.NOT_EVALUATED },
        )
    }
}
