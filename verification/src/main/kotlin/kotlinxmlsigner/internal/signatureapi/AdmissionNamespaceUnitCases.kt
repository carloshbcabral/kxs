package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlRequiredNamespaceBinding
import kotlinxmlsigner.XmlSignatureReceiptLimits

internal fun adNamespaceUnitCases(): List<AdCase> =
    listOf(
        AdCase("AD034", AdSubject.NAMESPACE_REQUIREMENT_UNIT) { _ ->
            val unit = adUnit(AdUnitRecipe(xml = "<p/>", expected = "<p></p>"))
            val source = unit.source
            val location = adLocation(source.snapshot, source.target)
            val invalid =
                listOf(
                    "bad:prefix" to "urn:u",
                    "xmlns" to "urn:u",
                    "u" to "relative",
                    "xml" to "urn:wrong",
                    "u" to "http://bad host",
                    "u" to "http://www.w3.org/2000/xmlns/",
                )
            for ((prefix, uri) in invalid) {
                val requirement =
                    XmlPayloadRequirement(
                        location,
                        requiredNamespaceBindings =
                            listOf(
                                XmlRequiredNamespaceBinding(
                                    at = location,
                                    prefix = prefix,
                                    expectedNamespaceUri = uri,
                                ),
                            ),
                    )
                adExpectCoverage(XmlPayloadCoverageRejection.NAMESPACE_NOT_COMMITTED) {
                    adNamespaceCheck(unit = unit, requirement = requirement)
                }
            }
            val emptyDefault =
                XmlPayloadRequirement(
                    location,
                    requiredNamespaceBindings =
                        listOf(
                            XmlRequiredNamespaceBinding(
                                at = location,
                                prefix = "",
                                expectedNamespaceUri = "",
                            ),
                        ),
                )
            adNamespaceCheck(unit = unit, requirement = emptyDefault)
        },
    )

private fun adNamespaceCheck(unit: AdUnitRun, requirement: XmlPayloadRequirement): Unit {
    val source = unit.source
    AdmissionNamespaceRequirements(
            snapshot = source.snapshot,
            work = source.work,
            witness = unit.witness,
            payloadKey = source.target,
            limits = XmlSignatureReceiptLimits(),
        )
        .check(requirement)
}
