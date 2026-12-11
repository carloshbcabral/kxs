package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlPayloadComments
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.internal.c14n.CanonicalProjectionOrigin
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.xml.XmlAttributeKey
import kotlinxmlsigner.internal.xml.elementAtPath

private const val AD_TEXT_NODE_ORDINAL = 2
private const val AD_INSTRUCTION_NODE_ORDINAL = 3

internal fun adSourceUnitCases(): List<AdCase> =
    adSourceUnitCasesGroup1() + adSourceUnitCasesGroup2() + adSourceUnitCasesGroup3()

private fun adSourceUnitCasesGroup1(): List<AdCase> =
    listOf(
        AdCase("AD013", AdSubject.SOURCE_COVERAGE_UNIT) { _ ->
            val unit =
                adUnit(AdUnitRecipe(xml = "<r><a/></r>", expected = AD_EMPTY_ROOT_OUTPUT)) { source
                    ->
                    XmlNodeSelection.Builder(source.snapshot, source.work)
                        .includeSubtree(source.target)
                        .build(source.target)
                        .withoutSubtree(
                            source.snapshot.elementAtPath(listOf(0), source.work.checkpoint),
                            source.work,
                        )
                }
            adExpectCoverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED) {
                unit.sourceCoverage()
            }
        },
        AdCase("AD014", AdSubject.SOURCE_COVERAGE_UNIT) { _ ->
            val unit =
                adUnit(AdUnitRecipe(xml = """<r a="v"/>""", expected = AD_EMPTY_ROOT_OUTPUT)) {
                    source ->
                    XmlNodeSelection.Builder(source.snapshot, source.work)
                        .includeSubtree(source.target)
                        .excludeAtom(
                            XmlAttributeKey(
                                element = source.target,
                                namespaceUri = "",
                                localName = "a",
                            ),
                        )
                        .build(source.target)
                }
            adExpectCoverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED) {
                unit.sourceCoverage()
            }
        },
        AdCase("AD015", AdSubject.SOURCE_COVERAGE_UNIT) { _ ->
            val unit = adUnit(AdUnitRecipe(xml = """<r a="v"/>""", expected = """<r a="v"></r>"""))
            val root = checkNotNull(unit.receipt.root).copy(attributes = emptyList())
            val changed = unit.unitWitness(adReceiptWithRoot(unit, root))
            adExpectCoverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED) {
                unit.sourceCoverage(changed)
            }
        },
    )

private fun adSourceUnitCasesGroup2(): List<AdCase> =
    listOf(
        AdCase("AD016", AdSubject.SOURCE_COVERAGE_UNIT) { _ ->
            for ((ordinal, expected) in
                listOf(
                    AD_TEXT_NODE_ORDINAL to "<r><?i d?></r>",
                    AD_INSTRUCTION_NODE_ORDINAL to "<r>a</r>",
                )) {
                val unit =
                    adUnit(AdUnitRecipe(xml = "<r>a<?i d?></r>", expected = expected)) { source ->
                        XmlNodeSelection.Builder(source.snapshot, source.work)
                            .includeSubtree(source.target)
                            .excludeAtom(source.snapshot.recordAtOrdinal(ordinal).key)
                            .build(source.target)
                    }
                adExpectCoverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED) {
                    unit.sourceCoverage()
                }
            }
        },
        AdCase("AD024", AdSubject.SOURCE_COVERAGE_UNIT) { _ ->
            val recipe =
                AdUnitRecipe(
                    xml =
                        """<r xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature/><ds:Signature/></r>""",
                    expected = AD_EMPTY_ROOT_OUTPUT,
                )
            val unit =
                adUnit(recipe) { source ->
                    XmlNodeSelection.Builder(source.snapshot, source.work)
                        .includeSubtree(source.target)
                        .build(source.target)
                        .withoutSubtree(
                            source.snapshot.elementAtPath(listOf(0), source.work.checkpoint),
                            source.work,
                        )
                        .withoutSubtree(
                            source.snapshot.elementAtPath(listOf(1), source.work.checkpoint),
                            source.work,
                        )
                }
            val own = unit.source.snapshot.elementAtPath(listOf(0), unit.source.work.checkpoint)
            adExpectCoverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED) {
                AdmissionSourceCoverage(
                        snapshot = unit.source.snapshot,
                        work = unit.source.work,
                        witness = unit.witness,
                        payloadKey = unit.source.target,
                        excludedOwner = own,
                    )
                    .check(XmlPayloadComments.EXCLUDE)
            }
        },
    )

private fun adSourceUnitCasesGroup3(): List<AdCase> =
    listOf(
        AdCase("AD025", AdSubject.SOURCE_COVERAGE_UNIT) { _ ->
            val unit =
                adUnit(
                    AdUnitRecipe(
                        xml =
                            """<r xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature/></r>""",
                        expected = AD_EMPTY_ROOT_OUTPUT,
                    ),
                ) { source ->
                    XmlNodeSelection.Builder(source.snapshot, source.work)
                        .includeSubtree(source.target)
                        .build(source.target)
                        .withoutSubtree(
                            source.snapshot.elementAtPath(listOf(0), source.work.checkpoint),
                            source.work,
                        )
                }
            adExpectCoverage(XmlPayloadCoverageRejection.CONTENT_NOT_INCLUDED) {
                unit.sourceCoverage()
            }
        },
        AdCase("AD046", AdSubject.SOURCE_COVERAGE_UNIT) { _ ->
            val unit =
                adUnit(
                    AdUnitRecipe(
                        xml = """<r xml:base="dir/"><p xml:base="file"/></r>""",
                        expected = """<p xml:base="dir/file"></p>""",
                        path = listOf(0),
                        method = AD_C11,
                    ),
                )
            val attribute = checkNotNull(unit.receipt.root).attributes.single()
            check(attribute.value == "dir/file" && attribute.value != "file")
            check(attribute.origin == CanonicalProjectionOrigin.CONTEXT_DERIVED)
            unit.sourceCoverage()
            unit.guard()
        },
    )
