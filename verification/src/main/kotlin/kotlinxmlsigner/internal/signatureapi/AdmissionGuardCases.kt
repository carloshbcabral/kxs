package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.internal.c14n.CanonicalProjectedElement
import kotlinxmlsigner.internal.c14n.CanonicalProjectionRejection
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.xml.XmlAttributeKey
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.elementAtPath

internal fun adGuardCases(): List<AdCase> =
    adGuardCasesGroup1() + adGuardElementCases() + adGuardCasesGroup2()

private fun adGuardCasesGroup1(): List<AdCase> =
    listOf(
        AdCase("AD038", AdSubject.PROJECTION_GUARD_UNIT) { _ ->
            val unit =
                adUnit(
                    AdUnitRecipe(xml = """<p:r xmlns:p="urn:p"/>""", expected = "<p:r></p:r>"),
                ) { source ->
                    XmlNodeSelection.Builder(source.snapshot, source.work)
                        .includeAtom(source.target)
                        .build(source.target)
                }
            adExpectCoverage(XmlPayloadCoverageRejection.CONTEXT_NOT_PROVEN) { unit.guard() }
        },
        AdCase("AD039", AdSubject.PROJECTION_GUARD_UNIT) { _ ->
            val positive =
                adUnit(
                    AdUnitRecipe(
                        xml = """<r xmlns:p="urn:p" p:a="v"/>""",
                        expected = """<r xmlns:p="urn:p" p:a="v"></r>""",
                    ),
                )
            positive.guard()
            val negative =
                adUnit(
                    AdUnitRecipe(
                        xml = """<r xmlns:p="urn:p" p:a="v"/>""",
                        expected = """<r p:a="v"></r>""",
                    ),
                ) { source ->
                    XmlNodeSelection.Builder(source.snapshot, source.work)
                        .includeAtom(source.target)
                        .includeAtom(
                            XmlAttributeKey(
                                element = source.target,
                                namespaceUri = "urn:p",
                                localName = "a",
                            ),
                        )
                        .build(source.target)
                }
            adExpectCoverage(XmlPayloadCoverageRejection.CONTEXT_NOT_PROVEN) { negative.guard() }
        },
    )

private fun adGuardElementCases(): List<AdCase> =
    listOf(
        AdCase("AD040", AdSubject.PROJECTION_GUARD_UNIT) { _ ->
            val unit =
                adUnit(
                    AdUnitRecipe(
                        xml = """<r xmlns="urn:d" a="v"/>""",
                        expected = """<r xmlns="urn:d" a="v"></r>""",
                    ),
                )
            unit.guard()
            val root = checkNotNull(unit.receipt.root)
            val malformed =
                root.copy(
                    attributes =
                        listOf(
                            root.attributes
                                .single()
                                .copy(
                                    name =
                                        XmlName(
                                            namespaceUri = "urn:wrong",
                                            localName = "a",
                                            prefix = "",
                                        ),
                                ),
                        ),
                )
            adExpectCoverage(XmlPayloadCoverageRejection.CONTEXT_NOT_PROVEN) {
                unit.guard(unit.unitWitness(adReceiptWithRoot(unit, malformed)))
            }
        },
    )

private fun adGuardCasesGroup2(): List<AdCase> =
    listOf(
        AdCase("AD041", AdSubject.PROJECTION_GUARD_UNIT) { _ ->
            val unit =
                adUnit(
                    AdUnitRecipe(
                        xml = """<r xmlns="urn:d"><p xmlns=""/></r>""",
                        expected = """<r xmlns="urn:d"><p xmlns=""></p></r>""",
                    ),
                )
            unit.guard()
            val root = checkNotNull(unit.receipt.root)
            val child = root.children.filterIsInstance<CanonicalProjectedElement>().single()
            check(child.namespaces[""] == "")
            val malformed =
                root.copy(
                    children = listOf(child.copy(namespaces = child.namespaces + ("" to "urn:d"))),
                )
            adExpectCoverage(XmlPayloadCoverageRejection.CONTEXT_NOT_PROVEN) {
                unit.guard(unit.unitWitness(adReceiptWithRoot(unit, malformed)))
            }
        },
        AdCase("AD042", AdSubject.PROJECTION_GUARD_UNIT) { _ ->
            val unit = adUnit(AdUnitRecipe(xml = "<r/>", expected = AD_EMPTY_ROOT_OUTPUT))
            unit.guard()
            val root = checkNotNull(unit.receipt.root)
            for (bindings in
                listOf(root.namespaces - "xml", root.namespaces + ("xml" to "urn:wrong"))) {
                val changed = root.copy(namespaces = bindings)
                adExpectReceipt(CanonicalProjectionRejection.INVALID_TRACE) {
                    unit.guard(unit.unitWitness(adReceiptWithRoot(unit, changed)))
                }
            }
        },
        AdCase("AD043", AdSubject.PROJECTION_GUARD_UNIT) { _ -> adNestedNameGuards() },
        AdCase("AD044", AdSubject.PROJECTION_GUARD_UNIT) { _ -> adForeignAndRepeatedGuards() },
        AdCase("AD045", AdSubject.PROJECTION_GUARD_UNIT) { _ -> adXmlContextGuards() },
    )

private fun adNestedNameGuards(): Unit {
    val recipes =
        listOf(
            AdUnitRecipe(
                xml = """<r xmlns:p="urn:p"><p:n/></r>""",
                expected = "<r><p:n></p:n></r>",
            ),
            AdUnitRecipe(
                xml = """<r xmlns:p="urn:p"><n p:a="v"/></r>""",
                expected = """<r><n p:a="v"></n></r>""",
            ),
        )
    for (recipe in recipes) {
        val unit =
            adUnit(recipe) { source ->
                val child = source.snapshot.elementAtPath(listOf(0), source.work.checkpoint)
                val builder =
                    XmlNodeSelection.Builder(source.snapshot, source.work)
                        .includeAtom(source.target)
                        .includeAtom(child)
                for (attribute in source.snapshot.element(child).attributes) builder.includeAtom(
                    XmlAttributeKey(
                        element = child,
                        namespaceUri = attribute.name.namespaceUri,
                        localName = attribute.name.localName,
                    ),
                )
                builder.build(source.target)
            }
        adExpectCoverage(XmlPayloadCoverageRejection.CONTEXT_NOT_PROVEN) { unit.guard() }
    }
}
