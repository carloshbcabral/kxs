package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.internal.c14n.CanonicalProjectedElement
import kotlinxmlsigner.internal.c14n.CanonicalProjectionRejection
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.elementAtPath

internal fun adForeignAndRepeatedGuards(): Unit {
    val unit = adUnit(AdUnitRecipe(xml = "<r><p/><q/></r>", expected = "<p></p>", path = listOf(0)))
    val root = checkNotNull(unit.receipt.root)
    val foreign = adUnit(AdUnitRecipe(xml = "<foreign/>", expected = "<foreign></foreign>"))
    val foreignRoot = root.copy(children = listOf(checkNotNull(foreign.receipt.root)))
    adExpectReference(XmlReferenceRejection.FOREIGN_SNAPSHOT) {
        unit.guard(unit.unitWitness(adReceiptWithRoot(unit, foreignRoot)))
    }
    val outsideKey = unit.source.snapshot.elementAtPath(listOf(1), unit.source.work.checkpoint)
    val outside =
        CanonicalProjectedElement(
            observedSource = outsideKey,
            name = unit.source.snapshot.element(outsideKey).name,
            attributes = emptyList(),
            children = emptyList(),
            namespaces = root.namespaces,
            enclosingXmlContext = null,
        )
    val outsideRoot = root.copy(children = listOf(outside))
    adExpectReceipt(CanonicalProjectionRejection.INVALID_TRACE) {
        unit.guard(unit.unitWitness(adReceiptWithRoot(unit, outsideRoot)))
    }
    val repeated = adUnit(AdUnitRecipe(xml = "<r><p/></r>", expected = "<r><p></p></r>"))
    val repeatedRoot = checkNotNull(repeated.receipt.root)
    val child = repeatedRoot.children.single()
    val malformed = repeatedRoot.copy(children = listOf(child, child))
    adExpectReceipt(CanonicalProjectionRejection.INVALID_TRACE) {
        repeated.guard(repeated.unitWitness(adReceiptWithRoot(repeated, malformed)))
    }
    val hole =
        adUnit(AdUnitRecipe(xml = "<r><sig/><a/></r>", expected = "<r><sig></sig><a></a></r>"))
    val key = hole.source.snapshot.elementAtPath(listOf(0), hole.source.work.checkpoint)
    adExpectReceipt(CanonicalProjectionRejection.INVALID_TRACE) { hole.guard(excluded = key) }
}

internal fun adXmlContextGuards(): Unit {
    val unit =
        adUnit(
            AdUnitRecipe(
                xml = """<r xml:base="a/"><p/></r>""",
                expected = """<r xml:base="a/"><p></p></r>""",
                path = listOf(0),
                method = AD_C11,
            ),
        ) { source ->
            XmlNodeSelection.Builder(
                    source.snapshot,
                    source.work,
                )
                .includeSubtree(source.snapshot.rootKey)
                .build(source.snapshot.rootKey)
        }
    unit.guard()
    val root = checkNotNull(unit.receipt.root)
    val frame = checkNotNull(root.enclosingXmlContext)
    check(frame.attributes.single().value == "a/")
    val self = root.copy(enclosingXmlContext = frame.copy(observedElement = unit.source.target))
    adExpectReceipt(CanonicalProjectionRejection.INVALID_TRACE) {
        unit.guard(unit.unitWitness(adReceiptWithRoot(unit, self)))
    }
    val wrongName =
        root.copy(
            enclosingXmlContext =
                frame.copy(
                    attributes =
                        listOf(
                            frame.attributes
                                .single()
                                .copy(
                                    name =
                                        XmlName(
                                            namespaceUri = "http://www.w3.org/XML/1998/namespace",
                                            localName = "base",
                                            prefix = "p",
                                        ),
                                ),
                        ),
                ),
        )
    adExpectReceipt(CanonicalProjectionRejection.INVALID_TRACE) {
        unit.guard(unit.unitWitness(adReceiptWithRoot(unit, wrongName)))
    }
    val foreign = adUnit(AdUnitRecipe(xml = "<f/>", expected = "<f></f>"))
    val wrongOwner =
        root.copy(enclosingXmlContext = frame.copy(observedElement = foreign.source.target))
    adExpectReference(XmlReferenceRejection.FOREIGN_SNAPSHOT) {
        unit.guard(unit.unitWitness(adReceiptWithRoot(unit, wrongOwner)))
    }
    adDerivedXmlContextGuard()
}

private fun adDerivedXmlContextGuard(): Unit {
    val derived =
        adUnit(
            AdUnitRecipe(
                xml = """<r xml:base="dir/"><p xml:base="file"/></r>""",
                expected = """<p xml:base="dir/file"></p>""",
                path = listOf(0),
                method = AD_C11,
            ),
        )
    derived.guard()
    check(checkNotNull(derived.receipt.root).attributes.single().value == "dir/file")
}
