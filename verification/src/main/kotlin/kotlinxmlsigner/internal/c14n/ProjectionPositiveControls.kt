package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.CanonicalXmlVersion
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlText

private const val BASE_XML: String =
    """<r xmlns:u="urn:unused" a="x&amp;y">one<!--c--><?p d?><n/>two</r>"""
private const val SIGNATURE_URI: String = "http://www.w3.org/2000/09/xmldsig#"
private const val PROJECTION_TEXT_KIND: String = "text"
private const val PROJECTION_ELEMENT_KIND: String = "element"
private const val PROJECTION_INSTRUCTION_KIND: String = "instruction"

internal fun projectionMode(index: Int) {
    val isExclusive = index >= 4
    val isIncludingComments = index % 2 == 1
    val version = if (index in 2..3) CanonicalXmlVersion.XML_1_1 else CanonicalXmlVersion.XML_1_0
    val options =
        CanonicalSelectionOptions(
            inclusiveVersion = version,
            isIncludingComments = isIncludingComments,
            inclusiveNamespacePrefixes = if (isExclusive) emptySet() else null,
            maxOutputBytes = PROJECTION_OUTPUT_LIMIT,
        )
    val source = ProjectionControlSource(BASE_XML)
    val namespace = if (isExclusive) "" else " xmlns:u=\"urn:unused\""
    val comment = if (isIncludingComments) "<!--c-->" else ""
    val collector =
        compareProjection(
            source = source,
            target = source.snapshot.rootKey,
            selection = source.subtree(),
            options = options,
            expected = "<r$namespace a=\"x&amp;y\">one$comment<?p d?><n></n>two</r>",
        )
    val root = checkNotNull(collector.result())
    checkModeModel(
        source = source,
        root = root,
        isExclusive = isExclusive,
        isIncludingComments = isIncludingComments,
    )
    for (ordinal in 1 until source.snapshot.nodeCount) {
        val record = source.snapshot.recordAtOrdinal(ordinal)
        val isExpected = record.node !is XmlComment || isIncludingComments
        check(collector.hasNode(record.key) == isExpected)
    }
    val childCollector =
        compareProjection(
            source = source,
            target = source.nodeAt(0),
            selection = source.subtree(),
            options = options,
            expected = "<r$namespace a=\"x&amp;y\">one$comment<?p d?><n></n>two</r>",
        )
    val childOnly = checkNotNull(childCollector.result())
    check(childOnly.observedSource == source.nodeAt(0))
    check(childOnly.attributes.isEmpty() && childOnly.children.isEmpty())
    check(childOnly.namespaces["u"] == if (isExclusive) null else "urn:unused")
    check(!childCollector.hasNode(source.snapshot.rootKey))
    check(childCollector.result(key = source.snapshot.rootKey) == null)
}

private fun checkModeModel(
    source: ProjectionControlSource,
    root: CanonicalProjectedElement,
    isExclusive: Boolean,
    isIncludingComments: Boolean,
) {
    check(root.observedSource == source.snapshot.rootKey)
    check(root.name.localName == "r")
    check(root.enclosingXmlContext == null)
    check(root.attributes.size == 1)
    val attribute = root.attributes.single()
    check(attribute.value == "x&y")
    check(attribute.name.localName == "a")
    check(attribute.origin == CanonicalProjectionOrigin.SOURCE_ATOM)
    check(
        attribute.observedSource ==
            source.snapshot.attributeKey(
                element = root.observedSource,
                namespaceUri = "",
                localName = "a",
            ),
    )
    check(root.namespaces[""] == "" && root.namespaces["xml"] == PROJECTION_XML_URI)
    check(root.namespaces["u"] == if (isExclusive) null else "urn:unused")
    checkModeChildren(source = source, root = root, isIncludingComments = isIncludingComments)
}

private fun checkModeChildren(
    source: ProjectionControlSource,
    root: CanonicalProjectedElement,
    isIncludingComments: Boolean,
) {
    check(
        root.children.filterIsInstance<CanonicalProjectedText>().map { it.value } ==
            listOf("one", "two"),
    )
    check(
        root.children.filterIsInstance<CanonicalProjectedComment>().map { it.value } ==
            if (isIncludingComments) listOf("c") else emptyList(),
    )
    val instruction = root.children.filterIsInstance<CanonicalProjectedInstruction>().single()
    check(instruction.target == "p" && instruction.data == "d")
    val child = root.children.filterIsInstance<CanonicalProjectedElement>().single()
    check(child.observedSource == source.nodeAt(0) && child.name.localName == "n")
    check(child.attributes.isEmpty() && child.children.isEmpty())
    val actualOrder =
        root.children.map { projectedNode ->
            when (projectedNode) {
                is CanonicalProjectedText -> PROJECTION_TEXT_KIND
                is CanonicalProjectedComment -> "comment"
                is CanonicalProjectedInstruction -> PROJECTION_INSTRUCTION_KIND
                is CanonicalProjectedElement -> PROJECTION_ELEMENT_KIND
            }
        }
    val expectedOrder =
        if (isIncludingComments) {
            listOf(
                PROJECTION_TEXT_KIND,
                "comment",
                PROJECTION_INSTRUCTION_KIND,
                PROJECTION_ELEMENT_KIND,
                PROJECTION_TEXT_KIND,
            )
        } else {
            listOf(
                PROJECTION_TEXT_KIND,
                PROJECTION_INSTRUCTION_KIND,
                PROJECTION_ELEMENT_KIND,
                PROJECTION_TEXT_KIND,
            )
        }
    check(actualOrder == expectedOrder)
    val textKeys =
        root.children.filterIsInstance<CanonicalProjectedText>().flatMap { it.observedSources }
    check(
        textKeys.map { textKey ->
            val text = source.snapshot.record(textKey).node
            check(text is XmlText)
            text.value
        } == listOf("one", "two"),
    )
}

internal fun projectionDerivedBase(isSameValue: Boolean) {
    val source =
        ProjectionControlSource(
            if (isSameValue) {
                """<r xml:base="."><x xml:base="x"/></r>"""
            } else {
                """<r xml:base="a/"><x xml:base="b"/></r>"""
            },
        )
    val target = source.nodeAt(0)
    val physical =
        source.snapshot.attributeKey(
            element = target,
            namespaceUri = PROJECTION_XML_URI,
            localName = "base",
        )
    val builder =
        XmlNodeSelection.Builder(snapshot = source.snapshot, work = source.work)
            .includeSubtree(target)
    if (!isSameValue) builder.excludeAtom(physical)
    val expectedValue = if (isSameValue) "x" else "a/b"
    val collector =
        compareProjection(
            source = source,
            target = target,
            selection = builder.build(targetKey = target),
            options =
                CanonicalSelectionOptions(
                    inclusiveVersion = CanonicalXmlVersion.XML_1_1,
                    maxOutputBytes = PROJECTION_OUTPUT_LIMIT,
                ),
            expected = "<x xml:base=\"$expectedValue\"></x>",
        )
    val result = checkNotNull(collector.result())
    val attribute = result.attributes.single()
    check(result.observedSource == target && result.enclosingXmlContext == null)
    check(attribute.name.namespaceUri == PROJECTION_XML_URI && attribute.name.localName == "base")
    check(attribute.value == expectedValue)
    check(attribute.origin == CanonicalProjectionOrigin.CONTEXT_DERIVED)
    check(attribute.observedSource == null)
    if (isSameValue) check(source.snapshot.attribute(physical).value == attribute.value)
    check(!collector.hasNode(source.snapshot.rootKey))
    if (isSameValue) projectionEnclosingXmlContext(source)
}

private fun projectionEnclosingXmlContext(source: ProjectionControlSource) {
    val target = source.nodeAt(0)
    val collector =
        compareProjection(
            source = source,
            target = target,
            selection = source.subtree(),
            options =
                CanonicalSelectionOptions(
                    inclusiveVersion = CanonicalXmlVersion.XML_1_1,
                    maxOutputBytes = PROJECTION_OUTPUT_LIMIT,
                ),
            expected = """<r xml:base="."><x xml:base="x"></x></r>""",
        )
    val result = checkNotNull(collector.result())
    val context = checkNotNull(result.enclosingXmlContext)
    check(context.observedElement == source.snapshot.rootKey && context.enclosing == null)
    val inherited = context.attributes.single()
    check(inherited.value == "." && inherited.origin == CanonicalProjectionOrigin.SOURCE_ATOM)
    check(
        inherited.observedSource ==
            source.snapshot.attributeKey(
                element = source.snapshot.rootKey,
                namespaceUri = PROJECTION_XML_URI,
                localName = "base",
            ),
    )
    val own = result.attributes.single()
    check(own.value == "x" && own.origin == CanonicalProjectionOrigin.SOURCE_ATOM)
    check(
        own.observedSource ==
            source.snapshot.attributeKey(
                element = target,
                namespaceUri = PROJECTION_XML_URI,
                localName = "base",
            ),
    )
    check(!collector.hasNode(source.snapshot.rootKey))
}

internal fun projectionPrunedSignature() {
    val source =
        ProjectionControlSource(
            """<r xmlns:ds="$SIGNATURE_URI"><v>payload</v><ds:Signature><ds:SignedInfo/></ds:Signature></r>""",
        )
    val signature = source.nodeAt(1)
    val collector =
        compareProjection(
            source = source,
            target = source.snapshot.rootKey,
            selection = source.subtree().withoutSubtree(signature, source.work),
            options = CanonicalSelectionOptions(maxOutputBytes = PROJECTION_OUTPUT_LIMIT),
            expected = """<r xmlns:ds="$SIGNATURE_URI"><v>payload</v></r>""",
        )
    val root = checkNotNull(collector.result())
    check(root.namespaces["ds"] == SIGNATURE_URI)
    val value = root.children.single()
    check(value is CanonicalProjectedElement)
    check(value.observedSource == source.nodeAt(0))
    check(value.children.single() is CanonicalProjectedText)
    for (ordinal in signature.ordinal until source.snapshot.record(signature).subtreeEndExclusive) {
        check(!collector.hasNode(source.snapshot.recordAtOrdinal(ordinal).key))
    }
}

internal fun projectionUnusedNamespace() {
    val source = ProjectionControlSource("""<r xmlns:u="urn:unused"><x/></r>""")
    val collector =
        compareProjection(
            source = source,
            target = source.snapshot.rootKey,
            selection = source.subtree(),
            options =
                CanonicalSelectionOptions(
                    inclusiveNamespacePrefixes = emptySet(),
                    maxOutputBytes = PROJECTION_OUTPUT_LIMIT,
                ),
            expected = "<r><x></x></r>",
        )
    val root = checkNotNull(collector.result())
    val child = checkNotNull(collector.result(source.nodeAt(0)))
    check("u" !in root.namespaces && "u" !in child.namespaces)
}

internal fun projectionOmittedTarget() {
    val source = ProjectionControlSource("<r><hidden>kept</hidden><!--c--><?p d?></r>")
    val builder = XmlNodeSelection.Builder(snapshot = source.snapshot, work = source.work)
    for (ordinal in 1 until source.snapshot.nodeCount) {
        val record = source.snapshot.recordAtOrdinal(ordinal)
        if (record.node is XmlText || record.node is XmlInstruction) builder.includeAtom(record.key)
    }
    val collector =
        compareProjection(
            source = source,
            target = source.nodeAt(0),
            selection = builder.build(),
            options = CanonicalSelectionOptions(maxOutputBytes = PROJECTION_OUTPUT_LIMIT),
            expected = "kept<?p d?>",
        )
    check(collector.result() == null)
    for (ordinal in 1 until source.snapshot.nodeCount) check(
        !collector.hasNode(source.snapshot.recordAtOrdinal(ordinal).key),
    )
}
