package kotlinxmlsigner.internal.payload

import kotlinxmlsigner.XmlCanonicalComment
import kotlinxmlsigner.XmlCanonicalInstruction
import kotlinxmlsigner.XmlCanonicalNamespaceBasis
import kotlinxmlsigner.XmlCanonicalOrigin
import kotlinxmlsigner.XmlCanonicalText
import kotlinxmlsigner.XmlPayloadComments
import kotlinxmlsigner.XmlPayloadElement

private const val OV_COMMENTS_CONTENT_COUNT: Int = 3
private const val OV_SEGMENTED_CONTENT_COUNT: Int = 5
private const val OV_FOREIGN_CONTENT_COUNT: Int = 4

internal suspend fun ovAttributeOrder() {
    val fixture = outputFixture(OutputFixture.ATTRIBUTES)
    val values = fixture.view().attributes()
    check(
        values.map {
            Triple(first = it.name.namespaceUri, second = it.name.localName, third = it.prefix)
        } ==
            listOf(
                Triple(first = "", second = "z", third = ""),
                Triple(first = "urn:a", second = "b", third = "a"),
                Triple(first = "urn:a", second = "q", third = "a"),
                Triple(first = "urn:b", second = "a", third = "b"),
            ),
    )
    check(values.map { it.canonicalValue } == listOf("&", "C", "A", "B"))
    check(values.map { it.canonicalValue } == fixture.projected.attributes.map { it.value })
}

internal suspend fun ovAttributeOrigins() {
    val attributes = outputFixture(OutputFixture.OMITTED_CONTEXT).view().attributes()
    check(attributes.map { it.name.localName } == listOf("a", "base", "lang"))
    check(
        attributes.map { it.origin } ==
            listOf(
                XmlCanonicalOrigin.SOURCE_ATOM,
                XmlCanonicalOrigin.CONTEXT_DERIVED,
                XmlCanonicalOrigin.CONTEXT_INHERITED,
            ),
    )
    check(attributes[0].observedOwnerLocation?.elementPath == listOf(0, 0))
    check(attributes[1].observedOwnerLocation == null)
    check(attributes[2].observedOwnerLocation?.elementPath == emptyList<Int>())
    check(attributes[2].observedOwnerLocation?.expectedParentName == null)
}

internal suspend fun ovBaseFixup() {
    val fixture = outputFixture(OutputFixture.OMITTED_CONTEXT)
    val attribute =
        fixture.view().attributes().single {
            it.name.namespaceUri == OV_XML_URI && it.name.localName == "base"
        }
    check(
        attribute.canonicalValue == "a/" && attribute.origin == XmlCanonicalOrigin.CONTEXT_DERIVED,
    )
    check(attribute.observedOwnerLocation == null)
    check(
        fixture.snapshot.element(fixture.target).attributes.none {
            it.name.namespaceUri == OV_XML_URI && it.name.localName == "base"
        },
    )
}

internal suspend fun ovComments(isRequired: Boolean) {
    val policy = if (isRequired) XmlPayloadComments.REQUIRE else XmlPayloadComments.EXCLUDE
    val values = outputFixture(OutputFixture.COMMENTS).view(comments = policy).content()
    if (isRequired) {
        check(values.size == OV_COMMENTS_CONTENT_COUNT)
        val first = values[0]
        val middle = values[1]
        val last = values[2]
        check(first is XmlCanonicalText && first.canonicalValue == "a")
        check(middle is XmlCanonicalComment && middle.canonicalValue == "c")
        check(last is XmlCanonicalText && last.canonicalValue == "b")
        check(middle.origin == XmlCanonicalOrigin.SOURCE_ATOM)
    } else {
        val value = values.single()
        check(value is XmlCanonicalText && value.canonicalValue == "ab")
        check(value.origin == XmlCanonicalOrigin.SOURCE_ATOM)
    }
}

internal suspend fun ovContentBoundaries() {
    val values = outputFixture(OutputFixture.BOUNDARIES).view().content()
    check(values.size == OV_SEGMENTED_CONTENT_COUNT)
    val first = values[0]
    val element = values[1]
    val second = values[2]
    val instruction = values[3]
    val third = values[4]
    check(first is XmlCanonicalText && first.canonicalValue == "a")
    check(element is XmlPayloadElement && element.name.localName == "n")
    check(second is XmlCanonicalText && second.canonicalValue == "b")
    check(
        instruction is XmlCanonicalInstruction &&
            instruction.target == "i" &&
            instruction.canonicalValue == "d",
    )
    check(third is XmlCanonicalText && third.canonicalValue == "c")
}

internal suspend fun ovHiddenSegmentation() {
    val cdata = outputFixture(OutputFixture.CDATA)
    val plain = outputFixture(OutputFixture.PLAIN_ABC)
    check(cdata.canonicalBytes.contentEquals(plain.canonicalBytes))
    for (fixture in listOf(cdata, plain)) {
        val text = fixture.view().content().single()
        check(text is XmlCanonicalText && text.canonicalValue == "abc")
        check(text.origin == XmlCanonicalOrigin.SOURCE_ATOM)
        check(
            text.javaClass.methods.none {
                it.name in setOf("getObservedSources", "getCdata", "getSegments")
            },
        )
    }
}

internal suspend fun ovNoAxisFallback() {
    val fixture = outputFixture(OutputFixture.UNUSED_NAMESPACE)
    val view = fixture.view()
    check(
        fixture.snapshot.element(fixture.target).namespaces.any {
            it.prefix == "u" && it.uri == "urn:unused"
        },
    )
    check(view.canonicalNamespace("u") == null)
    check(view.canonicalNamespaces().none { it.prefix == "u" })
}

internal suspend fun ovNamespaceSeeds() {
    val view = outputFixture(OutputFixture.UNUSED_NAMESPACE).view()
    val xml = checkNotNull(view.canonicalNamespace("xml"))
    val default = checkNotNull(view.canonicalNamespace(""))
    check(
        xml.canonicalValue == OV_XML_URI && xml.basis == XmlCanonicalNamespaceBasis.PREDEFINED_XML,
    )
    check(
        default.canonicalValue.isEmpty() &&
            default.basis == XmlCanonicalNamespaceBasis.EMPTY_DEFAULT_CONTEXT,
    )
    check(view.canonicalNamespaces().size == 2)
}

internal suspend fun ovUnmodifiableViews() {
    val view = outputFixture(OutputFixture.FOREIGN).view(comments = XmlPayloadComments.REQUIRE)
    val attributes = view.attributes()
    val content = view.content()
    val namespaces = view.canonicalNamespaces()
    val context = checkNotNull(view.enclosingXmlContext())
    rejectOutputListMutation(attributes)
    rejectOutputListMutation(content)
    rejectOutputListMutation(namespaces)
    rejectOutputListMutation(context.attributes())
    rejectOutputListMutation(view.observedLocation.elementPath)
    check(view.attributes().single().canonicalValue == "v")
    check(view.content().size == OV_FOREIGN_CONTENT_COUNT)
    check(view.canonicalNamespaces().size == 2)
    check(context.attributes().single().canonicalValue == "en")
}

internal suspend fun ovActualAncestorContext() {
    val view = outputFixture(OutputFixture.OMITTED_CONTEXT).view()
    val context = checkNotNull(view.enclosingXmlContext())
    check(context.observedLocation.elementPath.isEmpty())
    check(context.observedLocation.expectedName.localName == "r")
    val attributes = context.attributes()
    check(attributes.size == 1 && attributes.single().name.localName == "lang")
    check(attributes.single().canonicalValue == "en")
    check(context.enclosing() == null)
    check(view.attributes().any { it.name.localName == "base" && it.canonicalValue == "a/" })
}
