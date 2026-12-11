package kotlinxmlsigner.internal.payload

import kotlinxmlsigner.XmlCanonicalOrigin
import kotlinxmlsigner.XmlPayloadElement

private const val OV_OBSERVED_DEEP_PATH_SIZE: Int = 70

internal suspend fun ovXmlIdContext() {
    val view = outputFixture(OutputFixture.XML_ID).view()
    val context = checkNotNull(view.enclosingXmlContext())
    check(context.attributes().map { it.name.localName } == listOf("lang"))
    val own = view.attributes().single()
    check(own.name.namespaceUri == OV_XML_URI && own.name.localName == "id")
    check(own.canonicalValue == "payload" && own.origin == XmlCanonicalOrigin.SOURCE_ATOM)
}

internal suspend fun ovUnresolvedBaseFrames() {
    val view = outputFixture(OutputFixture.XML_BASE_FRAMES).view()
    check(view.attributes().single().canonicalValue == "c")
    val nearest = checkNotNull(view.enclosingXmlContext())
    val outer = checkNotNull(nearest.enclosing())
    check(nearest.observedLocation.elementPath == listOf(0))
    check(nearest.attributes().single().canonicalValue == "../b/")
    check(outer.observedLocation.elementPath.isEmpty())
    check(outer.attributes().single().canonicalValue == "a/")
    check(outer.enclosing() == null)
}

internal suspend fun ovObservedLocations() {
    val view = outputFixture(OutputFixture.LOCATIONS).view()
    check(view.observedLocation.elementPath == listOf(1))
    check(view.observedLocation.expectedName.localName == "p")
    check(view.observedLocation.expectedParentName?.localName == "r")
    val child = view.content().single()
    check(child is XmlPayloadElement)
    check(child.observedLocation.elementPath == listOf(1, 0))
    check(child.observedLocation.expectedParentName?.localName == "p")
    val root = outputFixture(OutputFixture.EMPTY).view()
    check(
        root.observedLocation.elementPath.isEmpty() &&
            root.observedLocation.expectedParentName == null,
    )
}

internal suspend fun ovDeepObservedLocation() {
    val view = outputFixture(OutputFixture.DEEP_70).view()
    check(view.observedLocation.elementPath == List(OV_OBSERVED_DEEP_PATH_SIZE) { 0 })
    check(view.observedLocation.expectedName.localName == "n")
    check(view.observedLocation.expectedParentName?.localName == "n")
}
