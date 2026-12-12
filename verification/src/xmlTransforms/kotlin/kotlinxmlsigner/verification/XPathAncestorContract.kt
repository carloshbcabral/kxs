package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.transform.BoundedXPathRootSelector
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Exercise the literal XPath predicate across Kotlin regex implementations. */
public fun main() {
    val work = XmlSelectionWork(XmlReferenceLimits(), {}, null)
    val snapshot =
        XmlSnapshot.prepare(
            """<x:a xmlns:x="urn:x"><x:a><x:point/></x:a></x:a>""",
            work = work,
        )
    fun select(expression: String, here: XmlNodeKey? = null): List<XmlNodeKey> =
        BoundedXPathRootSelector.evaluate(expression, snapshot, mapOf("p" to "urn:x"), here, work)

    val point = select("//p:point").single()
    val parent = checkNotNull(snapshot.record(point).parent)
    check(parent != snapshot.rootKey)
    val path = "here()/ancestor::p:a"
    check(select("$path[1]", point).single() == parent)
    check(select("here()/ancestor::p:missing[1]", point).isEmpty())
    for (invalid in listOf("$path[2]", "$path[1", "$path[1]]", "$path[1x")) {
        try {
            select(invalid, point)
            error("Expected rejection of $invalid")
        } catch (failure: XmlReferenceException) {
            check(failure.reason == XmlReferenceRejection.INVALID_TRANSFORM_CONTEXT)
        }
    }
    println("Checked XPath nearest ancestor and invalid predicates.")
}
